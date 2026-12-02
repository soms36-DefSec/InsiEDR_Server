"""HDD-aware workload admission scheduler and query cancellation coordinator."""
from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator

from server.api.errors import QueryBusyError

logger = logging.getLogger("insiedr.services.query_scheduler")


@dataclass(frozen=True)
class WorkloadPolicy:
    name: str
    priority: int
    concurrency: int
    wait_seconds: float
    max_execution_time: int
    max_threads: int


DEFAULT_WORKLOAD_POLICIES: dict[str, WorkloadPolicy] = {
    "telemetry_insert": WorkloadPolicy("telemetry_insert", priority=1, concurrency=2, wait_seconds=0.5, max_execution_time=10, max_threads=1),
    "detection_processing": WorkloadPolicy("detection_processing", priority=2, concurrency=2, wait_seconds=0.5, max_execution_time=10, max_threads=2),
    "recent_endpoint_search": WorkloadPolicy("recent_endpoint_search", priority=2, concurrency=2, wait_seconds=0.4, max_execution_time=5, max_threads=1),
    "dashboard_aggregate": WorkloadPolicy("dashboard_aggregate", priority=3, concurrency=1, wait_seconds=0.4, max_execution_time=5, max_threads=2),
    "fleet_historical_search": WorkloadPolicy("fleet_historical_search", priority=4, concurrency=1, wait_seconds=0.2, max_execution_time=8, max_threads=1),
    "export_job": WorkloadPolicy("export_job", priority=5, concurrency=1, wait_seconds=0.1, max_execution_time=30, max_threads=1),
    "archive_maintenance": WorkloadPolicy("archive_maintenance", priority=6, concurrency=1, wait_seconds=0.1, max_execution_time=60, max_threads=1),
}


class HDDQueryScheduler:
    """Enforces per-workload and global HDD query concurrency with optional Redis cross-worker leases."""

    def __init__(
        self,
        policies: dict[str, WorkloadPolicy] | None = None,
        global_budget: int | None = None,
    ) -> None:
        self.policies = dict(policies or DEFAULT_WORKLOAD_POLICIES)
        env_budget = int(os.environ.get("INSIEDR_GLOBAL_QUERY_BUDGET", "3"))
        self.global_budget = max(1, global_budget if global_budget is not None else env_budget)
        self._global_sem = threading.BoundedSemaphore(self.global_budget)
        self._workload_sems = {
            name: threading.BoundedSemaphore(policy.concurrency)
            for name, policy in self.policies.items()
        }
        self._lock = threading.Lock()
        self._active_counts: dict[str, int] = {name: 0 for name in self.policies}
        self._rejected_counts: dict[str, int] = {name: 0 for name in self.policies}
        self._completed_counts: dict[str, int] = {name: 0 for name in self.policies}
        self._cancelled_count = 0
        self._inflight_queries: dict[str, Any] = {}

    def _acquire_redis_slot(self, workload: str, limit: int, ttl_seconds: int) -> tuple[Any, str] | None:
        try:
            from server.api.cache import api_cache

            l2 = getattr(api_cache, "l2", None)
            client = getattr(l2, "_client", None) if l2 is not None else None
            if client is None or not getattr(l2, "_is_connected", False):
                return None
            token = f"{os.getpid()}:{threading.get_ident()}:{uuid.uuid4().hex[:8]}"
            key = f"insiedr:qsched:v1:{workload}"
            now = time.time()
            # Prune expired leases then admit if count < limit.
            pipe = client.pipeline()
            pipe.zremrangebyscore(key, "-inf", now)
            pipe.zcard(key)
            _, active = pipe.execute()
            if int(active or 0) >= limit:
                raise QueryBusyError(f"Distributed query budget exhausted for {workload}")
            client.zadd(key, {token: now + ttl_seconds})
            client.expire(key, max(30, ttl_seconds * 2))
            return client, f"{key}\0{token}"
        except QueryBusyError:
            raise
        except Exception:
            return None

    @staticmethod
    def _release_redis_slot(lease: tuple[Any, str] | None) -> None:
        if lease is None:
            return
        client, encoded = lease
        key, token = encoded.split("\0", 1)
        try:
            client.zrem(key, token)
        except Exception:
            pass

    @contextmanager
    def admit(
        self,
        workload: str,
        *,
        storage: Any = None,
        query_id: str | None = None,
    ) -> Iterator[tuple[WorkloadPolicy, str]]:
        policy = self.policies.get(workload)
        if policy is None:
            raise ValueError(f"Unknown workload class: {workload}")

        qid = query_id or f"insiedr-{workload}-{uuid.uuid4().hex[:12]}"
        w_sem = self._workload_sems[workload]
        got_w = w_sem.acquire(timeout=policy.wait_seconds)
        if not got_w:
            with self._lock:
                self._rejected_counts[workload] = self._rejected_counts.get(workload, 0) + 1
            raise QueryBusyError(f"Workload '{workload}' concurrency limit reached; retry shortly")

        got_g = self._global_sem.acquire(timeout=policy.wait_seconds)
        if not got_g:
            w_sem.release()
            with self._lock:
                self._rejected_counts[workload] = self._rejected_counts.get(workload, 0) + 1
            raise QueryBusyError("Global analytical query budget reached; retry shortly")

        redis_lease = None
        try:
            redis_lease = self._acquire_redis_slot(
                workload, policy.concurrency, max(10, policy.max_execution_time * 2)
            )
        except QueryBusyError:
            self._global_sem.release()
            w_sem.release()
            with self._lock:
                self._rejected_counts[workload] = self._rejected_counts.get(workload, 0) + 1
            raise

        with self._lock:
            self._active_counts[workload] = self._active_counts.get(workload, 0) + 1
            self._inflight_queries[qid] = storage

        try:
            yield policy, qid
        finally:
            self._release_redis_slot(redis_lease)
            with self._lock:
                self._active_counts[workload] = max(0, self._active_counts.get(workload, 1) - 1)
                self._completed_counts[workload] = self._completed_counts.get(workload, 0) + 1
                self._inflight_queries.pop(qid, None)
            self._global_sem.release()
            w_sem.release()

    def cancel_query(self, query_id: str, storage: Any = None) -> None:
        """Propagate request cancellation to ClickHouse when an active query is aborted."""
        target_storage = storage
        with self._lock:
            if target_storage is None:
                target_storage = self._inflight_queries.get(query_id)
            self._cancelled_count += 1
        ch = getattr(target_storage, "ch", None) if target_storage is not None else None
        if ch is not None and callable(getattr(ch, "kill_query", None)):
            ch.kill_query(query_id)

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            total_active = sum(self._active_counts.values())
            return {
                "global_budget": self.global_budget,
                "global_active": total_active,
                "cancelled_total": self._cancelled_count,
                "workloads": {
                    name: {
                        "priority": p.priority,
                        "limit": p.concurrency,
                        "active": self._active_counts.get(name, 0),
                        "completed": self._completed_counts.get(name, 0),
                        "rejected": self._rejected_counts.get(name, 0),
                    }
                    for name, p in self.policies.items()
                },
            }


query_scheduler = HDDQueryScheduler()
