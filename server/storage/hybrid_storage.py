"""
server/storage/hybrid_storage.py
--------------------------------
Enterprise Hybrid Storage Coordinator for InsiEDR.

Architecture & Design:
======================
Implements the Facade and Repository pattern over dual database engines:
  1. PostgreSQL 16 (OLTP):
     - ACID transactions for fleet agents, users, baselines, G-model daily risk memory.
  2. ClickHouse 24+ (OLAP):
     - High-velocity columnar storage for raw payloads, collector results,
       features, model outputs, risk events, and anomalies with native TTL retention.

Developer & Team Extensibility:
===============================
  - Inherits from `BaseStorage` to maintain 100% backwards compatibility with
    all FastAPI endpoints, streaming exporters, detectors, and unit tests.
  - Pluggable Telemetry Interceptor Pipeline executes on every incoming payload.
  - Domain Repositories (`fleet`, `telemetry`, `threat`) are accessible directly
    for modular service development.
  - Telemetry reads use the explicitly configured backend so pagination does
    not mix PostgreSQL and a lagging ClickHouse replica.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from server.storage.base import BaseStorage
from server.storage.interceptors import interceptor_pipeline
from server.storage.operational_repo import HeartbeatCoalescer, OperationalRepository
from server.storage.repositories import FleetRepository, TelemetryRepository, ThreatRepository

logger = logging.getLogger("insiedr.storage.hybrid")


class HybridStorage(BaseStorage):
    """
    Unified Storage Coordinator uniting PostgreSQL 16 and ClickHouse.
    """

    def __init__(
        self,
        postgres_storage: Any,
        clickhouse_storage: Optional[Any] = None,
        telemetry_read_backend: str = 'postgres',
    ) -> None:
        self.pg = postgres_storage
        self.ch = clickhouse_storage
        # auto (audit L2): Log Explorer reads are routed per request between PostgreSQL and ClickHouse by
        # server/services/telemetry_router.py; every other read keeps the authoritative PostgreSQL path.
        if telemetry_read_backend not in ('postgres', 'clickhouse', 'auto'):
            raise ValueError('telemetry_read_backend must be postgres, clickhouse or auto')
        self.telemetry_read_backend = telemetry_read_backend

        # Domain Repositories
        self.fleet = FleetRepository(self.pg, self.ch)
        self.telemetry = TelemetryRepository(self.pg, self.ch, telemetry_read_backend)
        self.threat = ThreatRepository(self.pg, self.ch)
        self.operational = OperationalRepository(self.pg)
        self.heartbeat_coalescer: Optional[HeartbeatCoalescer] = None

        logger.info("HybridStorage initialized (Postgres: %s, ClickHouse: %s)",
                    "Active", "Active" if (self.ch and getattr(self.ch, "is_connected", lambda: False)()) else "Disabled/Fallback")

    @property
    def atomic_payload_deduplication(self) -> bool:
        """True when PostgreSQL migrations provide the payload identity registry."""
        return not bool(getattr(self.pg, "_is_sqlite", False))

    # Expose underlying connection context for legacy dependencies
    def connection(self):
        return self.pg.connection()

    def ping(self) -> bool:
        """Check primary PostgreSQL database connectivity."""
        if hasattr(self.pg, "ping") and callable(self.pg.ping):
            return self.pg.ping()
        try:
            with self.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
            return True
        except Exception:
            return False

    def ping_analytics(self) -> Optional[bool]:
        """Check ClickHouse analytics engine connectivity.
        Returns True if connected and responsive, False if error/disconnected, None if not configured.
        """
        if not self.ch:
            return None
        if hasattr(self.ch, "ping") and callable(self.ch.ping):
            return self.ch.ping()
        if hasattr(self.ch, "is_connected") and callable(self.ch.is_connected):
            return self.ch.is_connected()
        return False

    @property
    def dsn(self):
        return getattr(self.pg, "dsn", None)

    def ensure_migrations(self) -> None:
        """Apply PostgreSQL schema migrations and ClickHouse table schemas."""
        if hasattr(self.pg, "ensure_migrations"):
            self.pg.ensure_migrations()

        if self.ch and hasattr(self.ch, "ensure_schema"):
            try:
                self.ch.ensure_schema()
            except Exception as exc:
                logger.warning("ClickHouse schema warning: %s", exc)

    def close(self) -> None:
        """Close connection pools and stop background batchers."""
        if self.heartbeat_coalescer is not None:
            try:
                self.heartbeat_coalescer.stop()
            except Exception:
                pass
        if self.ch and hasattr(self.ch, "close"):
            try:
                self.ch.close()
            except Exception:
                pass
        if hasattr(self.pg, "close"):
            try:
                self.pg.close()
            except Exception:
                pass

    @staticmethod
    def _strip_nul_bytes(obj: Any) -> Any:
        """Recursively strip NUL (\\x00) bytes so PostgreSQL json/jsonb never rejects payloads."""
        if isinstance(obj, str):
            return obj.replace("\x00", "")
        if isinstance(obj, dict):
            return {HybridStorage._strip_nul_bytes(k): HybridStorage._strip_nul_bytes(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [HybridStorage._strip_nul_bytes(v) for v in obj]
        return obj


    # --------------------------------------------------------------------------
    # Telemetry Ingestion (with Interceptors & Dual-Routing)
    # --------------------------------------------------------------------------

    def store_raw_payload(self, envelope: Dict[str, Any], decrypted_payload: Dict[str, Any]) -> bool:
        """
        Process telemetry payload:
          1. Runs pre-storage interceptors (PII scrubber, enrichers).
          2. Upserts agent identity to PostgreSQL 16 (ACID).
          3. Emits high-volume telemetry to ClickHouse (or PG fallback).
        """
        # 1. Run pluggable interceptors
        ctx = interceptor_pipeline.process(envelope, decrypted_payload)
        if ctx.is_dropped:
            logger.info("Payload '%s' was dropped before storage: %s",
                        decrypted_payload.get("payload_id"), ctx.drop_reason)
            raise ValueError("telemetry was rejected by a storage interceptor")

        clean_envelope = self._strip_nul_bytes(ctx.envelope)
        clean_payload = self._strip_nul_bytes(ctx.decrypted_payload)

        # The PostgreSQL payload transaction updates fleet identity and telemetry
        # together, then records the ClickHouse outbox entry before commit.
        try:
            return self.telemetry.store_payload(clean_envelope, clean_payload)
        except Exception as exc:
            logger.error("Failed storing telemetry payload: %s", exc)
            raise

    def get_payload(self, payload_id: str) -> Optional[Dict[str, Any]]:
        return self.pg.get_payload(payload_id)

    # --------------------------------------------------------------------------
    # Fleet Management
    # --------------------------------------------------------------------------

    def list_agents(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        return self.fleet.list_agents(limit=limit, offset=offset)

    def get_pc_status(self, seconds_since_online: int = 300) -> Dict[str, Any]:
        return self.fleet.get_pc_status(seconds_since_online=seconds_since_online)

    def sync_discovered_agents(self) -> int:
        return self.fleet.sync_discovered_agents()

    def get_telemetry_page(self, **filters) -> Dict[str, Any]:
        # Analytics reads are explicitly opt-in: CH is eventually consistent.
        # Never switch databases within a cursor chain or mix rows and counts.
        if self.telemetry_read_backend == 'clickhouse':
            from server.api.errors import AnalyticsUnavailableError
            if not self.ch or not self.ch.is_connected():
                raise AnalyticsUnavailableError('ClickHouse analytics is unavailable')
            try:
                return self.ch.get_telemetry_page(**filters)
            except ValueError:
                raise
            except Exception as exc:
                logger.warning('ClickHouse telemetry read failed: %s', exc)
                raise AnalyticsUnavailableError('ClickHouse analytics is unavailable') from exc
        return self.pg.get_telemetry_page(**filters)

    def get_telemetry_explorer(self, **filters) -> Dict[str, Any]:
        if self.telemetry_read_backend == 'clickhouse':
            from server.api.errors import AnalyticsUnavailableError
            if not self.ch or not self.ch.is_connected():
                raise AnalyticsUnavailableError('ClickHouse analytics is unavailable')
            try:
                return self.ch.get_telemetry_explorer(**filters)
            except Exception as exc:
                logger.warning('ClickHouse telemetry explorer failed: %s', exc)
                raise AnalyticsUnavailableError('ClickHouse analytics is unavailable') from exc
        return self.pg.get_telemetry_explorer(**filters)

    def get_telemetry_event_detail(self, event_id: str) -> Optional[Dict[str, Any]]:
        if str(event_id).isdigit():
            return self.pg.get_telemetry_event_detail(event_id)
        if self.telemetry_read_backend == 'clickhouse' or (self.ch and self.ch.is_connected()):
            if self.ch and self.ch.is_connected():
                try:
                    res = self.ch.get_telemetry_event_detail(event_id)
                    if res:
                        return res
                except Exception as exc:
                    logger.warning('ClickHouse telemetry detail read failed: %s', exc)
        return self.pg.get_telemetry_event_detail(event_id)

    def get_telemetry_histogram(self, **filters) -> Dict[str, Any]:
        if self.telemetry_read_backend == 'clickhouse':
            from server.api.errors import AnalyticsUnavailableError
            if not self.ch or not self.ch.is_connected():
                raise AnalyticsUnavailableError('ClickHouse analytics is unavailable')
            return self.ch.get_telemetry_histogram(**filters)
        return self.pg.get_telemetry_histogram(**filters)

    def get_agent(self, agent_id: str) -> Dict[str, Any] | None:
        return self.fleet.get_agent(agent_id)

    def register_agent_credential(self, agent_id: str, token_hash: str, **kwargs) -> str:
        return self.fleet.register_agent_credential(agent_id, token_hash, **kwargs)

    def record_agent_credential_audit(self, **kwargs) -> None:
        self.fleet.record_agent_credential_audit(**kwargs)

    def agent_credentials_schema_ready(self) -> bool:
        return self.fleet.agent_credentials_schema_ready()

    def resolve_agent_credential(self, token_hash: str) -> str | None:
        return self.fleet.resolve_agent_credential(token_hash)

    def start_heartbeat_coalescer(
        self,
        *,
        flush_interval: float = 2.0,
        max_pending: int = 500,
    ) -> HeartbeatCoalescer:
        if self.heartbeat_coalescer is None:
            if getattr(self.pg, "_is_sqlite", False):
                self.operational.ensure_sqlite_schema()
            self.heartbeat_coalescer = HeartbeatCoalescer(
                self.operational.upsert_endpoints_batch,
                flush_interval=flush_interval,
                max_pending=max_pending,
            )
            self.heartbeat_coalescer.start()
        return self.heartbeat_coalescer

    def flush_heartbeats(self) -> int:
        if self.heartbeat_coalescer is None:
            return 0
        return self.heartbeat_coalescer.flush()

    def upsert_agent_heartbeat(
        self,
        agent_id: str,
        hostname: str,
        ip_address: str | None = None,
        agent_version: str | None = None,
        status: str = "active",
        metrics: dict[str, Any] | None = None,
        config_version: str | None = None,
        tenant_id: str | None = None,
    ) -> None:
        if self.heartbeat_coalescer is not None:
            os_ver = None
            if isinstance(metrics, dict):
                os_ver = metrics.get("os_version")
            self.heartbeat_coalescer.submit(
                endpoint_id=agent_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                hostname=hostname,
                agent_version=agent_version,
                os_version=os_ver,
                status=status,
            )
        self.fleet.upsert_agent_heartbeat(
            agent_id=agent_id,
            hostname=hostname,
            ip_address=ip_address,
            agent_version=agent_version,
            status=status,
            metrics=metrics,
            config_version=config_version,
        )

    def queue_agent_task(
        self,
        agent_id: str,
        command: str,
        params: dict[str, Any] | None = None,
        signature: str | None = None,
        task_id: str | None = None,
        actor_id: str | None = None,
        actor_role: str | None = None,
        ip_address: str | None = None,
    ) -> str:
        return self.fleet.queue_task(
            agent_id=agent_id,
            command=command,
            params=params,
            signature=signature,
            task_id=task_id,
            actor_id=actor_id,
            actor_role=actor_role,
            ip_address=ip_address,
        )

    def create_case_evidence_request(self, **kwargs: Any) -> None:
        return self.fleet.create_case_evidence_request(**kwargs)

    def get_pending_agent_tasks(self, agent_id: str) -> List[Dict[str, Any]]:
        return self.fleet.get_pending_tasks(agent_id)

    def mark_tasks_dispatched(self, task_ids: List[str]) -> None:
        self.fleet.mark_tasks_dispatched(task_ids)

    def acknowledge_agent_task(self, agent_id: str, task_id: str) -> bool:
        return self.fleet.acknowledge_task(agent_id=agent_id, task_id=task_id)

    def enqueue_clickhouse_outbox(self, target_table: str, record_data: dict[str, Any]) -> None:
        if hasattr(self.pg, "enqueue_clickhouse_outbox"):
            self.pg.enqueue_clickhouse_outbox(target_table, record_data)

    def get_pending_clickhouse_outbox(self, limit: int = 100) -> list[dict[str, Any]]:
        if hasattr(self.pg, "get_pending_clickhouse_outbox"):
            return self.pg.get_pending_clickhouse_outbox(limit)
        return []

    def mark_clickhouse_outbox_completed(self, outbox_ids: list[int]) -> None:
        if hasattr(self.pg, "mark_clickhouse_outbox_completed"):
            self.pg.mark_clickhouse_outbox_completed(outbox_ids)

    def update_agent_task_result(
        self,
        agent_id: str,
        task_id: str,
        status: str,
        exit_code: int,
        message: str,
        completed_at: str | None = None,
    ) -> bool:
        return self.fleet.update_task_result(
            agent_id=agent_id,
            task_id=task_id,
            status=status,
            exit_code=exit_code,
            message=message,
            completed_at=completed_at,
        )

    def list_agent_tasks(self, agent_id: str, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        return self.fleet.list_agent_tasks(agent_id=agent_id, limit=limit, offset=offset)


    # --------------------------------------------------------------------------
    # Telemetry & Logs
    # --------------------------------------------------------------------------

    def list_logs(self, limit: int = 100, offset: int = 0, **filters) -> List[Dict[str, Any]]:
        return self.telemetry.list_logs(limit=limit, offset=offset, **filters)

    def list_collector_results(self, limit: int = 100, offset: int = 0, **filters) -> List[Dict[str, Any]]:
        return self.telemetry.list_collector_results(limit=limit, offset=offset, **filters)

    def get_feature_vector(self, payload_id: str) -> Dict[str, Any]:
        return self.telemetry.get_feature_vector(payload_id)

    def get_feature_vectors(self, payload_ids: list[str]) -> Dict[str, Dict[str, Any]]:
        return self.telemetry.get_feature_vectors(payload_ids)

    def get_latest_collector_states(self, agent_id: str) -> List[Dict[str, Any]]:
        return self.telemetry.get_latest_collector_states(agent_id)

    def list_daily_feature_vectors(self, username: str | None, hostname: str | None, limit: int = 16) -> List[Dict[str, Any]]:
        return self.telemetry.list_daily_feature_vectors(username=username, hostname=hostname, limit=limit)

    def list_normalized_features(self, limit: int = 1000, offset: int = 0, **filters) -> List[Dict[str, Any]]:
        return self.pg.list_normalized_features(limit=limit, offset=offset, **filters)

    def get_user_collectors(self, username: str) -> List[Dict[str, Any]]:
        return self.pg.get_user_collectors(username)

    def get_distinct_collectors(self) -> List[str]:
        return getattr(self.telemetry, "get_distinct_collectors", lambda: [])()

    def get_distinct_usernames(self) -> List[str]:
        return getattr(self.telemetry, "get_distinct_usernames", lambda: [])()

    def count_collector_results(self, **filters) -> int:
        return getattr(self.telemetry, "count_collector_results", lambda **kw: 0)(**filters)


    # --------------------------------------------------------------------------
    # Threat Intelligence, Models & Baselines
    # --------------------------------------------------------------------------

    def save_baseline(self, baseline: Dict[str, Any]) -> None:
        self.threat.save_baseline(baseline)

    def load_baseline(self, username: str) -> Optional[Dict[str, Any]]:
        return self.threat.load_baseline(username)

    def list_baselines(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        return self.threat.list_baselines(limit=limit, offset=offset)

    def save_model_output(self, output: Dict[str, Any]) -> None:
        self.threat.save_model_output(output)

    def save_risk_event(self, event: Dict[str, Any]) -> None:
        self.threat.save_risk_event(event)

    def list_risk_events(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        return self.threat.list_risk_events(limit=limit, offset=offset)

    def get_latest_risk_events_for_agents(self, agent_ids: list[str]) -> List[Dict[str, Any]]:
        # Risk events are written to PostgreSQL and replicated through the outbox (F12);
        # PostgreSQL provides a bounded fleet lookup.
        return self.pg.get_latest_risk_events_for_agents(agent_ids)

    def list_anomalies(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        return self.threat.list_anomalies(limit=limit, offset=offset)

    def list_recent_risk_scores(self, username: str | None, hostname: str | None, limit: int = 7) -> List[Dict[str, Any]]:
        return self.threat.list_recent_risk_scores(username=username, hostname=hostname, limit=limit)

    def get_max_risk_score_in_window(self, username: str, hours: int) -> float:
        return self.threat.get_max_risk_score_in_window(username=username, hours=hours)

    def get_recent_risk_events_in_window(self, username: str, hours: int = 4, limit: int = 50) -> List[Dict[str, Any]]:
        return self.threat.get_recent_risk_events_in_window(username=username, hours=hours, limit=limit)

    def get_user_risk_scores(self, username: str, limit: int = 30) -> List[Dict[str, Any]]:
        return self.threat.get_user_risk_scores(username=username, limit=limit)

    def get_user_predictions(self, username: str) -> Optional[Dict[str, Any]]:
        return self.threat.get_user_predictions(username)

    def acquire_entity_lock(self, entity_id: str):
        return self.threat.acquire_entity_lock(entity_id)

    # --------------------------------------------------------------------------
    # Fleet & Analytics Aggregations
    # --------------------------------------------------------------------------

    def get_stats(self) -> Dict[str, Any]:
        """
        Aggregated fleet overview stats:
          - Relational counts (agents, baselines) from PostgreSQL 16.
          - Telemetry & anomaly counts from ClickHouse (or PG fallback).
        """
        ch_connected = bool(self.ch and getattr(self.ch, "is_connected", lambda: False)())

        try:
            pg_stats = self.pg.get_stats(include_telemetry=not ch_connected)
        except TypeError:
            pg_stats = self.pg.get_stats()

        if ch_connected:
            try:
                ch_stats = self.ch.get_telemetry_stats()
                # Overlay ClickHouse high-precision telemetry counts
                for k in ("logs", "collector_results", "anomalies", "risk_events"):
                    if k in ch_stats and ch_stats[k] >= 0:
                        pg_stats[k] = ch_stats[k]
                if ch_stats.get("collector_status"):
                    pg_stats["collector_status"] = ch_stats["collector_status"]
                if ch_stats.get("collector_counts"):
                    pg_stats["collector_counts"] = ch_stats["collector_counts"]
                if ch_stats.get("source_quality"):
                    pg_stats["source_quality"] = ch_stats["source_quality"]
            except Exception as exc:
                raise  # Snapshot layer retains the last good result with its original timestamp.

        return pg_stats
