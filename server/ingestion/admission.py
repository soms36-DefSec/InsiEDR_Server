"""Adaptive backpressure, hysteresis state machine, and admission control."""
from __future__ import annotations

import os
import shutil
import threading
from dataclasses import dataclass
from typing import Any, Callable

from server.config import config
from server.ingestion.rate_limiter import EndpointTokenBucketLimiter


@dataclass(frozen=True)
class AdmissionDecision:
    allowed: bool
    status_code: int = 202
    retry_after_ms: int = 0
    reason: str = "accepted"
    pressure_state: str = "normal"


def evaluate_pressure(
    spool_usage: float,
    disk_usage: float,
    queue_age_seconds: float,
    priority: str,
    *,
    elevated: bool = False,
) -> AdmissionDecision:
    """Evaluate congestion thresholds with hysteresis on elevated pressure."""
    if disk_usage >= 0.90:
        return AdmissionDecision(False, status_code=503, retry_after_ms=60_000,
                                 reason="disk_capacity_critical", pressure_state="critical")
    if spool_usage >= 0.98:
        return AdmissionDecision(False, status_code=429, retry_after_ms=30_000,
                                 reason="spool_full", pressure_state="critical")
    if spool_usage >= 0.90:
        if priority != "critical":
            return AdmissionDecision(False, status_code=429, retry_after_ms=30_000,
                                     reason="spool_high_noncritical_throttled", pressure_state="high")
        return AdmissionDecision(True, pressure_state="high")
    is_elevated = elevated or spool_usage >= 0.75 or queue_age_seconds > 30.0
    if is_elevated:
        if priority == "background":
            return AdmissionDecision(False, status_code=429, retry_after_ms=15_000,
                                     reason="elevated_background_deferred", pressure_state="elevated")
        return AdmissionDecision(True, pressure_state="elevated")
    return AdmissionDecision(True, pressure_state="normal")


class AdmissionController:
    """Combines server pressure hysteresis, per-endpoint token buckets, and inflight limits."""

    def __init__(
        self,
        *,
        limiter: EndpointTokenBucketLimiter | None = None,
        max_inflight: int | None = None,
        max_inflight_bytes: int = 256 * 1024 * 1024,
        metrics_provider: Callable[[], tuple[float, float, float]] | None = None,
    ) -> None:
        self.limiter = limiter or EndpointTokenBucketLimiter(
            rate_eps=float(os.environ.get("INSIEDR_ENDPOINT_RATE_EPS", "50")),
            burst_events=float(os.environ.get("INSIEDR_ENDPOINT_BURST_EVENTS", "1500")),
            rate_bps=float(os.environ.get("INSIEDR_ENDPOINT_RATE_BPS", str(512 * 1024))),
            burst_bytes=float(os.environ.get("INSIEDR_ENDPOINT_BURST_BYTES", str(4 * 1024 * 1024))),
        )
        default_inflight = max(4, int(os.environ.get("INSIEDR_INGEST_CONCURRENCY", "32")))
        self.max_inflight = max_inflight or default_inflight
        self.max_inflight_bytes = max_inflight_bytes
        self._metrics_provider = metrics_provider
        self._lock = threading.Lock()
        self._elevated = False
        self._inflight = 0
        self._inflight_bytes = 0

    def current_pressure(self) -> tuple[float, float, float, str]:
        if self._metrics_provider is not None:
            spool_usage, disk_usage, queue_age = self._metrics_provider()
        else:
            spool_usage, disk_usage, queue_age = self._default_disk_metrics()

        with self._lock:
            if not self._elevated and (spool_usage >= 0.75 or queue_age > 30.0):
                self._elevated = True
            elif self._elevated and spool_usage < 0.60 and queue_age <= 15.0:
                self._elevated = False
            elevated = self._elevated

        state = "normal"
        if disk_usage >= 0.90 or spool_usage >= 0.98:
            state = "critical"
        elif spool_usage >= 0.90:
            state = "high"
        elif elevated:
            state = "elevated"
        return spool_usage, disk_usage, queue_age, state

    @staticmethod
    def _default_disk_metrics() -> tuple[float, float, float]:
        path = os.environ.get("INSIEDR_JOURNAL_DIR", config.dlq_dir or ".")
        try:
            probe = path if os.path.exists(path) else "."
            usage = shutil.disk_usage(probe)
            disk_usage = usage.used / max(1, usage.total)
        except OSError:
            disk_usage = 0.0
        return 0.0, disk_usage, 0.0

    def validate_priority(self, claimed_priority: str, events: list[Any] | None = None) -> str:
        """Server-side priority verification: normalizes unknown values and guards critical claims."""
        if claimed_priority not in ("critical", "normal", "background"):
            return "normal"
        if claimed_priority == "critical" and events:
            # Cap oversized batches claiming critical priority to avoid starvation abuse.
            if len(events) > 250:
                return "normal"
        return claimed_priority

    def check(
        self,
        *,
        tenant_id: str = "default",
        endpoint_id: str,
        event_count: int,
        payload_bytes: int,
        priority: str = "normal",
    ) -> AdmissionDecision:
        if not config.enable_log_ingestion:
            return AdmissionDecision(False, status_code=503, retry_after_ms=5000,
                                     reason="ingestion_paused", pressure_state="paused")

        spool_usage, disk_usage, queue_age, _ = self.current_pressure()
        with self._lock:
            elevated = self._elevated
        decision = evaluate_pressure(
            spool_usage, disk_usage, queue_age, priority, elevated=elevated
        )
        if not decision.allowed:
            return decision

        rate_key = f"{tenant_id}:{endpoint_id}"
        allowed, retry_ms = self.limiter.allow(
            rate_key, event_count=event_count, payload_bytes=payload_bytes, priority=priority
        )
        if not allowed:
            return AdmissionDecision(False, status_code=429, retry_after_ms=retry_ms,
                                     reason="endpoint_rate_limited", pressure_state=decision.pressure_state)
        return decision

    def enter(self, payload_bytes: int = 4096) -> int:
        reserved = max(4096, payload_bytes) * 4
        with self._lock:
            if self._inflight >= self.max_inflight or self._inflight_bytes + reserved > self.max_inflight_bytes:
                return 0
            self._inflight += 1
            self._inflight_bytes += reserved
            return reserved

    def leave(self, reserved: int) -> None:
        if reserved <= 0:
            return
        with self._lock:
            self._inflight = max(0, self._inflight - 1)
            self._inflight_bytes = max(0, self._inflight_bytes - reserved)
