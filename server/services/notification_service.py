"""Notification-only coalescing bus and sequence tracker for WS /ws/soc."""
from __future__ import annotations

import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id

logger = logging.getLogger("insiedr.services.notifications")


class SOCNotificationService:
    """Coalesces high-rate ingestion notifications into compact tenant-scoped envelopes."""

    def __init__(self, coalesce_seconds: float = 1.5, ring_size: int = 256) -> None:
        self.coalesce_seconds = max(0.05, float(coalesce_seconds))
        self.ring_size = max(16, int(ring_size))
        self._lock = threading.Lock()
        self._sequences: dict[str, int] = {}
        self._pending_counts: dict[str, int] = {}
        self._pending_watermarks: dict[str, str] = {}
        self._timers: dict[str, threading.Timer] = {}
        self._history: dict[str, deque[dict[str, Any]]] = {}

    def _next_seq(self, tenant_id: str) -> int:
        seq = self._sequences.get(tenant_id, 0) + 1
        self._sequences[tenant_id] = seq
        return seq

    def current_sequence(self, tenant_id: str) -> int:
        tid = normalize_tenant_id(tenant_id)
        with self._lock:
            return self._sequences.get(tid, 0)

    def oldest_retained_sequence(self, tenant_id: str) -> int:
        tid = normalize_tenant_id(tenant_id)
        with self._lock:
            hist = self._history.get(tid)
            if not hist:
                return 0
            return int(hist[0]["sequence"])

    def build_envelope(
        self,
        msg_type: str,
        *,
        tenant_id: str = DEFAULT_TENANT_ID,
        payload: dict[str, Any] | None = None,
        scope: str = "tenant",
    ) -> dict[str, Any]:
        tid = normalize_tenant_id(tenant_id)
        with self._lock:
            seq = self._next_seq(tid)
            envelope: dict[str, Any] = {
                "version": 1,
                "type": msg_type,
                "sequence": seq,
                "scope": scope,
                "tenant_id": tid,
                "server_time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            }
            if payload:
                envelope.update(payload)
            ring = self._history.setdefault(tid, deque(maxlen=self.ring_size))
            ring.append(envelope)
            return envelope

    def publish_notification(
        self,
        msg_type: str,
        *,
        tenant_id: str = DEFAULT_TENANT_ID,
        payload: dict[str, Any] | None = None,
        scope: str = "tenant",
    ) -> dict[str, Any]:
        envelope = self.build_envelope(msg_type, tenant_id=tenant_id, payload=payload, scope=scope)
        if msg_type == "telemetry.available" and payload:
            # L3: shared live caches never serve a page older than what dashboards were just told about.
            from server.services.live_query_cache import note_announced_watermark

            note_announced_watermark(tenant_id, payload.get("watermark"))
        from server.api.events import broadcaster

        broadcaster.publish("soc", msg_type, envelope)
        return envelope

    def notify_telemetry_committed(
        self,
        *,
        tenant_id: str = DEFAULT_TENANT_ID,
        committed_events: int = 1,
        watermark: str = "commit-0",
        immediate: bool = False,
    ) -> dict[str, Any] | None:
        tid = normalize_tenant_id(tenant_id)
        if immediate or self.coalesce_seconds <= 0.05:
            return self.publish_notification(
                "telemetry.available",
                tenant_id=tid,
                payload={"watermark": watermark, "committed_events": max(1, int(committed_events))},
            )

        with self._lock:
            self._pending_counts[tid] = self._pending_counts.get(tid, 0) + max(1, int(committed_events))
            self._pending_watermarks[tid] = watermark
            if tid not in self._timers:
                timer = threading.Timer(self.coalesce_seconds, self._flush_tenant, args=(tid,))
                timer.daemon = True
                self._timers[tid] = timer
                timer.start()
        return None

    def _flush_tenant(self, tenant_id: str) -> None:
        with self._lock:
            self._timers.pop(tenant_id, None)
            count = self._pending_counts.pop(tenant_id, 0)
            watermark = self._pending_watermarks.pop(tenant_id, "commit-0")
        if count > 0:
            self.publish_notification(
                "telemetry.available",
                tenant_id=tenant_id,
                payload={"watermark": watermark, "committed_events": count},
            )

    def flush_all(self) -> None:
        with self._lock:
            tenants = list(self._pending_counts.keys())
            for tid in list(self._timers.keys()):
                timer = self._timers.pop(tid, None)
                if timer:
                    timer.cancel()
        for tid in tenants:
            self._flush_tenant(tid)


notification_service = SOCNotificationService()


def notify_searchable_batch(tenant_id: str, count: int) -> None:
    from server.storage.watermark import watermark_tracker

    try:
        notification_service.notify_telemetry_committed(
            tenant_id=tenant_id, committed_events=count,
            watermark=f"commit-{watermark_tracker.current(tenant_id)}",
        )
    except Exception:
        logger.exception("Unable to notify dashboard of searchable batch")
