"""Recent ingest problems that need an operator, shown as alerts on the health page.

Batches that cannot be decrypted (key mismatch) and PCs whose clock runs ahead are not refused permanently, so
the agent keeps or delivers its logs. Someone still has to fix the cause, so each problem stays visible here for
``WINDOW_SECONDS`` after it was last seen.
"""
from __future__ import annotations

import threading
import time

WINDOW_SECONDS = 15 * 60
UNDECRYPTABLE = "undecryptable_batches"
CLOCK_AHEAD = "agent_clock_ahead"
LATE_DROPPED = "late_events_dropped"
_MAX_ENDPOINTS = 1000


class IngestWarnings:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[str, dict[str, float]] = {}

    def note(self, kind: str, endpoint_id: str, *, now: float | None = None) -> None:
        stamp = time.monotonic() if now is None else now
        with self._lock:
            endpoints = self._seen.setdefault(kind, {})
            if len(endpoints) >= _MAX_ENDPOINTS and endpoint_id not in endpoints:
                endpoints.pop(min(endpoints, key=endpoints.get))
            endpoints[endpoint_id or "unknown"] = stamp

    def endpoints(self, kind: str, *, now: float | None = None) -> list[str]:
        cutoff = (time.monotonic() if now is None else now) - WINDOW_SECONDS
        with self._lock:
            return sorted(e for e, seen in self._seen.get(kind, {}).items() if seen >= cutoff)

    def alerts(self, *, now: float | None = None) -> list[str]:
        return [kind for kind in (UNDECRYPTABLE, CLOCK_AHEAD, LATE_DROPPED) if self.endpoints(kind, now=now)]

    def reset(self) -> None:
        with self._lock:
            self._seen.clear()


ingest_warnings = IngestWarnings()
