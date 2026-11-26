"""Bounded LRU per-endpoint token bucket rate limiter."""
from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass


@dataclass
class _Bucket:
    event_tokens: float
    byte_tokens: float
    last_refill: float


class EndpointTokenBucketLimiter:
    """Thread-safe per-endpoint rate limiter with bounded memory via LRU eviction."""

    def __init__(
        self,
        *,
        rate_eps: float = 50.0,
        burst_events: float = 1500.0,
        rate_bps: float = 512 * 1024.0,
        burst_bytes: float = 4 * 1024 * 1024.0,
        max_endpoints: int = 10_000,
    ) -> None:
        self.rate_eps = max(1.0, float(rate_eps))
        self.burst_events = max(1.0, float(burst_events))
        self.rate_bps = max(1024.0, float(rate_bps))
        self.burst_bytes = max(4096.0, float(burst_bytes))
        self.max_endpoints = max(64, int(max_endpoints))
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        self._lock = threading.Lock()

    def allow(
        self,
        endpoint_id: str,
        *,
        event_count: int = 1,
        payload_bytes: int = 0,
        priority: str = "normal",
    ) -> tuple[bool, int]:
        """Consume event and byte tokens for an endpoint. Returns (allowed, retry_after_ms)."""
        now = time.monotonic()
        cost_events = float(max(1, event_count))
        cost_bytes = float(max(0, payload_bytes))
        # Critical telemetry receives a 2x burst ceiling so routine spikes cannot starve alerts.
        ev_cap = self.burst_events * (2.0 if priority == "critical" else 1.0)
        byte_cap = self.burst_bytes * (2.0 if priority == "critical" else 1.0)

        with self._lock:
            bucket = self._buckets.get(endpoint_id)
            if bucket is None:
                bucket = _Bucket(event_tokens=ev_cap, byte_tokens=byte_cap, last_refill=now)
                self._buckets[endpoint_id] = bucket
                while len(self._buckets) > self.max_endpoints:
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(endpoint_id)
                elapsed = max(0.0, now - bucket.last_refill)
                bucket.event_tokens = min(ev_cap, bucket.event_tokens + elapsed * self.rate_eps)
                bucket.byte_tokens = min(byte_cap, bucket.byte_tokens + elapsed * self.rate_bps)
                bucket.last_refill = now

            if cost_events <= bucket.event_tokens and cost_bytes <= bucket.byte_tokens:
                bucket.event_tokens -= cost_events
                bucket.byte_tokens -= cost_bytes
                return True, 0

            wait_ev = max(0.0, (cost_events - bucket.event_tokens) / self.rate_eps)
            wait_bytes = max(0.0, (cost_bytes - bucket.byte_tokens) / self.rate_bps)
            retry_ms = max(100, int(math.ceil(max(wait_ev, wait_bytes) * 1000)))
            return False, min(retry_ms, 60_000)
