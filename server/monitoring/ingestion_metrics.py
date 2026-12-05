"""Prometheus-compatible ingestion metrics without high-cardinality labels."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field


@dataclass
class _Histogram:
    buckets: tuple[float, ...]
    counts: list[int] = field(init=False)
    total: float = 0.0
    observations: int = 0

    def __post_init__(self) -> None:
        self.counts = [0] * (len(self.buckets) + 1)

    def observe(self, value: float) -> None:
        val = max(0.0, float(value))
        self.total += val
        self.observations += 1
        for idx, bound in enumerate(self.buckets):
            if val <= bound:
                self.counts[idx] += 1
                return
        self.counts[-1] += 1


class IngestionMetricsRegistry:
    """Thread-safe global ingestion metrics matching Section 16 observability targets."""

    _LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.counters: dict[str, int] = {
            "ingest_received_events_total": 0,
            "export_jobs_completed_total": 0,
            "export_jobs_failed_total": 0,
            "export_rows_total": 0,
            "ingest_accepted_events_total": 0,
            "ingest_committed_events_total": 0,
            "ingest_duplicate_events_total": 0,
            "ingest_rejected_batches_total": 0,
            "agent_sequence_gaps_total": 0,
            "agent_throttled_total": 0,
            "ingest_undecryptable_batches_total": 0,
            "ingest_clock_ahead_events_total": 0,
            "ingest_too_old_events_total": 0,
        }
        self.gauges: dict[str, float] = {
            "ingest_spool_bytes": 0.0,
            "ingest_queue_oldest_seconds": 0.0,
        }
        self.histograms: dict[str, _Histogram] = {
            "ingest_ack_latency_seconds": _Histogram(self._LATENCY_BUCKETS),
            "ingest_visibility_latency_seconds": _Histogram(self._LATENCY_BUCKETS),
            "clickhouse_insert_duration_seconds": _Histogram(self._LATENCY_BUCKETS),
        }
        # E2: event query latency by routed backend (L2). Labels are a closed set: (kind, backend).
        self.query_histograms: dict[tuple[str, str], _Histogram] = {}

    def inc(self, name: str, amount: int = 1) -> None:
        if amount <= 0:
            return
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + int(amount)

    def set_gauge(self, name: str, value: float) -> None:
        with self._lock:
            self.gauges[name] = float(value)

    def observe(self, name: str, value: float) -> None:
        with self._lock:
            hist = self.histograms.get(name)
            if hist is not None:
                hist.observe(value)

    def observe_query(self, kind: str, backend: str, seconds: float) -> None:
        key = (str(kind), str(backend))
        with self._lock:
            hist = self.query_histograms.get(key)
            if hist is None:
                if len(self.query_histograms) >= 16:  # cardinality guard
                    return
                hist = self.query_histograms[key] = _Histogram(self._LATENCY_BUCKETS)
            hist.observe(seconds)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "counters": dict(self.counters),
                "gauges": dict(self.gauges),
                "histograms": {
                    k: {"count": h.observations, "sum": round(h.total, 6)}
                    for k, h in self.histograms.items()
                },
            }

    def render_prometheus(self, *, in_flight: int = 0) -> str:
        lines: list[str] = [
            "# HELP insiedr_ingest_in_flight Telemetry POST requests executing in this process.",
            "# TYPE insiedr_ingest_in_flight gauge",
            f"insiedr_ingest_in_flight {int(in_flight)}",
        ]
        with self._lock:
            for name, value in self.counters.items():
                lines.append(f"# TYPE {name} counter")
                lines.append(f"{name} {value}")
            for name, value in self.gauges.items():
                lines.append(f"# TYPE {name} gauge")
                lines.append(f"{name} {value:.3f}")
            for name, hist in self.histograms.items():
                lines.append(f"# TYPE {name} histogram")
                cumulative = 0
                for idx, bound in enumerate(hist.buckets):
                    cumulative += hist.counts[idx]
                    lines.append(f'{name}_bucket{{le="{bound}"}} {cumulative}')
                cumulative += hist.counts[-1]
                lines.append(f'{name}_bucket{{le="+Inf"}} {cumulative}')
                lines.append(f"{name}_sum {hist.total:.6f}")
                lines.append(f"{name}_count {hist.observations}")
            if self.query_histograms:
                name = "insiedr_event_query_duration_seconds"
                lines.append(f"# HELP {name} Event query time (cache misses) by kind and routed backend (L2).")
                lines.append(f"# TYPE {name} histogram")
                for (kind, backend), hist in sorted(self.query_histograms.items()):
                    labels = f'kind="{kind}",backend="{backend}"'
                    cumulative = 0
                    for idx, bound in enumerate(hist.buckets):
                        cumulative += hist.counts[idx]
                        lines.append(f'{name}_bucket{{{labels},le="{bound}"}} {cumulative}')
                    cumulative += hist.counts[-1]
                    lines.append(f'{name}_bucket{{{labels},le="+Inf"}} {cumulative}')
                    lines.append(f"{name}_sum{{{labels}}} {hist.total:.6f}")
                    lines.append(f"{name}_count{{{labels}}} {hist.observations}")
        try:  # Phase L3 live query caches and in-memory watermarks (labelled, low cardinality).
            from server.services.live_query_cache import render_prometheus_lines

            lines.extend(render_prometheus_lines())
        except Exception:
            pass
        try:  # Audit F13: replication bisection / quarantine counters.
            from server.storage.reconciler import render_replication_metrics

            lines.extend(render_replication_metrics().rstrip("\n").split("\n"))
        except Exception:
            pass
        return "\n".join(lines) + "\n"


ingestion_metrics = IngestionMetricsRegistry()
