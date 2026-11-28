"""Hot/cold query routing between PostgreSQL and ClickHouse for telemetry reads (audit Phase L2).

PostgreSQL is authoritative and immediate; ClickHouse ``telemetry_events`` is an asynchronous replica fed by the
transactional outbox. This module decides, per request, which one serves it:

* ``postgres``: the live first page, the tail, any search whose range reaches into the last
  ``INSIEDR_HOT_WINDOW_MINUTES`` (default 30), and everything when ClickHouse is disabled or unhealthy.
* ``clickhouse``: searches entirely older than the hot window, ``search_scope=payload`` text search, and
  histograms/facets, but only when ClickHouse is connected **and** replication covers the requested range.
* ``hybrid`` (histograms and facets only): ClickHouse counts ``[start, now - hot window)`` and PostgreSQL counts the
  hot window, and the two are added. This keeps long live-window aggregates off PostgreSQL without hiding rows that
  are not replicated yet.

"Replication covers a range" means: every row PostgreSQL holds beyond the tenant's ``replicated_seq`` (the
contiguous outbox watermark the reconciler advances in ``soc_ingest_watermarks``) has an ``event_time`` at or after
the end of the range ClickHouse is asked about. The oldest such ``event_time`` is the *replication frontier*. A late
upload of old events (an endpoint that was offline) moves the frontier back, and queries over that period return to
PostgreSQL until the rows are replicated.

``INSIEDR_TELEMETRY_READ_BACKEND`` stays an override: ``postgres`` forces PostgreSQL, ``clickhouse`` forces
ClickHouse (the pre-L2 behaviour), and ``auto`` enables this router.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id

logger = logging.getLogger("insiedr.services.telemetry_router")

PG = "postgres"
CH = "clickhouse"
HYBRID = "hybrid"
AUTO = "auto"
READ_MODES = (PG, CH, AUTO)


def _env_float(name: str, default: float) -> float:
    try:
        return max(0.0, float(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


def hot_window() -> timedelta:
    """``INSIEDR_HOT_WINDOW_MINUTES`` (default 30): the recent period always read from PostgreSQL."""
    return timedelta(minutes=_env_float("INSIEDR_HOT_WINDOW_MINUTES", 30.0))


def read_mode(storage: Any) -> str:
    mode = str(getattr(storage, "telemetry_read_backend", PG) or PG).strip().lower()
    return mode if mode in READ_MODES else PG


def clickhouse_available(storage: Any) -> bool:
    ch = getattr(storage, "ch", None)
    if ch is None:
        return False
    try:
        return bool(getattr(ch, "is_connected", lambda: False)())
    except Exception:
        return False


# --------------------------------------------------------------------------------------------- replication status


@dataclass(frozen=True)
class ReplicationStatus:
    """How far ClickHouse has caught up for one tenant."""

    replicated_seq: int
    committed_seq: int
    #: Oldest event_time among rows not yet replicated; None when nothing is pending.
    frontier: datetime | None
    #: True when the frontier could not be determined (no watermark yet, too far behind, probe failed).
    unknown: bool
    lag_seconds: float | None

    def covers(self, end: datetime) -> bool:
        """True when ClickHouse holds every row with event_time < ``end``."""
        if self.unknown or self.replicated_seq <= 0:
            return False
        return self.frontier is None or self.frontier >= end


UNKNOWN_STATUS = ReplicationStatus(0, 0, None, True, None)

_status_lock = threading.Lock()
_status_cache: dict[tuple[str, str], tuple[float, ReplicationStatus]] = {}


def reset_replication_status_cache() -> None:
    with _status_lock:
        _status_cache.clear()


def _as_utc(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    raw = str(value).strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00").replace(" ", "T", 1))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _tenant_values(tenant_id: str) -> list[str]:
    return [DEFAULT_TENANT_ID, "default"] if tenant_id == DEFAULT_TENANT_ID else [tenant_id]


def _probe_status(storage: Any, tenant_id: str, watermark: dict[str, Any]) -> ReplicationStatus:
    tenant_id = normalize_tenant_id(tenant_id)
    replicated = int(watermark.get("replicated_seq") or 0)
    committed = int(watermark.get("committed_seq") or watermark.get("ingest_seq") or 0)
    if replicated <= 0:
        return ReplicationStatus(replicated, committed, None, True, None)
    if replicated >= committed:
        return ReplicationStatus(replicated, committed, None, False, 0.0)

    pg = getattr(storage, "pg", storage)
    if not callable(getattr(pg, "connection", None)):
        return ReplicationStatus(replicated, committed, None, True, None)
    max_gap = _env_int("INSIEDR_CH_ROUTE_MAX_LAG_SEQ", 5000)
    frontier: datetime | None = None
    unknown = False
    lag: float | None = None
    now = datetime.now(timezone.utc)
    tvals = _tenant_values(tenant_id)
    try:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            if committed - replicated <= max_gap:
                # Bounded by the (tenant_id, ingest_seq) index: only the not-yet-replicated rows are read.
                placeholders = ",".join("%s" for _ in tvals)
                cur.execute(
                    "SELECT MIN(COALESCE(event_time, collector_collected_at)), MIN(ingested_at) "
                    f"FROM collector_results WHERE tenant_id IN ({placeholders}) "
                    "AND ingest_seq > %s AND ingest_seq <= %s",
                    (*tvals, replicated, committed),
                )
                row = cur.fetchone()
                if row and row[0] is not None:
                    frontier = _as_utc(row[0])
                    unknown = frontier is None
                    oldest_ingest = _as_utc(row[1])
                    if oldest_ingest is not None:
                        lag = max(0.0, (now - oldest_ingest).total_seconds())
                elif row:
                    # Sequences in the gap had no rows for this tenant (aborted or filtered payloads).
                    lag = 0.0
            else:
                unknown = True
            if lag is None:
                try:
                    cur.execute(
                        "SELECT MIN(created_at) FROM clickhouse_outbox "
                        "WHERE status IN ('pending', 'processing') AND tenant_id = %s",
                        (tenant_id,),
                    )
                    row = cur.fetchone()
                    oldest = _as_utc(row[0]) if row else None
                    if oldest is not None:
                        lag = max(0.0, (now - oldest).total_seconds())
                except Exception:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
    except Exception as exc:
        logger.debug("Replication frontier probe failed for %s: %s", tenant_id, exc)
        return ReplicationStatus(replicated, committed, None, True, None)
    return ReplicationStatus(replicated, committed, frontier, unknown, lag)


def replication_status(storage: Any, tenant_id: str, watermark: dict[str, Any]) -> ReplicationStatus:
    """Replication status for a tenant, cached per storage for ``INSIEDR_ROUTE_STATUS_CACHE_SECONDS`` (3 s)."""
    from server.services.live_query_cache import storage_cache_token

    tid = normalize_tenant_id(tenant_id)
    ttl = _env_float("INSIEDR_ROUTE_STATUS_CACHE_SECONDS", 3.0)
    key = (storage_cache_token(storage), tid)
    now = time.monotonic()
    replicated = int(watermark.get("replicated_seq") or 0)
    with _status_lock:
        hit = _status_cache.get(key)
        if hit is not None and now - hit[0] <= ttl and hit[1].replicated_seq == replicated:
            return hit[1]
    status = _probe_status(storage, tid, watermark)
    with _status_lock:
        _status_cache[key] = (now, status)
        if len(_status_cache) > 1024:
            _status_cache.pop(next(iter(_status_cache)))
    return status


# --------------------------------------------------------------------------------------------- decisions


@dataclass(frozen=True)
class RouteDecision:
    backend: str  # postgres | clickhouse | hybrid
    reason: str
    #: hybrid only: ClickHouse serves [start, split), PostgreSQL serves [split, end).
    split: datetime | None = None
    #: True when a request that would have gone to ClickHouse runs on PostgreSQL instead (strict limits apply).
    fallback: bool = False


def decide(
    kind: str,
    plan: dict[str, Any],
    *,
    mode: str,
    ch_available: bool,
    status: ReplicationStatus,
    now: datetime | None = None,
    window: timedelta | None = None,
    cursor_backend: str | None = None,
) -> RouteDecision:
    """Pick the backend for one request. ``kind`` is search, tail, histogram, facets or detail."""
    if mode == PG:
        return RouteDecision(PG, "forced_postgres")
    if mode == CH:
        return RouteDecision(CH, "forced_clickhouse")
    if kind == "tail":
        return RouteDecision(PG, "tail")
    if cursor_backend in (PG, CH):
        # A paginated query stays on the backend of its first page: event ids and keyset positions differ
        # between the stores, so a cursor cannot cross the boundary.
        return RouteDecision(cursor_backend, "cursor_pinned")
    if not ch_available:
        return RouteDecision(PG, "clickhouse_unavailable")

    current = now or datetime.now(timezone.utc)
    hot_start = current - (window if window is not None else hot_window())
    start: datetime = plan["start_time"]
    end: datetime = plan["end_time"]
    overlaps_hot = end > hot_start

    if kind == "search":
        payload_search = plan.get("search_scope") == "payload" and bool(plan.get("search"))
        if payload_search:
            if status.covers(end):
                return RouteDecision(CH, "payload_search")
            return RouteDecision(PG, "replication_behind", fallback=True)
        if overlaps_hot:
            return RouteDecision(PG, "hot_window")
        if status.covers(end):
            return RouteDecision(CH, "cold_range")
        return RouteDecision(PG, "replication_behind", fallback=True)

    if kind in ("histogram", "facets"):
        if (end - start) <= (window if window is not None else hot_window()):
            return RouteDecision(PG, "short_range")
        if not overlaps_hot:
            if status.covers(end):
                return RouteDecision(CH, "cold_range")
            return RouteDecision(PG, "replication_behind", fallback=True)
        split = max(start, hot_start)
        if split <= start:
            return RouteDecision(PG, "hot_window")
        if status.covers(split):
            return RouteDecision(HYBRID, "cold_plus_hot", split=split)
        return RouteDecision(PG, "replication_behind", fallback=True)

    return RouteDecision(PG, "default")


def pg_fallback_limit(limit: int) -> int:
    """Strict page size for searches that fell back from ClickHouse to PostgreSQL."""
    return max(1, min(int(limit), _env_int("INSIEDR_PG_FALLBACK_MAX_LIMIT", 100)))


def pg_fallback_statement_timeout_ms() -> int:
    return _env_int("INSIEDR_PG_FALLBACK_TIMEOUT_MS", 5000)


def replication_lag_meta(status: ReplicationStatus) -> float | None:
    return None if status.lag_seconds is None else round(float(status.lag_seconds), 1)
