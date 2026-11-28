"""Phase L3: in-process single-flight caches for live telemetry queries, plus in-memory tenant watermarks.

Every open dashboard re-runs its live first page (``POST /events/search``) or tail (``GET /events/tail``) after each
``telemetry.available`` notification. Without sharing, ten dashboards cause ten identical database queries.

* :class:`SingleFlightCache` lets concurrent identical requests wait on one in-flight query and reuses the result
  for a short TTL. Entries are LRU-bounded and expired entries are swept on every insert.
* Entries remember the committed watermark (``basis_seq``) their query ran against. An entry or in-flight query
  older than the last ``telemetry.available`` this process announced for the tenant is not reused, so a dashboard
  reacting to a notification always sees at least the announced rows.
* :class:`LiveWatermarkCache` serves ``read_tenant_watermark`` results from memory. A background thread refreshes
  recently read tenants from PostgreSQL every few seconds; this process's own commits are seen at once through
  ``watermark_tracker``. A cold or stale entry falls back to the database read.

The backend runs one uvicorn worker, so in-process state is shared by every request. Everything here is thread
safe because searches run in ``anyio.to_thread`` worker threads.
"""
from __future__ import annotations

import collections
import hashlib
import itertools
import json
import logging
import os
import threading
import time
import uuid
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from server.security.tenant_scope import normalize_tenant_id
from server.storage.watermark import read_tenant_watermark, watermark_tracker

logger = logging.getLogger("insiedr.services.live_cache")

#: A request whose ``time_range.end`` is within this many seconds of the server clock is a "live window" request:
#: its key uses the window length instead of the exact timestamps, which differ by milliseconds per dashboard.
LIVE_WINDOW_TOLERANCE_SECONDS = 5.0
#: How long a request waits for another thread's identical query before running its own.
FLIGHT_WAIT_TIMEOUT_SECONDS = 30.0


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


def live_window_seconds(plan: dict[str, Any], now: datetime | None = None) -> int | None:
    """Window length in whole seconds if the plan's range ends "now" (within tolerance), else None."""
    end = plan.get("end_time")
    start = plan.get("start_time")
    if not isinstance(end, datetime) or not isinstance(start, datetime):
        return None
    current = now or datetime.now(timezone.utc)
    if abs((end - current).total_seconds()) > LIVE_WINDOW_TOLERANCE_SECONDS:
        return None
    return int(round((end - start).total_seconds()))


_token_lock = threading.Lock()


def storage_cache_token(storage: Any) -> str:
    """A token unique to one storage object, so two storages (tests, a RAM wrapper) never share live entries."""
    token = getattr(storage, "_insiedr_live_cache_token", None)
    if isinstance(token, str):
        return token
    with _token_lock:
        token = getattr(storage, "_insiedr_live_cache_token", None)
        if not isinstance(token, str):
            token = uuid.uuid4().hex
            try:
                setattr(storage, "_insiedr_live_cache_token", token)
            except Exception:
                return f"id-{id(storage)}"
    return token


def cache_key(prefix: str, parts: dict[str, Any]) -> str:
    """Stable key; the tenant stays in clear text so entries can never be shared across tenants."""
    raw = json.dumps(parts, sort_keys=True, default=str)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return f"live:{prefix}:{parts.get('tenant', '')}:{digest}"


# ==============================================================================
# Announcement generations (telemetry.available)
# ==============================================================================

_announced_lock = threading.Lock()
_announced: dict[str, int] = {}
_announce_counter = itertools.count(1)
_MAX_ANNOUNCED_TENANTS = 1024


def note_announced_watermark(tenant_id: str, watermark: Any = None) -> None:
    """Called for every ``telemetry.available`` sent to dashboards: older live entries of the tenant go stale.

    Values come from one process-wide counter, so they only grow, even for a tenant evicted and re-added.
    """
    tid = normalize_tenant_id(tenant_id)
    with _announced_lock:
        if tid not in _announced and len(_announced) >= _MAX_ANNOUNCED_TENANTS:
            _announced.pop(next(iter(_announced)))
        _announced[tid] = next(_announce_counter)


def announced_generation(tenant_id: str) -> int:
    with _announced_lock:
        return _announced.get(normalize_tenant_id(tenant_id), 0)


# ==============================================================================
# Single-flight + TTL cache
# ==============================================================================


@dataclass
class _Flight:
    generation: int
    done: threading.Event = field(default_factory=threading.Event)
    value: Any = None
    error: BaseException | None = None


class SingleFlightCache:
    """Bounded LRU cache whose misses are computed once even when many threads ask at the same time.

    ``generation`` is the tenant's announcement generation when the request arrived. Entries and in-flight queries
    that started under an older generation (before the latest ``telemetry.available``) are not reused, so a
    dashboard reacting to a notification always gets a query that started after it. Stored values are shared
    between callers and must be treated as read-only.
    """

    def __init__(self, name: str, ttl: float, max_entries: int) -> None:
        self.name = name
        self.ttl = float(ttl)
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        # key -> (expires_at, generation, value)
        self._entries: collections.OrderedDict[str, tuple[float, int, Any]] = collections.OrderedDict()
        self._flights: dict[str, _Flight] = {}
        self.counts: dict[str, int] = {"hit": 0, "miss": 0, "coalesced": 0, "stale": 0, "evicted": 0}

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def reset_counts(self) -> None:
        with self._lock:
            for k in self.counts:
                self.counts[k] = 0

    def _sweep_locked(self, now: float) -> None:
        expired = [k for k, (exp, _g, _v) in self._entries.items() if exp <= now]
        for k in expired:
            del self._entries[k]
        while len(self._entries) >= self.max_entries:
            self._entries.popitem(last=False)
            self.counts["evicted"] += 1

    def get_or_compute(
        self,
        key: str,
        compute: Callable[[], Any],
        *,
        generation: int = 0,
        ttl: float | None = None,
    ) -> tuple[Any, str]:
        """Return ``(value, status)``: ``hit``, ``coalesced`` (waited on an identical running query) or ``miss``."""
        life = self.ttl if ttl is None else float(ttl)
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                exp, gen, value = entry
                if exp > now and gen >= generation:
                    self._entries.move_to_end(key)
                    self.counts["hit"] += 1
                    return value, "hit"
                del self._entries[key]
                if exp > now:
                    self.counts["stale"] += 1
            flight = self._flights.get(key)
            if flight is not None and flight.generation >= generation:
                leader = False
            else:
                if flight is not None:
                    self.counts["stale"] += 1  # started before the latest announcement: run a newer query
                flight = _Flight(generation)
                self._flights[key] = flight
                leader = True

        if not leader:
            if flight.done.wait(FLIGHT_WAIT_TIMEOUT_SECONDS):
                with self._lock:
                    self.counts["coalesced"] += 1
                if flight.error is not None:
                    raise flight.error
                return flight.value, "coalesced"
            flight = _Flight(generation)  # the leader is stuck: query ourselves rather than wait forever

        try:
            value = compute()
        except BaseException as exc:
            flight.error = exc
            with self._lock:
                if self._flights.get(key) is flight:
                    del self._flights[key]
                self.counts["miss"] += 1
            flight.done.set()
            raise
        flight.value = value
        with self._lock:
            if self._flights.get(key) is flight:
                del self._flights[key]
            self.counts["miss"] += 1
            if life > 0:
                now = time.monotonic()
                current = self._entries.get(key)
                if current is None or current[1] <= generation:
                    self._entries.pop(key, None)
                    self._sweep_locked(now)
                    self._entries[key] = (now + life, generation, value)
        flight.done.set()
        return value, "miss"


# ==============================================================================
# In-memory tenant watermarks
# ==============================================================================


class LiveWatermarkCache:
    """``read_tenant_watermark`` from memory, refreshed in the background, falling back to the database."""

    def __init__(self, refresh_seconds: float = 3.0, max_age: float | None = None, max_tenants: int = 256) -> None:
        self.refresh_seconds = max(0.5, float(refresh_seconds))
        self.max_age = float(max_age) if max_age is not None else max(10.0, 3 * self.refresh_seconds)
        self.max_tenants = max(1, int(max_tenants))
        self.idle_drop_seconds = 600.0
        self._lock = threading.Lock()
        # tenant -> [refreshed_at, last_read_at, storage_ref, data]
        self._entries: collections.OrderedDict[str, list[Any]] = collections.OrderedDict()
        self.counts: dict[str, int] = {"memory": 0, "database": 0, "refresh": 0}
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    @staticmethod
    def _ref(storage: Any) -> Callable[[], Any]:
        try:
            return weakref.ref(storage)
        except TypeError:
            return lambda: storage

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def reset_counts(self) -> None:
        with self._lock:
            for k in self.counts:
                self.counts[k] = 0

    def _store(self, tid: str, storage: Any, data: dict[str, Any], *, read: bool) -> None:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(tid)
            last_read = now if read or entry is None else entry[1]
            self._entries[tid] = [now, last_read, self._ref(storage), dict(data)]
            self._entries.move_to_end(tid)
            while len(self._entries) > self.max_tenants:
                self._entries.popitem(last=False)

    @staticmethod
    def _merge(data: dict[str, Any], tid: str) -> dict[str, Any]:
        """Combine the refreshed database values with this process's in-memory commits."""
        out = dict(data)
        committed = max(int(out.get("committed_seq") or 0), watermark_tracker.current(tid))
        out["committed_seq"] = committed
        if out.get("backend") == "clickhouse":
            replicated = int(out.get("replicated_seq") or 0)
            effective = replicated if replicated > 0 else committed
        else:
            effective = committed
        out["ingest_seq"] = effective
        out["watermark"] = f"commit-{effective}"
        return out

    def read(self, storage: Any, tenant_id: str) -> dict[str, Any]:
        tid = normalize_tenant_id(tenant_id)
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(tid)
            if entry is not None and entry[2]() is storage and now - entry[0] <= self.max_age:
                entry[1] = now
                self.counts["memory"] += 1
                data = entry[3]
            else:
                data = None
        if data is not None:
            return self._merge(data, tid)
        fresh = read_tenant_watermark(storage, tid)
        with self._lock:
            self.counts["database"] += 1
        self._store(tid, storage, fresh, read=True)
        return self._merge(fresh, tid)

    def peek_committed(self, storage: Any, tenant_id: str) -> int:
        """Committed watermark from memory only (tracker plus the last refresh, if any); never queries."""
        tid = normalize_tenant_id(tenant_id)
        committed = watermark_tracker.current(tid)
        with self._lock:
            entry = self._entries.get(tid)
            if entry is not None and entry[2]() is storage:
                entry[1] = time.monotonic()
                self.counts["memory"] += 1
                committed = max(committed, int(entry[3].get("committed_seq") or 0))
        return committed

    def refresh_once(self) -> int:
        """Re-read every recently used tenant from the database. Returns how many were refreshed."""
        now = time.monotonic()
        with self._lock:
            for tid in [t for t, e in self._entries.items() if now - e[1] > self.idle_drop_seconds]:
                del self._entries[tid]
            targets = [(tid, e[2]()) for tid, e in self._entries.items()]
        done = 0
        for tid, storage in targets:
            if storage is None:
                with self._lock:
                    self._entries.pop(tid, None)
                continue
            try:
                fresh = read_tenant_watermark(storage, tid)
            except Exception:
                logger.debug("Watermark refresh failed for tenant %s", tid, exc_info=True)
                continue
            self._store(tid, storage, fresh, read=False)
            done += 1
        if done:
            with self._lock:
                self.counts["refresh"] += done
        return done

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def _run() -> None:
            while not self._stop.wait(self.refresh_seconds):
                try:
                    self.refresh_once()
                except Exception:
                    logger.debug("Watermark refresher iteration failed", exc_info=True)

        self._thread = threading.Thread(target=_run, name="insiedr-watermark-refresher", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout)
        self._thread = None


# ==============================================================================
# Process-wide instances
# ==============================================================================

LIVE_CACHE_SECONDS = _env_float("INSIEDR_LIVE_CACHE_SECONDS", 1.0)
LIVE_AGGREGATE_CACHE_SECONDS = _env_float("INSIEDR_LIVE_AGGREGATE_CACHE_SECONDS", 15.0)
LIVE_CACHE_MAX_ENTRIES = _env_int("INSIEDR_LIVE_CACHE_MAX_ENTRIES", 64)

live_search_cache = SingleFlightCache("search", LIVE_CACHE_SECONDS, LIVE_CACHE_MAX_ENTRIES)
live_tail_cache = SingleFlightCache("tail", LIVE_CACHE_SECONDS, LIVE_CACHE_MAX_ENTRIES)
live_aggregate_cache = SingleFlightCache("aggregate", LIVE_AGGREGATE_CACHE_SECONDS, LIVE_CACHE_MAX_ENTRIES)
live_watermarks = LiveWatermarkCache(
    refresh_seconds=_env_float("INSIEDR_WATERMARK_REFRESH_SECONDS", 3.0),
)

ALL_CACHES = (live_search_cache, live_tail_cache, live_aggregate_cache)


def reset_live_caches() -> None:
    """Clear entries and counters (tests and storage swaps)."""
    for c in ALL_CACHES:
        c.clear()
        c.reset_counts()
    live_watermarks.clear()
    live_watermarks.reset_counts()
    with _announced_lock:
        _announced.clear()


def _clear_entries() -> None:
    for c in ALL_CACHES:
        c.clear()


try:  # api_cache.clear() means "drop cached query results"; it drops the live entries too.
    from server.api.cache import api_cache as _api_cache

    _api_cache.add_clear_listener(_clear_entries)
except Exception:  # pragma: no cover - cache module without listener support
    pass


def render_prometheus_lines() -> list[str]:
    lines = [
        "# HELP insiedr_live_cache_requests_total Live query cache lookups. miss = this request ran the database "
        "query; coalesced = waited on an identical in-flight query; stale = entry older than the announced watermark.",
        "# TYPE insiedr_live_cache_requests_total counter",
    ]
    for c in ALL_CACHES:
        with c._lock:
            snapshot = dict(c.counts)
        for result in ("hit", "miss", "coalesced", "stale"):
            lines.append(f'insiedr_live_cache_requests_total{{cache="{c.name}",result="{result}"}} {snapshot[result]}')
    lines += ["# TYPE insiedr_live_cache_evictions_total counter"]
    lines += [f'insiedr_live_cache_evictions_total{{cache="{c.name}"}} {c.counts["evicted"]}' for c in ALL_CACHES]
    lines += ["# TYPE insiedr_live_cache_entries gauge"]
    lines += [f'insiedr_live_cache_entries{{cache="{c.name}"}} {len(c)}' for c in ALL_CACHES]
    with live_watermarks._lock:
        wm = dict(live_watermarks.counts)
    lines += [
        "# HELP insiedr_watermark_reads_total Tenant watermark reads served from memory or the database, and "
        "background refreshes.",
        "# TYPE insiedr_watermark_reads_total counter",
        f'insiedr_watermark_reads_total{{source="memory"}} {wm["memory"]}',
        f'insiedr_watermark_reads_total{{source="database"}} {wm["database"]}',
        f'insiedr_watermark_reads_total{{source="refresh"}} {wm["refresh"]}',
    ]
    return lines
