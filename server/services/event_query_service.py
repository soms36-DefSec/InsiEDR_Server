"""Authoritative tenant-scoped, snapshot-pinned, cursor-paginated event query service."""
from __future__ import annotations

import hashlib
import json
import logging
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from server.api.cache import api_cache
from server.api.deps import DashboardPrincipal
from server.api.errors import (
    AnalyticsUnavailableError,
    ForbiddenError,
    NotFoundError,
    QueryTimeoutError,
    ServiceUnavailableError,
    ValidationError,
)
from server.security.tenant_scope import DEFAULT_TENANT_ID, assert_tenant_access, normalize_tenant_id
from server.services.event_normalization import extract_soc_fields
from server.services.filter_compiler import (
    EVENT_TYPE_COLLECTOR_TERMS,
    EventAggregateRequest,
    EventSearchRequest,
    collector_names_for_event_type,
    compile_search_plan,
)
from server.monitoring.ingestion_metrics import ingestion_metrics
from server.services.query_scheduler import query_scheduler
from server.services.snapshot_service import issue_snapshot_token, verify_snapshot_token
from server.services import telemetry_router as router
from server.storage.telemetry_cursor import (
    decode_cursor_with_snapshot,
    encode_cursor,
    filter_key,
    peek_cursor_backend,
)
from server.storage.telemetry_projection import IDENTITY_SCHEMA_COLUMNS, PROJECTION_COLUMNS
from server.services.live_query_cache import (
    announced_generation,
    cache_key as live_cache_key,
    live_aggregate_cache,
    live_search_cache,
    live_tail_cache,
    live_watermarks,
    live_window_seconds,
    storage_cache_token,
)

logger = logging.getLogger("insiedr.services.event_query")


def _utc_iso(value: Any) -> str:
    if isinstance(value, datetime):
        dt = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    raw = str(value or "").strip().replace(" ", "T")
    if not raw:
        return ""
    if raw.endswith("Z") or "+" in raw[10:] or "-" in raw[10:]:
        return raw
    return raw + "Z"


def _tenant_values_for_query(tenant_id: str) -> list[str]:
    if tenant_id == DEFAULT_TENANT_ID:
        return [DEFAULT_TENANT_ID, "default"]
    return [tenant_id]


def _normalize_severity_sql_pg() -> str:
    return (
        "CASE "
        "WHEN LOWER(cr.status) IN ('critical', 'tampered') THEN 90 "
        "WHEN LOWER(cr.status) IN ('error', 'failed') THEN 70 "
        "WHEN LOWER(cr.status) = 'warning' THEN 45 "
        "ELSE 10 END"
    )


def _table_has_column(cur: Any, table_name: str, col_name: str, is_sqlite: bool) -> bool:
    try:
        if is_sqlite:
            cur.execute(f"PRAGMA table_info({table_name})")
            return col_name.lower() in {r[1].lower() for r in cur.fetchall()}
        cur.execute(
            "SELECT 1 FROM information_schema.columns WHERE table_name = %s AND column_name = %s",
            (table_name, col_name),
        )
        return bool(cur.fetchone())
    except Exception:
        return False


TAIL_MAX_LIMIT = 500
#: Per-side row limit for facets merged from ClickHouse (cold) and PostgreSQL (hot window).
HYBRID_FACET_INNER_LIMIT = 200
_ROLLUP_STATE_TTL_S = 300.0
_INTERVAL_SECONDS = {"1m": 60, "5m": 300, "10m": 600, "15m": 900, "1h": 3600, "2h": 7200, "1d": 86400}


def _bucket_floor(value: Any, interval: str) -> str:
    """Floor a bucket timestamp to the interval grid (epoch-aligned, like ClickHouse toStartOfInterval)."""
    raw = str(value or "").strip().replace(" ", "T")
    if not raw:
        return raw
    if len(raw) == 10:
        raw += "T00:00:00"
    elif len(raw) == 13:
        raw += ":00:00"
    elif len(raw) == 16:
        raw += ":00"
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw if raw.endswith("Z") else raw + "Z"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    step = _INTERVAL_SECONDS.get(interval, 60)
    epoch = int(dt.timestamp()) // step * step
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _merge_buckets(*parts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    totals: dict[str, int] = {}
    for part in parts:
        for b in part:
            totals[b["timestamp"]] = totals.get(b["timestamp"], 0) + int(b["count"])
    return [{"timestamp": t, "count": c} for t, c in sorted(totals.items())]


def _merge_facet_lists(cold: list[dict[str, Any]], hot: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    totals: dict[str, int] = {}
    for entry in list(cold) + list(hot):
        totals[entry["value"]] = totals.get(entry["value"], 0) + int(entry["count"])
    ranked = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return [{"value": v, "count": c} for v, c in ranked]


def _is_uuid(value: str) -> bool:
    try:
        UUID(value)
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def _apply_statement_timeout(cur: Any, is_sqlite: bool, timeout_ms: int | None) -> None:
    """Strict limit for PostgreSQL fallbacks; SET LOCAL ends with the transaction (connections roll back)."""
    if timeout_ms and not is_sqlite:
        cur.execute(f"SET LOCAL statement_timeout = {int(timeout_ms)}")


def _raise_if_pg_timeout(exc: Exception) -> None:
    msg = str(exc).lower()
    if "statement timeout" in msg or "canceling statement" in msg:
        raise QueryTimeoutError(
            "Analytics replica is catching up and the PostgreSQL fallback hit its time limit; "
            "select a narrower time range or retry shortly",
            status_code=504,
        ) from exc
_SCHEMA_CACHE_ATTR = "_insiedr_event_query_schema"
_PROJECTION_PROBE_TTL_S = 60.0


def _is_sqlite_cursor(cur: Any) -> bool:
    raw_cur = getattr(cur, "_cursor", cur)
    return type(raw_cur).__module__.startswith("sqlite3") or hasattr(cur, "_adapt_sql")


def _schema_cache(pg: Any) -> dict[str, Any]:
    """Per-storage-object cache (one storage per process in production) for schema probes."""
    cache = getattr(pg, "__dict__", {}).get(_SCHEMA_CACHE_ATTR)
    if cache is None:
        cache = {}
        try:
            setattr(pg, _SCHEMA_CACHE_ATTR, cache)
        except Exception:
            pass
    return cache


def _collector_results_schema(pg: Any, cur: Any, is_sqlite: bool) -> dict[str, bool]:
    """Which optional collector_results columns exist; probed once per storage object, not per request."""
    cache = _schema_cache(pg)
    schema = cache.get("collector_results")
    if schema is None:
        try:
            if is_sqlite:
                cur.execute("PRAGMA table_info(collector_results)")
                cols = {str(r[1]).lower() for r in cur.fetchall()}
            else:
                cur.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = 'collector_results'"
                )
                cols = {str(r[0]).lower() for r in cur.fetchall()}
        except Exception:
            cols = set()
            try:
                cur.connection.rollback()
            except Exception:
                pass
        schema = {
            "tenant": "tenant_id" in cols,
            "seq": "ingest_seq" in cols,
            "projection": all(c in cols for c in PROJECTION_COLUMNS),
            "identity": all(c in cols for c in IDENTITY_SCHEMA_COLUMNS),
        }
        if cols:
            cache["collector_results"] = schema
    return schema


def _projection_complete(pg: Any, cur: Any) -> bool:
    """True once no collector_results row is waiting for the projection backfill.

    Backed by the partial index idx_collector_results_event_time_pending (migration 023), so the probe is a single
    index page once the backfill is done. Re-checked at most once a minute; it only ever flips to True.
    """
    cache = _schema_cache(pg)
    if cache.get("projection_complete"):
        return True
    now = time.monotonic()
    checked = cache.get("projection_checked_at")
    if checked is not None and now - checked < _PROJECTION_PROBE_TTL_S:
        return False
    try:
        cur.execute("SELECT 1 FROM collector_results WHERE event_time IS NULL LIMIT 1")
        complete = cur.fetchone() is None
    except Exception:
        complete = False
    cache["projection_checked_at"] = now
    if complete:
        cache["projection_complete"] = True
    return complete


class EventQueryService:
    """Executes bounded SOC queries across ClickHouse or PostgreSQL with tenant isolation."""

    def __init__(self, storage: Any) -> None:
        if storage is None:
            raise ServiceUnavailableError("Telemetry storage is unavailable", status_code=503)
        self.storage = storage
        #: postgres | clickhouse | auto (INSIEDR_TELEMETRY_READ_BACKEND); auto routes per request (audit L2).
        self.mode = router.read_mode(storage)
        self.backend = self.mode

    def _route(
        self,
        kind: str,
        plan: dict[str, Any],
        watermark: dict[str, Any],
        cursor_backend: str | None = None,
    ) -> tuple[router.RouteDecision, router.ReplicationStatus]:
        ch_ok = router.clickhouse_available(self.storage)
        status = router.UNKNOWN_STATUS
        if ch_ok and self.mode != router.PG and kind != "tail":
            status = router.replication_status(self.storage, plan["tenant_id"], watermark)
        decision = router.decide(
            kind, plan, mode=self.mode, ch_available=ch_ok, status=status, cursor_backend=cursor_backend
        )
        return decision, status

    @staticmethod
    def _route_meta(
        decision: router.RouteDecision, status: router.ReplicationStatus, backend: str | None = None
    ) -> dict[str, Any]:
        return {
            "backend": backend or decision.backend,
            "replication_lag_seconds": router.replication_lag_meta(status),
            "route_reason": decision.reason,
            "fallback": decision.fallback,
        }

    def _cache_key(
        self,
        prefix: str,
        principal: DashboardPrincipal,
        plan: dict[str, Any],
        snapshot_seq: int,
        backend: str | None = None,
    ) -> str:
        raw = json.dumps(
            {
                "tenant": principal.tenant_id,
                "plan": {k: v for k, v in plan.items() if k != "workload"},
                "seq": snapshot_seq,
                # The backend chosen for this request, not just the mode: a PostgreSQL result must never answer a
                # ClickHouse-routed request, or the other way round (L2).
                "backend": backend or self.backend,
                "mode": self.mode,
            },
            sort_keys=True,
            default=str,
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
        rev = getattr(type(self.storage), "cache_revision", 0)
        return f"v1:{prefix}:{principal.tenant_id}:{rev}:{digest}"

    def _live_key(
        self,
        prefix: str,
        principal: DashboardPrincipal,
        plan: dict[str, Any],
        *,
        backend: str | None = None,
        **extra: Any,
    ) -> str:
        """Key for the shared live caches: tenant and normalized filters, never exact timestamps.

        ``backend`` is the backend routed for this request (L2), so entries never cross PostgreSQL/ClickHouse.
        """
        dropped = {"start_time", "end_time", "cursor", "snapshot", "workload"}
        parts = {
            "tenant": principal.tenant_id,
            "plan": {k: v for k, v in plan.items() if k not in dropped},
            "backend": backend or self.backend,
            "mode": self.mode,
            "rev": getattr(type(self.storage), "cache_revision", 0),
            "storage": storage_cache_token(self.storage),
        }
        parts.update(extra)
        return live_cache_key(prefix, parts)

    def search_events(
        self,
        principal: DashboardPrincipal,
        req: EventSearchRequest,
        *,
        query_id: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        plan = compile_search_plan(principal, req)
        tenant_id = plan["tenant_id"]

        # Read the announcement generation before the watermark: an entry tagged with generation g then holds
        # every row announced up to g.
        generation = announced_generation(tenant_id)
        watermark = live_watermarks.read(self.storage, tenant_id)
        latest_seq = int(watermark["ingest_seq"])

        if plan["snapshot"]:
            snapshot_seq = verify_snapshot_token(plan["snapshot"], tenant_id)
        else:
            snapshot_seq = latest_seq

        fkey = filter_key(
            tenant_id=tenant_id,
            start=plan["start_time"].isoformat(),
            end=plan["end_time"].isoformat(),
            endpoint_ids=plan["endpoint_ids"],
            event_types=plan["event_types"],
            severity_min=plan["severity_min"],
            statuses=plan["statuses"],
            user_name=plan["user_name"],
            hostname=plan["hostname"],
            process_name=plan["process_name"],
            search=plan["search"],
            search_scope=plan["search_scope"],
            sort=plan["sort"],
        )

        # L2: pick PostgreSQL or ClickHouse. A cursor pins the query to the backend of its first page.
        cursor_backend = peek_cursor_backend(plan["cursor"]) if plan["cursor"] else None
        decision, rstatus = self._route("search", plan, watermark, cursor_backend)
        if decision.fallback:
            # ClickHouse cannot serve this range yet: PostgreSQL answers with a strict page size and time limit.
            plan = dict(plan, limit=router.pg_fallback_limit(plan["limit"]))

        window = None if plan["cursor"] or plan["snapshot"] else live_window_seconds(plan)
        if window is not None:
            # Live first page (L3): one shared query per tenant + filter + window length, reused for ~1 s.
            key = self._live_key("search", principal, plan, backend=decision.backend, window=window)
            shared, status = live_search_cache.get_or_compute(
                key,
                lambda: self._execute_search(
                    plan, watermark, snapshot_seq, None, fkey, t0, decision, rstatus, query_id=query_id
                ),
                generation=generation,
            )
            return self._personalize_live_page(shared, status, fkey, tenant_id, t0)

        cursor_pos = None
        if plan["cursor"]:
            try:
                c_ts, c_id, c_snap = decode_cursor_with_snapshot(
                    plan["cursor"],
                    decision.backend,
                    fkey,
                    expected_tenant_id=tenant_id,
                )
            except ValueError as exc:
                raise ValidationError(str(exc), status_code=422) from exc
            if c_snap is not None and not plan["snapshot"]:
                snapshot_seq = c_snap
            cursor_pos = (c_ts, c_id)

        cache_key = self._cache_key("search", principal, plan, snapshot_seq, decision.backend)
        cached = api_cache.get(cache_key)
        if cached is not None:
            return cached

        response = self._execute_search(
            plan, watermark, snapshot_seq, cursor_pos, fkey, t0, decision, rstatus, query_id=query_id
        )
        ttl = 30.0 if plan["cursor"] or plan["snapshot"] else 3.0
        api_cache.set(cache_key, response, ttl=ttl)
        return response

    def _personalize_live_page(
        self, shared: dict[str, Any], status: str, fkey: str, tenant_id: str, t0: float
    ) -> dict[str, Any]:
        """Copy a shared live page for one requester: its own cursor binding and timing. Items stay shared."""
        meta = dict(shared["meta"])
        meta["cache"] = status
        if status != "miss":
            meta["query_time_ms"] = max(1, int((time.monotonic() - t0) * 1000))
        pagination = dict(shared["pagination"])
        items = shared["items"]
        if pagination.get("next_cursor") and items:
            # A cursor is bound to the requester's exact time range (filter key), which differs per dashboard.
            last = items[-1]
            pagination["next_cursor"] = encode_cursor(
                meta["backend"],
                fkey,
                last["event_time"],
                last["event_id"],
                snapshot_seq=meta["snapshot_seq"],
                tenant_id=tenant_id,
            )
        return {"items": items, "pagination": pagination, "meta": meta}

    def _execute_search(
        self,
        plan: dict[str, Any],
        watermark: dict[str, Any],
        snapshot_seq: int,
        cursor_pos: Any,
        fkey: str,
        t0: float,
        decision: router.RouteDecision,
        rstatus: router.ReplicationStatus,
        *,
        query_id: str | None = None,
    ) -> dict[str, Any]:
        tenant_id = plan["tenant_id"]
        latest_seq = int(watermark["ingest_seq"])
        backend = decision.backend
        with query_scheduler.admit(plan["workload"], storage=self.storage, query_id=query_id) as (policy, qid):
            if backend == router.CH:
                try:
                    items, has_more, partial = self._search_clickhouse(
                        plan, snapshot_seq, cursor_pos, fkey, policy.max_execution_time, policy.max_threads, qid
                    )
                except AnalyticsUnavailableError:
                    # auto mode: a first page falls back to PostgreSQL (strict limits). A ClickHouse cursor cannot
                    # continue on PostgreSQL (different ids and keyset), so later pages surface the error.
                    if self.mode != router.AUTO or cursor_pos is not None:
                        raise
                    logger.warning("ClickHouse search failed; serving this page from PostgreSQL")
                    backend = router.PG
                    decision = router.RouteDecision(router.PG, "clickhouse_error", fallback=True)
                    plan = dict(plan, limit=router.pg_fallback_limit(plan["limit"]))
                    items, has_more, partial = self._search_postgres(
                        plan, snapshot_seq, None, timeout_ms=router.pg_fallback_statement_timeout_ms()
                    )
            else:
                items, has_more, partial = self._search_postgres(
                    plan,
                    snapshot_seq,
                    cursor_pos,
                    timeout_ms=router.pg_fallback_statement_timeout_ms() if decision.fallback else None,
                )

        next_cursor = None
        if has_more and items:
            last = items[-1]
            next_cursor = encode_cursor(
                backend,
                fkey,
                last["event_time"],
                last["event_id"],
                snapshot_seq=snapshot_seq,
                tenant_id=tenant_id,
            )

        snapshot_token = plan["snapshot"] or issue_snapshot_token(tenant_id, snapshot_seq)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        ingestion_metrics.observe_query("search", backend, elapsed_ms / 1000.0)  # E2 / L2 latency by backend
        lag_ms = max(0, (latest_seq - snapshot_seq) * 50)
        if items:
            try:
                ev_dt = datetime.fromisoformat(items[0]["event_time"].replace("Z", "+00:00"))
                in_dt = datetime.fromisoformat(items[0]["ingest_time"].replace("Z", "+00:00"))
                lag_ms = max(0, int((in_dt - ev_dt).total_seconds() * 1000))
            except Exception:
                pass

        return {
            "items": items,
            "pagination": {
                "next_cursor": next_cursor,
                "has_more": has_more,
                "snapshot": snapshot_token,
            },
            "meta": {
                "query_time_ms": elapsed_ms,
                "partial": partial,
                "data_lag_ms": lag_ms,
                "snapshot_seq": snapshot_seq,
                "latest_seq": latest_seq,
                "watermark": watermark["watermark"],
                **self._route_meta(decision, rstatus, backend),
            },
        }

    def _search_clickhouse(
        self,
        plan: dict[str, Any],
        snapshot_seq: int,
        cursor_pos: tuple[str | None, str | int] | None,
        _fkey: str,
        max_execution_time: int,
        max_threads: int,
        query_id: str,
    ) -> tuple[list[dict[str, Any]], bool, bool]:
        ch = getattr(self.storage, "ch", None)
        if ch is None or not getattr(ch, "is_connected", lambda: False)():
            raise AnalyticsUnavailableError("ClickHouse analytics is unavailable")

        tenant_values = _tenant_values_for_query(plan["tenant_id"])
        params: dict[str, Any] = {
            "tenants": tuple(tenant_values),
            "start": plan["start_time"],
            "end": plan["end_time"],
            "limit": int(plan["limit"]) + 1,
        }
        # event_time drives the p_tenant_time projection (tenant_id, event_time, event_id); the equal timestamp
        # predicate prunes monthly partitions (migration 003).
        clauses = [
            "tenant_id IN %(tenants)s",
            "event_time >= %(start)s",
            "event_time < %(end)s",
            "timestamp >= %(start)s",
            "timestamp < %(end)s",
        ]
        if snapshot_seq > 0:
            params["snapshot_seq"] = snapshot_seq
            clauses.append("ingest_seq <= %(snapshot_seq)s")

        if plan["endpoint_ids"]:
            params["endpoint_ids"] = tuple(plan["endpoint_ids"])
            clauses.append("(agent_id IN %(endpoint_ids)s OR hostname IN %(endpoint_ids)s)")

        if plan["event_types"]:
            et_clauses = []
            for idx, et in enumerate(plan["event_types"]):
                terms = EVENT_TYPE_COLLECTOR_TERMS.get(et, (et,))
                term_checks = []
                for t_idx, term in enumerate(terms):
                    pname = f"et_{idx}_{t_idx}"
                    params[pname] = term
                    term_checks.append(f"positionCaseInsensitiveUTF8(collector_name, %({pname})s) > 0")
                et_clauses.append("(" + " OR ".join(term_checks) + ")")
            clauses.append("(" + " OR ".join(et_clauses) + ")")

        if plan.get("collector_names"):
            params["collector_names"] = tuple(plan["collector_names"])
            clauses.append("collector_name IN %(collector_names)s")

        if plan["severity_min"] > 0:
            params["severity_min"] = int(plan["severity_min"])
            clauses.append("severity >= %(severity_min)s")

        if plan["statuses"]:
            expanded: list[str] = []
            for st in plan["statuses"]:
                if st == "error":
                    expanded.extend(["error", "failed", "critical", "tampered"])
                else:
                    expanded.append(st)
            params["statuses"] = tuple(dict.fromkeys(expanded))
            clauses.append("lower(status) IN %(statuses)s")

        if plan["user_name"]:
            params["user_name"] = plan["user_name"]
            clauses.append("positionCaseInsensitiveUTF8(username, %(user_name)s) > 0")

        if plan["hostname"]:
            params["hostname"] = plan["hostname"]
            clauses.append("positionCaseInsensitiveUTF8(hostname, %(hostname)s) > 0")

        if plan["process_name"]:
            params["process_name"] = plan["process_name"]
            clauses.append("positionCaseInsensitiveUTF8(process_name, %(process_name)s) > 0")

        if plan["search"]:
            params["search"] = plan["search"]
            cols = ["hostname", "username", "collector_name", "process_name", "file_path", "summary_preview"]
            if plan["search_scope"] == "payload":
                cols.append("raw_payload_json")
            clauses.append("(" + " OR ".join(f"positionCaseInsensitiveUTF8({c}, %(search)s) > 0" for c in cols) + ")")

        desc = plan["sort"] != "event_time_asc"
        if cursor_pos is not None:
            c_ts, c_id = cursor_pos
            if c_ts is None:
                raise ValidationError("ClickHouse cursor requires timestamp", status_code=422)
            params["cursor_time"] = c_ts
            params["cursor_id"] = str(c_id)
            op = "<" if desc else ">"
            clauses.append(
                f"(event_time, event_id) {op} (parseDateTime64BestEffort(%(cursor_time)s, 3, 'UTC'), toUUID(%(cursor_id)s))"
            )

        order_dir = "DESC" if desc else "ASC"
        where = " WHERE " + " AND ".join(clauses)
        sql = (
            "SELECT event_id, payload_id, event_time AS timestamp, ingest_time, ingest_seq, agent_id, hostname, "
            "username, collector_name, status, event_action, severity, process_name, file_path, dest_ip, file_hash, "
            "process_guid, usb_device_id, correlation_id, summary_preview "
            f"FROM telemetry_events{where} "
            f"ORDER BY event_time {order_dir}, event_id {order_dir} "
            "LIMIT %(limit)s"
        )
        ch_settings = {
            "max_execution_time": max_execution_time,
            "max_threads": max_threads,
        }
        try:
            res = self._run_ch_query(ch, sql, params, ch_settings, query_id)
        except TimeoutError as exc:
            raise QueryTimeoutError(
                "Query exceeded execution limit; select a narrower time range or add filters",
                status_code=504,
            ) from exc
        except AnalyticsUnavailableError:
            raise
        except Exception as exc:
            msg = str(exc).lower()
            if "timeout" in msg or "exceeded" in msg:
                raise QueryTimeoutError(
                    "Query exceeded execution limit; select a narrower time range or add filters",
                    status_code=504,
                ) from exc
            raise AnalyticsUnavailableError("ClickHouse query failed") from exc

        rows = getattr(res, "result_rows", None) or []
        cols = getattr(res, "column_names", None) or []
        has_more = len(rows) > int(plan["limit"])
        rows = rows[: int(plan["limit"])]

        items: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for raw in rows:
            d = dict(zip(cols, raw))
            # At-least-once replication can leave a replayed row until ReplacingMergeTree merges it away;
            # duplicates share (event_time, event_id), so they are adjacent and the keyset skips them across pages.
            eid = str(d.get("event_id") or "")
            if eid and eid in seen_ids:
                continue
            seen_ids.add(eid)
            ev_time = _utc_iso(d.get("timestamp"))
            in_time = _utc_iso(d.get("ingest_time")) or ev_time
            col_name = str(d.get("collector_name") or "")
            items.append(
                {
                    "event_id": str(d.get("event_id") or ""),
                    "payload_id": str(d.get("payload_id") or ""),
                    # ClickHouse's event_id is the canonical id. The versions are not in projection p_tenant_time and
                    # selecting them would disable it, so exports read them from the payload.
                    "canonical_event_id": eid,
                    "record_schema_version": None,
                    "agent_version": None,
                    "event_time": ev_time,
                    "ingest_time": in_time,
                    "ingest_seq": int(d.get("ingest_seq") or 0),
                    "endpoint_id": str(d.get("agent_id") or ""),
                    "hostname": str(d.get("hostname") or ""),
                    "user_name": str(d.get("username") or ""),
                    "event_type": col_name,
                    "event_action": str(d.get("event_action") or "observe"),
                    "severity": int(d.get("severity") or 10),
                    "process_name": str(d.get("process_name") or ""),
                    "file_path": str(d.get("file_path") or "") or None,
                    "dest_ip": str(d.get("dest_ip") or "") or None,
                    "file_hash": str(d.get("file_hash") or "") or None,
                    "process_guid": str(d.get("process_guid") or "") or None,
                    "usb_device_id": str(d.get("usb_device_id") or "") or None,
                    "correlation_id": str(d.get("correlation_id") or "") or None,
                    "status": str(d.get("status") or "success"),
                    "summary_preview": str(d.get("summary_preview") or ""),
                }
            )
        return items, has_more, False

    @staticmethod
    def _run_ch_query(
        ch: Any,
        sql: str,
        params: dict[str, Any],
        settings: dict[str, Any],
        query_id: str,
    ) -> Any:
        import inspect

        try:
            sig = inspect.signature(ch._query)
            kwargs: dict[str, Any] = {}
            if "settings" in sig.parameters:
                kwargs["settings"] = settings
            if "query_id" in sig.parameters:
                kwargs["query_id"] = query_id
            return ch._query(sql, params, **kwargs)
        except (TypeError, ValueError):
            return ch._query(sql, params)

    # ------------------------------------------------------------------ PostgreSQL live path (audit L1)

    @staticmethod
    def _pg_filter_clauses(
        plan: dict[str, Any],
        params: list[Any],
        *,
        projected: bool,
        complete: bool,
    ) -> list[str]:
        """WHERE clauses for every plan filter except tenant, time range, snapshot and cursor."""
        clauses: list[str] = []

        def contains(col: str, val: str) -> str:
            esc = val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.append(f"%{esc}%")
            return f"LOWER({col}) LIKE LOWER(%s) ESCAPE '\\'"

        if plan["endpoint_ids"]:
            placeholders = ",".join("%s" for _ in plan["endpoint_ids"])
            clauses.append(f"(cr.agent_id IN ({placeholders}) OR cr.hostname IN ({placeholders}))")
            params.extend(plan["endpoint_ids"])
            params.extend(plan["endpoint_ids"])

        if plan["event_types"]:
            names: list[str] = []
            for et in plan["event_types"]:
                for name in collector_names_for_event_type(et):
                    if name not in names:
                        names.append(name)
            clauses.append("cr.collector IN (" + ",".join("%s" for _ in names) + ")")
            params.extend(names)

        if plan.get("collector_names"):
            # Exact collector names (the legacy export URLs' ?collector=); Log Explorer requests never set it.
            clauses.append("cr.collector IN (" + ",".join("%s" for _ in plan["collector_names"]) + ")")
            params.extend(plan["collector_names"])

        if plan["severity_min"] > 0:
            if projected and complete:
                sev_expr = "cr.severity"
            elif projected:
                sev_expr = f"COALESCE(cr.severity, {_normalize_severity_sql_pg()})"
            else:
                sev_expr = f"({_normalize_severity_sql_pg()})"
            clauses.append(f"{sev_expr} >= %s")
            params.append(int(plan["severity_min"]))

        if plan["statuses"]:
            expanded: list[str] = []
            for st in plan["statuses"]:
                if st == "error":
                    expanded.extend(["error", "failed", "critical", "tampered"])
                else:
                    expanded.append(st)
            expanded = list(dict.fromkeys(expanded))
            clauses.append("LOWER(cr.status) IN (" + ",".join("%s" for _ in expanded) + ")")
            params.extend(expanded)

        if plan["user_name"]:
            clauses.append(contains("COALESCE(cr.username, '')", plan["user_name"]))

        if plan["hostname"]:
            clauses.append(contains("COALESCE(cr.hostname, '')", plan["hostname"]))

        if plan["process_name"]:
            clauses.append(contains("COALESCE(cr.process_name, '')", plan["process_name"]))

        if plan["search"]:
            scols = [
                "COALESCE(cr.hostname, '')",
                "COALESCE(cr.username, '')",
                "COALESCE(cr.collector, '')",
                "COALESCE(cr.process_name, '')",
            ]
            if plan["search_scope"] == "payload":
                scols.append("COALESCE(CAST(cr.payload_json AS TEXT), '')")
            clauses.append("(" + " OR ".join(contains(c, plan["search"]) for c in scols) + ")")
        return clauses

    @staticmethod
    def _projected_select(ts_expr: str, has_seq: bool, has_identity: bool) -> str:
        seq_select = "cr.ingest_seq" if has_seq else "0 AS ingest_seq"
        identity_select = "".join(f", cr.{c}" for c in IDENTITY_SCHEMA_COLUMNS) if has_identity else ""
        return (
            "cr.id AS event_id, cr.payload_id, cr.agent_id, cr.collector, "
            f"{ts_expr} AS event_time, COALESCE(cr.ingested_at, {ts_expr}) AS ingest_time, "
            f"{seq_select}, cr.hostname, COALESCE(cr.username, '') AS username, cr.status, "
            "cr.severity, cr.event_action, cr.process_name, cr.summary_preview, "
            f"cr.file_path, cr.dest_ip, cr.file_hash, cr.process_guid, cr.usb_device_id{identity_select}"
        )

    @staticmethod
    def _projected_item(row: dict[str, Any]) -> dict[str, Any]:
        """Build a SecurityEvent item from projected columns (no payload parsing)."""
        cname = str(row.get("collector") or "")
        status = str(row.get("status") or "success")
        pid = str(row.get("payload_id") or "")
        severity = row.get("severity")
        event_action = row.get("event_action")
        summary = row.get("summary_preview")
        if severity is None or event_action is None or summary is None:
            # Row not backfilled yet: derive what status/collector alone can tell, without the payload.
            from server.storage.clickhouse_telemetry_queries import extract_summary_preview

            fallback = extract_soc_fields(cname, status, {}, payload_id=pid)
            severity = fallback["severity"] if severity is None else severity
            event_action = fallback["event_action"] if event_action is None else event_action
            summary = extract_summary_preview(cname, None) if summary is None else summary
        ev_time = _utc_iso(row.get("event_time"))
        in_time = _utc_iso(row.get("ingest_time")) or ev_time
        return {
            "event_id": str(row.get("event_id") or ""),
            "payload_id": pid,
            **{c: row.get(c) for c in IDENTITY_SCHEMA_COLUMNS},
            "event_time": ev_time,
            "ingest_time": in_time,
            "ingest_seq": int(row.get("ingest_seq") or 0),
            "endpoint_id": str(row.get("agent_id") or ""),
            "hostname": str(row.get("hostname") or ""),
            "user_name": str(row.get("username") or ""),
            "event_type": cname,
            "event_action": str(event_action or "observe"),
            "severity": int(severity),
            "process_name": str(row.get("process_name") or ""),
            "file_path": row.get("file_path") or None,
            "dest_ip": row.get("dest_ip") or None,
            "file_hash": row.get("file_hash") or None,
            "process_guid": row.get("process_guid") or None,
            "usb_device_id": row.get("usb_device_id") or None,
            "correlation_id": pid or None,
            "status": status,
            "summary_preview": str(summary or ""),
        }

    def _search_postgres(
        self,
        plan: dict[str, Any],
        snapshot_seq: int,
        cursor_pos: tuple[str | None, str | int] | None,
        *,
        timeout_ms: int | None = None,
        keyset_out: list[Any] | None = None,
    ) -> tuple[list[dict[str, Any]], bool, bool]:
        """Join-free first-page/cursor search over collector_results' projected columns.

        Filters and orders by event_time (index idx_collector_results_tenant_event_time_id). Until the projection
        backfill has finished it orders by COALESCE(event_time, collector_collected_at) instead, which is correct
        for old rows but cannot use the index; see scripts/backfill_collector_projection.py.
        ``timeout_ms`` is the strict statement timeout of a fallback from ClickHouse (L2).
        ``keyset_out`` (exports, audit Phase X) receives the last row's raw ``(event_time, id)``: the item's
        millisecond ISO time would skip rows that share the millisecond in a microsecond-precision keyset.
        """
        try:
            return self._search_postgres_inner(plan, snapshot_seq, cursor_pos, timeout_ms, keyset_out)
        except QueryTimeoutError:
            raise
        except Exception as exc:
            _raise_if_pg_timeout(exc)
            raise

    def _search_postgres_inner(
        self,
        plan: dict[str, Any],
        snapshot_seq: int,
        cursor_pos: tuple[str | None, str | int] | None,
        timeout_ms: int | None,
        keyset_out: list[Any] | None = None,
    ) -> tuple[list[dict[str, Any]], bool, bool]:
        pg = getattr(self.storage, "pg", self.storage)
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            is_sqlite = _is_sqlite_cursor(cur)
            schema = _collector_results_schema(pg, cur, is_sqlite)
            _apply_statement_timeout(cur, is_sqlite, timeout_ms)
            if not schema["projection"]:
                return self._search_postgres_legacy(cur, is_sqlite, schema, plan, snapshot_seq, cursor_pos)
            if not schema["tenant"] and plan["tenant_id"] != DEFAULT_TENANT_ID:
                return [], False, False

            complete = _projection_complete(pg, cur)
            ts_col = "cr.event_time" if complete else "COALESCE(cr.event_time, cr.collector_collected_at)"
            ts_cmp = f"REPLACE({ts_col}, 'T', ' ')" if is_sqlite else ts_col
            start_bound = plan["start_time"].isoformat(sep=" ") if is_sqlite else plan["start_time"]
            end_bound = plan["end_time"].isoformat(sep=" ") if is_sqlite else plan["end_time"]
            desc = plan["sort"] != "event_time_asc"
            order_dir = "DESC" if desc else "ASC"
            limit = int(plan["limit"]) + 1

            common: list[Any] = []
            common_clauses: list[str] = []
            if schema["seq"] and snapshot_seq > 0:
                common_clauses.append("cr.ingest_seq <= %s")
                common.append(snapshot_seq)
            common_clauses.append(f"{ts_cmp} >= %s AND {ts_cmp} < %s")
            common.extend([start_bound, end_bound])
            if not is_sqlite:
                # event_time equals collector_collected_at whenever the latter is set (insert path, trigger and
                # backfill all copy it), so this redundant predicate lets PostgreSQL prune weekly partitions.
                common_clauses.append(
                    "(cr.collector_collected_at IS NULL OR "
                    "(cr.collector_collected_at >= %s AND cr.collector_collected_at < %s))"
                )
                common.extend([plan["start_time"], plan["end_time"]])
            common_clauses.extend(self._pg_filter_clauses(plan, common, projected=True, complete=complete))
            if cursor_pos is not None:
                c_ts, c_id = cursor_pos
                op = "<" if desc else ">"
                if c_ts is None:
                    common_clauses.append(f"cr.id {op} %s")
                    common.append(int(c_id))
                else:
                    c_bound = (
                        c_ts.replace("T", " ").replace("Z", "") if (is_sqlite and isinstance(c_ts, str)) else c_ts
                    )
                    common_clauses.append(f"({ts_cmp}, cr.id) {op} (%s, %s)")
                    common.extend([c_bound, int(c_id)])

            select_cols = self._projected_select(ts_col, schema["seq"], schema["identity"])
            tenant_values: list[str | None] = (
                list(_tenant_values_for_query(plan["tenant_id"])) if schema["tenant"] else [None]
            )
            params: list[Any] = []
            parts: list[str] = []
            for idx, tval in enumerate(tenant_values):
                where = list(common_clauses)
                if tval is not None:
                    where.insert(0, "cr.tenant_id = %s")
                    params.append(tval)
                params.extend(common)
                params.append(limit)
                # One ordered, limited branch per tenant value keeps each branch on the
                # (tenant_id, event_time DESC, id DESC) index; an IN list would force a sort.
                parts.append(
                    f"SELECT * FROM (SELECT {select_cols} FROM collector_results cr "
                    f"WHERE {' AND '.join(where)} "
                    f"ORDER BY {ts_cmp} {order_dir}, cr.id {order_dir} LIMIT %s) AS b{idx}"
                )
            if len(parts) == 1:
                sql = parts[0]
            else:
                outer_ts = "REPLACE(u.event_time, 'T', ' ')" if is_sqlite else "u.event_time"
                sql = (
                    "SELECT * FROM (" + " UNION ALL ".join(parts) + ") AS u "
                    f"ORDER BY {outer_ts} {order_dir}, u.event_id {order_dir} LIMIT %s"
                )
                params.append(limit)
            cur.execute(sql, tuple(params))
            col_names = [c[0] for c in cur.description or []]
            raw_rows = [dict(zip(col_names, r)) for r in cur.fetchall()]
            has_more = len(raw_rows) > int(plan["limit"])
            raw_rows = raw_rows[: int(plan["limit"])]
            if keyset_out is not None and raw_rows:
                keyset_out.append((raw_rows[-1]["event_time"], raw_rows[-1]["event_id"]))
            return [self._projected_item(r) for r in raw_rows], has_more, False

    def tail_events(
        self,
        principal: DashboardPrincipal,
        req: EventSearchRequest,
        after_seq: int,
        limit: int = 200,
        *,
        query_id: str | None = None,
    ) -> dict[str, Any]:
        """Rows committed after ``after_seq`` in ingest order, for the dashboard's live prepend.

        The time range of ``req`` is ignored; its filters apply. Results never pass the tenant's contiguous
        in-memory watermark, so a row whose sequence commits late is not skipped by the client.
        """
        t0 = time.monotonic()
        plan = compile_search_plan(principal, req)
        tenant_id = plan["tenant_id"]
        after = max(0, int(after_seq))
        lim = max(1, min(int(limit), TAIL_MAX_LIMIT))
        # L3: identical tails (same tenant, filters, after_seq and limit) share one query for ~1 s.
        key = self._live_key("tail", principal, plan, backend=router.PG, after=after, limit=lim)
        shared, status = live_tail_cache.get_or_compute(
            key,
            lambda: self._tail_uncached(plan, after, lim, t0, query_id=query_id),
            generation=announced_generation(tenant_id),
        )
        meta = dict(shared["meta"])
        meta["cache"] = status
        if status != "miss":
            meta["query_time_ms"] = max(1, int((time.monotonic() - t0) * 1000))
        return {**shared, "meta": meta}

    def _tail_uncached(
        self, plan: dict[str, Any], after: int, lim: int, t0: float, *, query_id: str | None = None
    ) -> dict[str, Any]:
        tenant_id = plan["tenant_id"]
        watermark = live_watermarks.peek_committed(self.storage, tenant_id)

        pg = getattr(self.storage, "pg", self.storage)
        rows: list[dict[str, Any]] = []
        with query_scheduler.admit("recent_endpoint_search", storage=self.storage, query_id=query_id):
            with pg.connection() as conn, closing(conn.cursor()) as cur:
                is_sqlite = _is_sqlite_cursor(cur)
                schema = _collector_results_schema(pg, cur, is_sqlite)
                if schema["seq"] and (schema["tenant"] or tenant_id == DEFAULT_TENANT_ID):
                    projected = schema["projection"]
                    complete = _projection_complete(pg, cur) if projected else False
                    params: list[Any] = []
                    clauses: list[str] = []
                    if schema["tenant"]:
                        tvals = _tenant_values_for_query(tenant_id)
                        clauses.append("cr.tenant_id IN (" + ",".join("%s" for _ in tvals) + ")")
                        params.extend(tvals)
                    clauses.append("cr.ingest_seq > %s")
                    params.append(after)
                    if watermark > 0:
                        clauses.append("cr.ingest_seq <= %s")
                        params.append(watermark)
                    if projected:
                        clauses.extend(self._pg_filter_clauses(plan, params, projected=True, complete=complete))
                        ts_col = "cr.event_time" if complete else "COALESCE(cr.event_time, cr.collector_collected_at)"
                        select_cols = self._projected_select(ts_col, True, schema["identity"])
                    else:
                        # Old schema: no username/process columns to filter on; parse payload_json per row.
                        legacy_plan = dict(plan, user_name=None, process_name=None, search="")
                        clauses.extend(self._pg_filter_clauses(legacy_plan, params, projected=False, complete=False))
                        select_cols = (
                            "cr.id AS event_id, cr.payload_id, cr.agent_id, cr.collector, "
                            "cr.collector_collected_at AS event_time, cr.collector_collected_at AS ingest_time, "
                            "cr.ingest_seq, cr.hostname, '' AS username, cr.status, cr.payload_json"
                        )
                    params.append(lim + 1)
                    sql = (
                        f"SELECT {select_cols} FROM collector_results cr WHERE {' AND '.join(clauses)} "
                        "ORDER BY cr.ingest_seq ASC, cr.id ASC LIMIT %s"
                    )
                    cur.execute(sql, tuple(params))
                    col_names = [c[0] for c in cur.description or []]
                    rows = [dict(zip(col_names, r)) for r in cur.fetchall()]

        has_more = len(rows) > lim
        partial_group = False
        if has_more:
            next_seq = int(rows[lim].get("ingest_seq") or 0)
            rows = rows[:lim]
            cut_seq = int(rows[-1].get("ingest_seq") or 0)
            if next_seq == cut_seq:
                # Never hand out a partial ingest_seq group: the client resumes from last_seq.
                complete_rows = [r for r in rows if int(r.get("ingest_seq") or 0) < cut_seq]
                if complete_rows:
                    rows = complete_rows
                else:
                    partial_group = True
        items = [self._legacy_item(r) if "payload_json" in r else self._projected_item(r) for r in rows]
        if items:
            last_seq = max(i["ingest_seq"] for i in items)
            if partial_group:
                last_seq -= 1  # one oversized group: the client re-reads it (de-duplicated by event_id)
        else:
            last_seq = after
        if not has_more and watermark > last_seq:
            # Everything up to the contiguous watermark was scanned (rows past the last item did not match the
            # filters), so the client can resume from there instead of re-reading them.
            last_seq = watermark
        lag_ms = 0
        if items:
            try:
                ev_dt = datetime.fromisoformat(items[-1]["event_time"].replace("Z", "+00:00"))
                in_dt = datetime.fromisoformat(items[-1]["ingest_time"].replace("Z", "+00:00"))
                lag_ms = max(0, int((in_dt - ev_dt).total_seconds() * 1000))
            except Exception:
                pass
        return {
            "items": items,
            "last_seq": last_seq,
            "has_more": has_more,
            "watermark": max(watermark, last_seq),
            "meta": {
                "query_time_ms": max(1, int((time.monotonic() - t0) * 1000)),
                "data_lag_ms": lag_ms,
                "backend": "postgres",
            },
        }

    @staticmethod
    def _legacy_item(row: dict[str, Any]) -> dict[str, Any]:
        """Build an item by parsing payload_json (schemas without the migration 023 columns)."""
        from server.storage.clickhouse_telemetry_queries import extract_summary_preview

        cname = str(row.get("collector") or "")
        status = str(row.get("status") or "success")
        raw_payload = row.get("payload_json")
        pid = str(row.get("payload_id") or "")
        fields = extract_soc_fields(cname, status, raw_payload, payload_id=pid)
        ev_time = _utc_iso(row.get("event_time"))
        in_time = _utc_iso(row.get("ingest_time")) or ev_time
        return {
            "event_id": str(row.get("event_id") or ""),
            "payload_id": pid,
            "event_time": ev_time,
            "ingest_time": in_time,
            "ingest_seq": int(row.get("ingest_seq") or 0),
            "endpoint_id": str(row.get("agent_id") or ""),
            "hostname": str(row.get("hostname") or ""),
            "user_name": str(row.get("username") or ""),
            "event_type": cname,
            "event_action": fields["event_action"],
            "severity": fields["severity"],
            "process_name": fields["process_name"],
            "file_path": fields["file_path"] or None,
            "dest_ip": fields["dest_ip"] or None,
            "file_hash": fields["file_hash"] or None,
            "process_guid": fields["process_guid"] or None,
            "usb_device_id": fields["usb_device_id"] or None,
            "correlation_id": fields["correlation_id"] or None,
            "status": status,
            "summary_preview": extract_summary_preview(cname, raw_payload),
        }

    def _search_postgres_legacy(
        self,
        cur: Any,
        is_sqlite: bool,
        schema: dict[str, bool],
        plan: dict[str, Any],
        snapshot_seq: int,
        cursor_pos: tuple[str | None, str | int] | None,
    ) -> tuple[list[dict[str, Any]], bool, bool]:
        """Pre-migration-023 search (joins raw_payloads, parses payload_json). Kept for old schemas only."""
        has_tenant = schema["tenant"]
        has_seq = schema["seq"]

        if not has_tenant and plan["tenant_id"] != DEFAULT_TENANT_ID:
            return [], False, False

        clauses: list[str] = []
        params: list[Any] = []

        def contains(col: str, val: str) -> str:
            esc = val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.append(f"%{esc}%")
            return f"LOWER({col}) LIKE LOWER(%s) ESCAPE '\\'"

        if has_tenant:
            tvals = _tenant_values_for_query(plan["tenant_id"])
            clauses.append("cr.tenant_id IN (" + ",".join("%s" for _ in tvals) + ")")
            params.extend(tvals)

        if has_seq and snapshot_seq > 0:
            clauses.append("cr.ingest_seq <= %s")
            params.append(snapshot_seq)

        ts_expr = (
            "REPLACE(COALESCE(cr.collector_collected_at, rp.received_at), 'T', ' ')"
            if is_sqlite
            else "COALESCE(cr.collector_collected_at, rp.received_at)"
        )
        start_bound = plan["start_time"].isoformat(sep=" ") if is_sqlite else plan["start_time"]
        end_bound = plan["end_time"].isoformat(sep=" ") if is_sqlite else plan["end_time"]
        clauses.append(f"({ts_expr} >= %s AND {ts_expr} < %s)")
        params.extend([start_bound, end_bound])

        if plan["endpoint_ids"]:
            placeholders = ",".join("%s" for _ in plan["endpoint_ids"])
            clauses.append(f"(cr.agent_id IN ({placeholders}) OR cr.hostname IN ({placeholders}))")
            params.extend(plan["endpoint_ids"])
            params.extend(plan["endpoint_ids"])

        if plan.get("collector_names"):
            clauses.append("cr.collector IN (" + ",".join("%s" for _ in plan["collector_names"]) + ")")
            params.extend(plan["collector_names"])

        if plan["event_types"]:
            et_groups = []
            for et in plan["event_types"]:
                terms = EVENT_TYPE_COLLECTOR_TERMS.get(et, (et,))
                et_groups.append("(" + " OR ".join(contains("cr.collector", t) for t in terms) + ")")
            clauses.append("(" + " OR ".join(et_groups) + ")")

        if plan["severity_min"] > 0:
            clauses.append(f"({_normalize_severity_sql_pg()}) >= %s")
            params.append(int(plan["severity_min"]))

        if plan["statuses"]:
            expanded: list[str] = []
            for st in plan["statuses"]:
                if st == "error":
                    expanded.extend(["error", "failed", "critical", "tampered"])
                else:
                    expanded.append(st)
            expanded = list(dict.fromkeys(expanded))
            clauses.append("LOWER(cr.status) IN (" + ",".join("%s" for _ in expanded) + ")")
            params.extend(expanded)

        if plan["user_name"]:
            clauses.append(contains("COALESCE(rp.username, '')", plan["user_name"]))

        if plan["hostname"]:
            clauses.append(contains("COALESCE(cr.hostname, '')", plan["hostname"]))

        if plan["process_name"]:
            clauses.append(contains("CAST(cr.payload_json AS TEXT)", plan["process_name"]))

        if plan["search"]:
            scols = ["COALESCE(cr.hostname, '')", "COALESCE(rp.username, '')", "COALESCE(cr.collector, '')"]
            if plan["search_scope"] == "payload":
                scols.append("COALESCE(CAST(cr.payload_json AS TEXT), '')")
            clauses.append("(" + " OR ".join(contains(c, plan["search"]) for c in scols) + ")")

        desc = plan["sort"] != "event_time_asc"
        if cursor_pos is not None:
            c_ts, c_id = cursor_pos
            c_ts_bound = c_ts.replace("T", " ").replace("Z", "") if (is_sqlite and isinstance(c_ts, str)) else c_ts
            op = "<" if desc else ">"
            if c_ts_bound is None:
                clauses.append(f"(cr.collector_collected_at IS NULL AND cr.id {op} %s)")
                params.append(int(c_id))
            else:
                clauses.append(f"(({ts_expr}, cr.id) {op} (%s, %s))")
                params.extend([c_ts_bound, int(c_id)])

        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        order_dir = "DESC" if desc else "ASC"
        seq_select = "cr.ingest_seq" if has_seq else "0 AS ingest_seq"

        sql = (
            f"SELECT cr.id AS event_id, cr.payload_id, cr.agent_id, cr.collector, "
            f"COALESCE(cr.collector_collected_at, rp.received_at) AS event_time, "
            f"COALESCE(rp.received_at, cr.collector_collected_at) AS ingest_time, "
            f"{seq_select}, cr.hostname, COALESCE(rp.username, '') AS username, "
            f"cr.status, cr.payload_json "
            f"FROM collector_results cr "
            f"LEFT JOIN raw_payloads rp ON cr.payload_id = rp.payload_id"
            f"{where} "
            f"ORDER BY COALESCE(cr.collector_collected_at, rp.received_at) {order_dir}, cr.id {order_dir} "
            f"LIMIT %s"
        )
        params.append(int(plan["limit"]) + 1)
        cur.execute(sql, tuple(params))
        col_names = [c[0] for c in cur.description or []]
        raw_rows = [dict(zip(col_names, r)) for r in cur.fetchall()]
        has_more = len(raw_rows) > int(plan["limit"])
        raw_rows = raw_rows[: int(plan["limit"])]

        from server.storage.clickhouse_telemetry_queries import extract_summary_preview

        items: list[dict[str, Any]] = []
        for row in raw_rows:
            cname = str(row.get("collector") or "")
            status = str(row.get("status") or "success")
            raw_payload = row.get("payload_json")
            pid = str(row.get("payload_id") or "")
            fields = extract_soc_fields(cname, status, raw_payload, payload_id=pid)
            ev_time = _utc_iso(row.get("event_time"))
            in_time = _utc_iso(row.get("ingest_time")) or ev_time
            items.append(
                {
                    "event_id": str(row.get("event_id") or ""),
                    "payload_id": pid,
                    "event_time": ev_time,
                    "ingest_time": in_time,
                    "ingest_seq": int(row.get("ingest_seq") or 0),
                    "endpoint_id": str(row.get("agent_id") or ""),
                    "hostname": str(row.get("hostname") or ""),
                    "user_name": str(row.get("username") or ""),
                    "event_type": cname,
                    "event_action": fields["event_action"],
                    "severity": fields["severity"],
                    "process_name": fields["process_name"],
                    "file_path": fields["file_path"] or None,
                    "dest_ip": fields["dest_ip"] or None,
                    "file_hash": fields["file_hash"] or None,
                    "process_guid": fields["process_guid"] or None,
                    "usb_device_id": fields["usb_device_id"] or None,
                    "correlation_id": fields["correlation_id"] or None,
                    "status": status,
                    "summary_preview": extract_summary_preview(cname, raw_payload),
                }
            )
        return items, has_more, False

    def get_event_detail(self, principal: DashboardPrincipal, event_id: str) -> dict[str, Any]:
        clean_id = (event_id or "").strip()
        if not clean_id:
            raise ValidationError("event_id is required", status_code=422)

        detail: dict[str, Any] | None = None
        event_tenant: str | None = None

        # PostgreSQL ids are integers and ClickHouse ids are UUIDs, so in auto mode the id says which store
        # served the row the analyst clicked (L2).
        use_clickhouse = self.mode == router.CH or (
            self.mode == router.AUTO and not clean_id.isdigit() and _is_uuid(clean_id)
        )
        if use_clickhouse:
            ch = getattr(self.storage, "ch", None)
            if ch is None or not getattr(ch, "is_connected", lambda: False)():
                raise AnalyticsUnavailableError("ClickHouse analytics is unavailable")
            with query_scheduler.admit("recent_endpoint_search", storage=self.storage):
                detail = ch.get_telemetry_event_detail(clean_id)
                if detail:
                    try:
                        UUID(clean_id)
                        id_sql = "event_id = toUUID(%(eid)s)"
                    except ValueError:
                        id_sql = "toString(event_id) = %(eid)s"
                    try:
                        t_res = ch._query(
                            f"SELECT tenant_id, ingest_time, ingest_seq FROM telemetry_events WHERE {id_sql} LIMIT 1",
                            {"eid": clean_id},
                        )
                        if t_res and getattr(t_res, "result_rows", None):
                            event_tenant = str(t_res.result_rows[0][0] or DEFAULT_TENANT_ID)
                            detail["ingest_time"] = _utc_iso(t_res.result_rows[0][1])
                            detail["ingest_seq"] = int(t_res.result_rows[0][2] or 0)
                    except Exception:
                        pass
        else:
            pg = getattr(self.storage, "pg", self.storage)
            if callable(getattr(pg, "connection", None)) and clean_id.isdigit():
                with pg.connection() as conn, closing(conn.cursor()) as cur:
                    is_sqlite = _is_sqlite_cursor(cur)
                    if _collector_results_schema(pg, cur, is_sqlite)["tenant"]:
                        cur.execute("SELECT tenant_id FROM collector_results WHERE id = %s LIMIT 1", (int(clean_id),))
                        t_row = cur.fetchone()
                        if t_row:
                            event_tenant = str(t_row[0])
            if callable(getattr(self.storage, "get_telemetry_event_detail", None)):
                detail = self.storage.get_telemetry_event_detail(clean_id)

        if not detail:
            raise NotFoundError(f"Telemetry event '{clean_id}' not found", status_code=404)

        if event_tenant is not None:
            assert_tenant_access(principal.tenant_id, event_tenant)
        else:
            assert_tenant_access(principal.tenant_id, detail.get("tenant_id"))

        cname = str(detail.get("collector_name") or detail.get("collector") or "")
        status = str(detail.get("status") or "success")
        payload_obj = detail.get("payload") or {}
        pid = str(detail.get("payload_id") or "")
        if not payload_obj and pid and use_clickhouse:
            # ClickHouse holds no plaintext when INSIEDR_STORE_PLAINTEXT_PAYLOADS=false: decrypt the stored envelope.
            from server.services.export_engine import PAYLOAD_COLUMN, _attach_decrypted

            item = {"event_id": clean_id, "payload_id": pid, "event_type": cname,
                    "event_time": str(detail.get("timestamp") or detail.get("collected_at") or "")}
            try:
                if _attach_decrypted(self.storage, [item]):
                    payload_obj = json.loads(item[PAYLOAD_COLUMN])
            except Exception as exc:
                logger.warning("Could not decrypt the payload of event %s: %s", clean_id, type(exc).__name__)
        soc = extract_soc_fields(cname, status, payload_obj, payload_id=pid)

        related_events: list[dict[str, Any]] = []
        ev_ts = detail.get("timestamp") or detail.get("collected_at")
        if ev_ts and detail.get("hostname"):
            try:
                center = datetime.fromisoformat(str(ev_ts).replace("Z", "+00:00"))
                if center.tzinfo is None:
                    center = center.replace(tzinfo=timezone.utc)
                rel_req = EventSearchRequest(
                    time_range={"start": center - timedelta(minutes=5), "end": center + timedelta(minutes=5)},
                    filters={"hostname": str(detail.get("hostname"))},
                    limit=10,
                )
                rel_res = self.search_events(principal, rel_req)
                related_events = [
                    item for item in rel_res["items"] if item["event_id"] != str(detail.get("event_id"))
                ][:8]
            except Exception:
                related_events = []

        return {
            "event_id": str(detail.get("event_id") or clean_id),
            "payload_id": pid,
            "event_time": _utc_iso(ev_ts),
            "ingest_time": detail.get("ingest_time") or _utc_iso(ev_ts),
            "ingest_seq": int(detail.get("ingest_seq") or 0),
            "endpoint_id": str(detail.get("agent_id") or ""),
            "hostname": str(detail.get("hostname") or ""),
            "user_name": str(detail.get("username") or ""),
            "event_type": cname,
            "event_action": soc["event_action"],
            "severity": soc["severity"],
            "process_name": soc["process_name"],
            "file_path": soc["file_path"] or None,
            "dest_ip": soc["dest_ip"] or None,
            "file_hash": soc["file_hash"] or None,
            "process_guid": soc["process_guid"] or None,
            "usb_device_id": soc["usb_device_id"] or None,
            "correlation_id": soc["correlation_id"] or None,
            "status": status,
            "summary_preview": str(detail.get("summary_preview") or ""),
            "payload": payload_obj if isinstance(payload_obj, dict) else {"raw": str(payload_obj)},
            "features": detail.get("features") or {},
            "risk": detail.get("risk") or {},
            "related_events": related_events,
        }

    def _aggregate(
        self,
        prefix: str,
        principal: DashboardPrincipal,
        plan: dict[str, Any],
        compute: Any,
    ) -> dict[str, Any]:
        """Histogram/facets routing and caching. A live window (range ending now) is shared per tenant + filter +
        backend for ``INSIEDR_LIVE_AGGREGATE_CACHE_SECONDS`` (15 s), so live refreshes cannot re-run it more often.

        ``compute(decision, status)`` returns the result body; ``meta`` (backend, replication lag) is added here.
        """
        tenant_id = plan["tenant_id"]
        watermark = live_watermarks.read(self.storage, tenant_id)
        decision, rstatus = self._route(prefix, plan, watermark)

        def run() -> dict[str, Any]:
            t0 = time.monotonic()
            body, served_by, used = compute(decision, rstatus)
            meta = self._route_meta(used, rstatus, served_by)
            meta["query_time_ms"] = max(1, int((time.monotonic() - t0) * 1000))
            return {**body, "meta": {**body.get("meta", {}), **meta}}

        window = live_window_seconds(plan)
        if window is not None:
            key = self._live_key(prefix, principal, plan, backend=decision.backend, window=window)
            value, _status = live_aggregate_cache.get_or_compute(key, run)
            return value
        cache_key = self._cache_key(prefix, principal, plan, int(watermark["ingest_seq"]), decision.backend)
        hit = api_cache.get(cache_key)
        if hit is not None:
            return hit
        value = run()
        api_cache.set(cache_key, value, ttl=15.0)
        return value

    def get_histogram(
        self, principal: DashboardPrincipal, req: EventAggregateRequest, *, query_id: str | None = None
    ) -> dict[str, Any]:
        plan = compile_search_plan(principal, req)
        return self._aggregate(
            "histogram", principal, plan, lambda decision, rstatus: self._histogram_routed(plan, decision, query_id=query_id)
        )

    @staticmethod
    def _histogram_interval(plan: dict[str, Any]) -> str:
        window_sec = (plan["end_time"] - plan["start_time"]).total_seconds()
        if plan["interval"]:
            return plan["interval"]
        if window_sec <= 3600:
            return "1m"
        if window_sec <= 86400:
            return "15m"
        if window_sec <= 7 * 86400:
            return "2h"
        return "1d"

    def _histogram_routed(
        self, plan: dict[str, Any], decision: router.RouteDecision, *, query_id: str | None = None
    ) -> tuple[dict[str, Any], str, router.RouteDecision]:
        interval = self._histogram_interval(plan)
        backend = decision.backend
        with query_scheduler.admit("dashboard_aggregate", storage=self.storage, query_id=query_id) as (policy, qid):
            try:
                if backend == router.CH:
                    buckets = self._histogram_clickhouse(
                        plan, interval, policy.max_execution_time, policy.max_threads, qid
                    )
                elif backend == router.HYBRID:
                    cold = self._histogram_clickhouse(
                        plan, interval, policy.max_execution_time, policy.max_threads, qid, end=decision.split
                    )
                    hot = self._histogram_postgres(plan, interval, start=decision.split)
                    buckets = _merge_buckets(cold, hot)
                else:
                    buckets = self._histogram_postgres(
                        plan,
                        interval,
                        timeout_ms=router.pg_fallback_statement_timeout_ms() if decision.fallback else None,
                    )
            except AnalyticsUnavailableError:
                if self.mode != router.AUTO or backend == router.PG:
                    raise
                logger.warning("ClickHouse histogram failed; serving it from PostgreSQL")
                backend = router.PG
                decision = router.RouteDecision(router.PG, "clickhouse_error", fallback=True)
                buckets = self._histogram_postgres(
                    plan, interval, timeout_ms=router.pg_fallback_statement_timeout_ms()
                )
        body = {
            "interval": interval,
            "start": _utc_iso(plan["start_time"]),
            "end": _utc_iso(plan["end_time"]),
            "total_events": sum(b["count"] for b in buckets),
            "buckets": buckets,
        }
        return body, backend, decision

    def _histogram_uncached(self, plan: dict[str, Any]) -> dict[str, Any]:
        """Histogram on the configured mode's default backend (kept for callers outside the router)."""
        decision = router.RouteDecision(router.CH if self.mode == router.CH else router.PG, "direct")
        body, _backend, _used = self._histogram_routed(plan, decision)
        return body

    # ------------------------------------------------------------------ histogram backends

    def _rollup_valid_from(self, ch: Any) -> datetime | None:
        """First hour the telemetry_events_hourly rollup is complete for (migration 003), cached for 5 minutes."""
        cache = _schema_cache(ch)
        hit = cache.get("rollup_valid_from")
        now = time.monotonic()
        if hit is not None and now - hit[0] < _ROLLUP_STATE_TTL_S:
            return hit[1]
        valid_from: datetime | None = None
        try:
            res = ch._query(
                "SELECT argMax(valid_from, updated_at) FROM telemetry_rollup_state "
                "WHERE name = %(name)s",
                {"name": "telemetry_events_hourly"},
            )
            rows = getattr(res, "result_rows", None) or []
            if rows and rows[0][0]:
                valid_from = router._as_utc(rows[0][0])
                if valid_from is not None and valid_from.year < 2000:
                    valid_from = None  # argMax over no rows returns the epoch
        except Exception as exc:
            logger.debug("telemetry_rollup_state unavailable: %s", exc)
        cache["rollup_valid_from"] = (now, valid_from)
        return valid_from

    def _histogram_clickhouse(
        self,
        plan: dict[str, Any],
        interval: str,
        max_execution_time: int,
        max_threads: int,
        query_id: str,
        *,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Counts per bucket over [start, end) from telemetry_events, using the hourly rollup for whole hours.

        Raw rows are read through the p_tenant_time projection; for 1h/2h/1d buckets the complete hours since the
        rollup's ``valid_from`` come from telemetry_events_hourly and only the partial edge hours from raw rows.
        """
        ch = getattr(self.storage, "ch", None)
        if ch is None or not getattr(ch, "is_connected", lambda: False)():
            raise AnalyticsUnavailableError("ClickHouse analytics is unavailable")
        start = start or plan["start_time"]
        end = end or plan["end_time"]
        fn_map = {
            "1m": "toStartOfMinute({c})",
            "5m": "toStartOfFiveMinutes({c})",
            "10m": "toStartOfTenMinutes({c})",
            "15m": "toStartOfInterval({c}, INTERVAL 15 MINUTE)",
            "1h": "toStartOfHour({c})",
            "2h": "toStartOfInterval({c}, INTERVAL 2 HOUR)",
            "1d": "toStartOfDay({c})",
        }
        params: dict[str, Any] = {"tenants": tuple(_tenant_values_for_query(plan["tenant_id"]))}
        filters: list[str] = []
        if plan["endpoint_ids"]:
            params["endpoint_ids"] = tuple(plan["endpoint_ids"])
            filters.append("(agent_id IN %(endpoint_ids)s OR hostname IN %(endpoint_ids)s)")
        if plan["severity_min"] > 0:
            params["severity_min"] = int(plan["severity_min"])
            filters.append("severity >= %(severity_min)s")
        extra = "".join(f" AND {f}" for f in filters)

        def raw_part(ranges: list[tuple[str, str]]) -> str:
            ors = " OR ".join(
                f"(event_time >= %({a})s AND event_time < %({b})s AND timestamp >= %({a})s AND timestamp < %({b})s)"
                for a, b in ranges
            )
            bucket = fn_map[interval].format(c="event_time")
            return (
                f"SELECT toDateTime({bucket}, 'UTC') AS t, count() AS c FROM telemetry_events "
                f"WHERE tenant_id IN %(tenants)s AND ({ors}){extra} GROUP BY t"
            )

        parts: list[str] = []
        valid_from = self._rollup_valid_from(ch) if interval in ("1h", "2h", "1d") else None
        r_start = r_end = None
        if valid_from is not None:
            ceil_start = start.replace(minute=0, second=0, microsecond=0)
            if ceil_start < start:
                ceil_start += timedelta(hours=1)
            r_start = max(ceil_start, valid_from)
            r_end = end.replace(minute=0, second=0, microsecond=0)
            if r_start >= r_end:
                r_start = r_end = None
        if r_start is not None and r_end is not None:
            params.update(start=start, end=end, r_start=r_start, r_end=r_end)
            bucket = fn_map[interval].format(c="hour")
            parts.append(
                f"SELECT toDateTime({bucket}, 'UTC') AS t, sum(event_count) AS c FROM telemetry_events_hourly "
                f"WHERE tenant_id IN %(tenants)s AND hour >= %(r_start)s AND hour < %(r_end)s{extra} GROUP BY t"
            )
            edges = []
            if start < r_start:
                edges.append(("start", "r_start"))
            if r_end < end:
                edges.append(("r_end", "end"))
            if edges:
                parts.append(raw_part(edges))
        else:
            params.update(start=start, end=end)
            parts.append(raw_part([("start", "end")]))

        if len(parts) == 1:
            sql = parts[0] + " ORDER BY t"
        else:
            sql = "SELECT t, sum(c) AS c FROM (" + " UNION ALL ".join(parts) + ") GROUP BY t ORDER BY t"
        try:
            res = self._run_ch_query(
                ch, sql, params, {"max_execution_time": max_execution_time, "max_threads": max_threads}, query_id
            )
        except AnalyticsUnavailableError:
            raise
        except Exception as exc:
            raise AnalyticsUnavailableError("ClickHouse histogram query failed") from exc
        return [
            {"timestamp": _bucket_floor(_utc_iso(r[0]), interval), "count": int(r[1])}
            for r in (getattr(res, "result_rows", None) or [])
        ]

    def _histogram_postgres(
        self,
        plan: dict[str, Any],
        interval: str,
        *,
        start: datetime | None = None,
        end: datetime | None = None,
        timeout_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        try:
            return self._histogram_postgres_inner(plan, interval, start or plan["start_time"],
                                                  end or plan["end_time"], timeout_ms)
        except QueryTimeoutError:
            raise
        except Exception as exc:
            _raise_if_pg_timeout(exc)
            raise

    def _histogram_postgres_inner(
        self, plan: dict[str, Any], interval: str, start: datetime, end: datetime, timeout_ms: int | None
    ) -> list[dict[str, Any]]:
        pg = getattr(self.storage, "pg", self.storage)
        substr_map = {"1m": 16, "5m": 16, "10m": 16, "15m": 16, "1h": 13, "2h": 13, "1d": 10}
        slen = substr_map.get(interval, 16)
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            is_sqlite = _is_sqlite_cursor(cur)
            schema = _collector_results_schema(pg, cur, is_sqlite)
            _apply_statement_timeout(cur, is_sqlite, timeout_ms)
            has_tenant = schema["tenant"]
            if not has_tenant and plan["tenant_id"] != DEFAULT_TENANT_ID:
                return []
            clauses: list[str] = []
            params: list[Any] = []
            if has_tenant:
                tvals = _tenant_values_for_query(plan["tenant_id"])
                clauses.append("cr.tenant_id IN (" + ",".join("%s" for _ in tvals) + ")")
                params.extend(tvals)
            start_b = start.isoformat(sep=" ") if is_sqlite else start
            end_b = end.isoformat(sep=" ") if is_sqlite else end
            # SQLite stores ISO text ('T' separator); compare it like the bound strings (PostgreSQL: timestamptz).
            ts_cmp = "REPLACE(cr.collector_collected_at, 'T', ' ')" if is_sqlite else "cr.collector_collected_at"
            clauses.append(f"{ts_cmp} >= %s AND {ts_cmp} < %s")
            params.extend([start_b, end_b])
            if plan["endpoint_ids"]:
                ph = ",".join("%s" for _ in plan["endpoint_ids"])
                clauses.append(f"(cr.agent_id IN ({ph}) OR cr.hostname IN ({ph}))")
                params.extend(plan["endpoint_ids"])
                params.extend(plan["endpoint_ids"])
            if plan["severity_min"] > 0:
                # Same filter as the ClickHouse histogram, so hybrid (ClickHouse + PostgreSQL) counts add up.
                sev = (
                    f"COALESCE(cr.severity, {_normalize_severity_sql_pg()})"
                    if schema["projection"]
                    else f"({_normalize_severity_sql_pg()})"
                )
                clauses.append(f"{sev} >= %s")
                params.append(int(plan["severity_min"]))
            where = " WHERE " + " AND ".join(clauses)
            sql = (
                f"SELECT SUBSTR(CAST(cr.collector_collected_at AS TEXT), 1, {slen}) AS t, COUNT(*) AS c "
                f"FROM collector_results cr{where} GROUP BY t ORDER BY t"
            )
            cur.execute(sql, tuple(params))
            # The text prefix gives minute/hour/day groups; floor them to the requested interval grid.
            return _merge_buckets([
                {"timestamp": _bucket_floor(t_val, interval), "count": int(c_val)}
                for t_val, c_val in cur.fetchall()
                if t_val
            ])

    # ------------------------------------------------------------------ facets

    def get_facets(
        self, principal: DashboardPrincipal, req: EventAggregateRequest, *, query_id: str | None = None
    ) -> dict[str, Any]:
        plan = compile_search_plan(principal, req)
        return self._aggregate(
            "facets", principal, plan, lambda decision, rstatus: self._facets_routed(plan, decision, query_id=query_id)
        )

    _FACET_LIMITS = {"event_types": 20, "hostnames": 15, "users": 15, "statuses": 10, "processes": 15}

    def _facets_routed(
        self, plan: dict[str, Any], decision: router.RouteDecision, *, query_id: str | None = None
    ) -> tuple[dict[str, Any], str, router.RouteDecision]:
        backend = decision.backend
        approximate = False
        with query_scheduler.admit("dashboard_aggregate", storage=self.storage, query_id=query_id) as (policy, qid):
            try:
                if backend == router.CH:
                    body = self._facets_clickhouse(plan, policy.max_execution_time, policy.max_threads, qid)
                elif backend == router.HYBRID:
                    inner = HYBRID_FACET_INNER_LIMIT
                    cold = self._facets_clickhouse(
                        plan, policy.max_execution_time, policy.max_threads, qid,
                        end=decision.split, inner_limit=inner,
                    )
                    hot = self._facets_postgres(plan, start=decision.split, inner_limit=inner)
                    body = {}
                    for name, lim in self._FACET_LIMITS.items():
                        body[name] = _merge_facet_lists(cold.get(name, []), hot.get(name, []), lim)
                        # A value outside one side's top list is missing from the sum: flag it, never hide it.
                        if len(cold.get(name, [])) >= inner or len(hot.get(name, [])) >= inner:
                            approximate = True
                else:
                    body = self._facets_postgres(
                        plan, timeout_ms=router.pg_fallback_statement_timeout_ms() if decision.fallback else None
                    )
            except AnalyticsUnavailableError:
                if self.mode != router.AUTO or backend == router.PG:
                    raise
                logger.warning("ClickHouse facets failed; serving them from PostgreSQL")
                backend = router.PG
                decision = router.RouteDecision(router.PG, "clickhouse_error", fallback=True)
                body = self._facets_postgres(plan, timeout_ms=router.pg_fallback_statement_timeout_ms())
        body = dict(body)
        body["meta"] = {"approximate": approximate}
        return body, backend, decision

    def _facets_uncached(self, plan: dict[str, Any]) -> dict[str, Any]:
        """Facets on the configured mode's default backend (kept for callers outside the router)."""
        decision = router.RouteDecision(router.CH if self.mode == router.CH else router.PG, "direct")
        body, _backend, _used = self._facets_routed(plan, decision)
        body.pop("meta", None)
        return body

    def _facets_clickhouse(
        self,
        plan: dict[str, Any],
        max_execution_time: int,
        max_threads: int,
        query_id: str,
        *,
        start: datetime | None = None,
        end: datetime | None = None,
        inner_limit: int | None = None,
    ) -> dict[str, Any]:
        ch = getattr(self.storage, "ch", None)
        if ch is None or not getattr(ch, "is_connected", lambda: False)():
            raise AnalyticsUnavailableError("ClickHouse analytics is unavailable")
        params: dict[str, Any] = {
            "tenants": tuple(_tenant_values_for_query(plan["tenant_id"])),
            "start": start or plan["start_time"],
            "end": end or plan["end_time"],
        }
        where = (
            " WHERE tenant_id IN %(tenants)s AND event_time >= %(start)s AND event_time < %(end)s"
            " AND timestamp >= %(start)s AND timestamp < %(end)s"
        )
        settings = {"max_execution_time": max_execution_time, "max_threads": max_threads}

        def top(col: str, limit: int) -> list[dict[str, Any]]:
            lim = int(inner_limit or limit)
            sql = (
                f"SELECT {col} AS val, count() AS c FROM telemetry_events{where} AND {col} != '' "
                f"GROUP BY val ORDER BY c DESC LIMIT {lim}"
            )
            try:
                r = self._run_ch_query(ch, sql, params, settings, f"{query_id}-{col}")
            except AnalyticsUnavailableError:
                raise
            except Exception as exc:
                raise AnalyticsUnavailableError("ClickHouse facet query failed") from exc
            return [{"value": str(row[0]), "count": int(row[1])} for row in (getattr(r, "result_rows", None) or [])]

        return {
            "event_types": top("collector_name", self._FACET_LIMITS["event_types"]),
            "hostnames": top("hostname", self._FACET_LIMITS["hostnames"]),
            "users": top("username", self._FACET_LIMITS["users"]),
            "statuses": top("status", self._FACET_LIMITS["statuses"]),
            "processes": top("process_name", self._FACET_LIMITS["processes"]),
        }

    def _facets_postgres(
        self,
        plan: dict[str, Any],
        *,
        start: datetime | None = None,
        end: datetime | None = None,
        inner_limit: int | None = None,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        try:
            return self._facets_postgres_inner(plan, start or plan["start_time"], end or plan["end_time"],
                                               inner_limit, timeout_ms)
        except QueryTimeoutError:
            raise
        except Exception as exc:
            _raise_if_pg_timeout(exc)
            raise

    def _facets_postgres_inner(
        self,
        plan: dict[str, Any],
        start: datetime,
        end: datetime,
        inner_limit: int | None,
        timeout_ms: int | None,
    ) -> dict[str, Any]:
        pg = getattr(self.storage, "pg", self.storage)
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            is_sqlite = _is_sqlite_cursor(cur)
            schema = _collector_results_schema(pg, cur, is_sqlite)
            _apply_statement_timeout(cur, is_sqlite, timeout_ms)
            has_tenant = schema["tenant"]
            if not has_tenant and plan["tenant_id"] != DEFAULT_TENANT_ID:
                return {"event_types": [], "hostnames": [], "users": [], "statuses": [], "processes": []}

            clauses: list[str] = []
            params: list[Any] = []
            if has_tenant:
                tvals = _tenant_values_for_query(plan["tenant_id"])
                clauses.append("cr.tenant_id IN (" + ",".join("%s" for _ in tvals) + ")")
                params.extend(tvals)
            start_b = start.isoformat(sep=" ") if is_sqlite else start
            end_b = end.isoformat(sep=" ") if is_sqlite else end
            # SQLite stores ISO text ('T' separator); compare it like the bound strings (PostgreSQL: timestamptz).
            ts_cmp = "REPLACE(cr.collector_collected_at, 'T', ' ')" if is_sqlite else "cr.collector_collected_at"
            clauses.append(f"{ts_cmp} >= %s AND {ts_cmp} < %s")
            params.extend([start_b, end_b])
            where = " WHERE " + " AND ".join(clauses)

            def query_dim(expr: str, join_rp: bool = False, lim: int = 15) -> list[dict[str, Any]]:
                lim = int(inner_limit or lim)
                join_sql = " LEFT JOIN raw_payloads rp ON cr.payload_id = rp.payload_id" if join_rp else ""
                sql = (
                    f"SELECT {expr} AS val, COUNT(*) AS c FROM collector_results cr{join_sql}"
                    f"{where} AND {expr} IS NOT NULL AND {expr} != '' "
                    f"GROUP BY val ORDER BY c DESC LIMIT {lim}"
                )
                cur.execute(sql, tuple(params))
                return [{"value": str(r[0]), "count": int(r[1])} for r in cur.fetchall()]

            return {
                "event_types": query_dim("cr.collector", lim=20),
                "hostnames": query_dim("cr.hostname", lim=15),
                "users": (
                    query_dim("cr.username", lim=15)
                    if schema["projection"]
                    else query_dim("rp.username", join_rp=True, lim=15)
                ),
                "statuses": query_dim("cr.status", lim=10),
                "processes": query_dim("cr.process_name", lim=15) if schema["projection"] else [],
            }
