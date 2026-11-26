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
from server.api.deps import OperatorPrincipal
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
    compile_search_plan,
)
from server.services.query_scheduler import query_scheduler
from server.services.snapshot_service import issue_snapshot_token, verify_snapshot_token
from server.storage.telemetry_cursor import decode_cursor_with_snapshot, encode_cursor, filter_key
from server.storage.watermark import read_tenant_watermark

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


class EventQueryService:
    """Executes bounded SOC queries across ClickHouse or PostgreSQL with tenant isolation."""

    def __init__(self, storage: Any) -> None:
        if storage is None:
            raise ServiceUnavailableError("Telemetry storage is unavailable", status_code=503)
        self.storage = storage
        self.backend = getattr(storage, "telemetry_read_backend", "postgres")

    def _cache_key(self, prefix: str, principal: OperatorPrincipal, plan: dict[str, Any], snapshot_seq: int) -> str:
        raw = json.dumps(
            {
                "tenant": principal.tenant_id,
                "perms": sorted(principal.permissions),
                "plan": {k: v for k, v in plan.items() if k != "workload"},
                "seq": snapshot_seq,
                "backend": self.backend,
            },
            sort_keys=True,
            default=str,
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
        rev = getattr(type(self.storage), "cache_revision", 0)
        return f"v1:{prefix}:{principal.tenant_id}:{rev}:{digest}"

    def search_events(
        self,
        principal: OperatorPrincipal,
        req: EventSearchRequest,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        plan = compile_search_plan(principal, req)
        tenant_id = plan["tenant_id"]

        watermark = read_tenant_watermark(self.storage, tenant_id)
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

        cursor_pos = None
        if plan["cursor"]:
            try:
                c_ts, c_id, c_snap = decode_cursor_with_snapshot(
                    plan["cursor"],
                    self.backend,
                    fkey,
                    expected_tenant_id=tenant_id,
                )
            except ValueError as exc:
                raise ValidationError(str(exc), status_code=422) from exc
            if c_snap is not None and not plan["snapshot"]:
                snapshot_seq = c_snap
            cursor_pos = (c_ts, c_id)

        cache_key = self._cache_key("search", principal, plan, snapshot_seq)
        cached = api_cache.get(cache_key)
        if cached is not None:
            return cached

        with query_scheduler.admit(plan["workload"], storage=self.storage) as (policy, qid):
            if self.backend == "clickhouse":
                items, has_more, partial = self._search_clickhouse(
                    plan, snapshot_seq, cursor_pos, fkey, policy.max_execution_time, policy.max_threads, qid
                )
            else:
                items, has_more, partial = self._search_postgres(
                    plan, snapshot_seq, cursor_pos
                )

        next_cursor = None
        if has_more and items:
            last = items[-1]
            next_cursor = encode_cursor(
                self.backend,
                fkey,
                last["event_time"],
                last["event_id"],
                snapshot_seq=snapshot_seq,
                tenant_id=tenant_id,
            )

        snapshot_token = plan["snapshot"] or issue_snapshot_token(tenant_id, snapshot_seq)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        lag_ms = max(0, (latest_seq - snapshot_seq) * 50)
        if items:
            try:
                ev_dt = datetime.fromisoformat(items[0]["event_time"].replace("Z", "+00:00"))
                in_dt = datetime.fromisoformat(items[0]["ingest_time"].replace("Z", "+00:00"))
                lag_ms = max(0, int((in_dt - ev_dt).total_seconds() * 1000))
            except Exception:
                pass

        response = {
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
                "backend": self.backend,
            },
        }
        ttl = 30.0 if plan["cursor"] or plan["snapshot"] else 3.0
        api_cache.set(cache_key, response, ttl=ttl)
        return response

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
        clauses = [
            "tenant_id IN %(tenants)s",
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
                f"(timestamp, event_id) {op} (parseDateTime64BestEffort(%(cursor_time)s, 3, 'UTC'), toUUID(%(cursor_id)s))"
            )

        order_dir = "DESC" if desc else "ASC"
        where = " WHERE " + " AND ".join(clauses)
        sql = (
            "SELECT event_id, payload_id, timestamp, ingest_time, ingest_seq, agent_id, hostname, username, "
            "collector_name, status, event_action, severity, process_name, file_path, dest_ip, file_hash, "
            "process_guid, usb_device_id, correlation_id, summary_preview "
            f"FROM telemetry_events{where} "
            f"ORDER BY timestamp {order_dir}, event_id {order_dir} "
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
        for raw in rows:
            d = dict(zip(cols, raw))
            ev_time = _utc_iso(d.get("timestamp"))
            in_time = _utc_iso(d.get("ingest_time")) or ev_time
            col_name = str(d.get("collector_name") or "")
            items.append(
                {
                    "event_id": str(d.get("event_id") or ""),
                    "payload_id": str(d.get("payload_id") or ""),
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

    def _search_postgres(
        self,
        plan: dict[str, Any],
        snapshot_seq: int,
        cursor_pos: tuple[str | None, str | int] | None,
    ) -> tuple[list[dict[str, Any]], bool, bool]:
        pg = getattr(self.storage, "pg", self.storage)
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            raw_cur = getattr(cur, "_cursor", cur)
            is_sqlite = type(raw_cur).__module__.startswith("sqlite3") or hasattr(cur, "_adapt_sql")
            has_tenant = _table_has_column(cur, "collector_results", "tenant_id", is_sqlite)
            has_seq = _table_has_column(cur, "collector_results", "ingest_seq", is_sqlite)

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

    def get_event_detail(self, principal: OperatorPrincipal, event_id: str) -> dict[str, Any]:
        clean_id = (event_id or "").strip()
        if not clean_id:
            raise ValidationError("event_id is required", status_code=422)

        detail: dict[str, Any] | None = None
        event_tenant: str | None = None

        if self.backend == "clickhouse":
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
                    raw_cur = getattr(cur, "_cursor", cur)
                    is_sqlite = type(raw_cur).__module__.startswith("sqlite3") or hasattr(cur, "_adapt_sql")
                    if _table_has_column(cur, "collector_results", "tenant_id", is_sqlite):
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

    def get_histogram(self, principal: OperatorPrincipal, req: EventAggregateRequest) -> dict[str, Any]:
        plan = compile_search_plan(principal, req)
        tenant_id = plan["tenant_id"]
        watermark = read_tenant_watermark(self.storage, tenant_id)
        cache_key = self._cache_key("histogram", principal, plan, int(watermark["ingest_seq"]))
        hit = api_cache.get(cache_key)
        if hit is not None:
            return hit

        window_sec = (plan["end_time"] - plan["start_time"]).total_seconds()
        if plan["interval"]:
            interval = plan["interval"]
        elif window_sec <= 3600:
            interval = "1m"
        elif window_sec <= 86400:
            interval = "15m"
        elif window_sec <= 7 * 86400:
            interval = "2h"
        else:
            interval = "1d"

        with query_scheduler.admit("dashboard_aggregate", storage=self.storage) as (policy, qid):
            if self.backend == "clickhouse":
                buckets = self._histogram_clickhouse(plan, interval, policy.max_execution_time, policy.max_threads, qid)
            else:
                buckets = self._histogram_postgres(plan, interval)

        res = {
            "interval": interval,
            "start": _utc_iso(plan["start_time"]),
            "end": _utc_iso(plan["end_time"]),
            "total_events": sum(b["count"] for b in buckets),
            "buckets": buckets,
        }
        api_cache.set(cache_key, res, ttl=15.0)
        return res

    def _histogram_clickhouse(
        self,
        plan: dict[str, Any],
        interval: str,
        max_execution_time: int,
        max_threads: int,
        query_id: str,
    ) -> list[dict[str, Any]]:
        ch = getattr(self.storage, "ch", None)
        if ch is None or not getattr(ch, "is_connected", lambda: False)():
            raise AnalyticsUnavailableError("ClickHouse analytics is unavailable")
        fn_map = {
            "1m": "toStartOfMinute(timestamp)",
            "5m": "toStartOfFiveMinutes(timestamp)",
            "10m": "toStartOfTenMinutes(timestamp)",
            "15m": "toStartOfInterval(timestamp, INTERVAL 15 MINUTE)",
            "1h": "toStartOfHour(timestamp)",
            "2h": "toStartOfInterval(timestamp, INTERVAL 2 HOUR)",
            "1d": "toStartOfDay(timestamp)",
        }
        bucket_expr = fn_map[interval]
        params: dict[str, Any] = {
            "tenants": tuple(_tenant_values_for_query(plan["tenant_id"])),
            "start": plan["start_time"],
            "end": plan["end_time"],
        }
        clauses = ["tenant_id IN %(tenants)s", "timestamp >= %(start)s", "timestamp < %(end)s"]
        if plan["endpoint_ids"]:
            params["endpoint_ids"] = tuple(plan["endpoint_ids"])
            clauses.append("(agent_id IN %(endpoint_ids)s OR hostname IN %(endpoint_ids)s)")
        if plan["severity_min"] > 0:
            params["severity_min"] = plan["severity_min"]
            clauses.append("severity >= %(severity_min)s")
        where = " WHERE " + " AND ".join(clauses)
        sql = f"SELECT {bucket_expr} AS t, count() AS c FROM telemetry_events{where} GROUP BY t ORDER BY t"
        res = self._run_ch_query(
            ch, sql, params, {"max_execution_time": max_execution_time, "max_threads": max_threads}, query_id
        )
        return [{"timestamp": _utc_iso(r[0]), "count": int(r[1])} for r in (getattr(res, "result_rows", None) or [])]

    def _histogram_postgres(self, plan: dict[str, Any], interval: str) -> list[dict[str, Any]]:
        pg = getattr(self.storage, "pg", self.storage)
        substr_map = {"1m": 16, "5m": 16, "10m": 16, "15m": 16, "1h": 13, "2h": 13, "1d": 10}
        slen = substr_map.get(interval, 16)
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            raw_cur = getattr(cur, "_cursor", cur)
            is_sqlite = type(raw_cur).__module__.startswith("sqlite3") or hasattr(cur, "_adapt_sql")
            has_tenant = _table_has_column(cur, "collector_results", "tenant_id", is_sqlite)
            if not has_tenant and plan["tenant_id"] != DEFAULT_TENANT_ID:
                return []
            clauses: list[str] = []
            params: list[Any] = []
            if has_tenant:
                tvals = _tenant_values_for_query(plan["tenant_id"])
                clauses.append("cr.tenant_id IN (" + ",".join("%s" for _ in tvals) + ")")
                params.extend(tvals)
            start_b = plan["start_time"].isoformat(sep=" ") if is_sqlite else plan["start_time"]
            end_b = plan["end_time"].isoformat(sep=" ") if is_sqlite else plan["end_time"]
            clauses.append("cr.collector_collected_at >= %s AND cr.collector_collected_at < %s")
            params.extend([start_b, end_b])
            if plan["endpoint_ids"]:
                ph = ",".join("%s" for _ in plan["endpoint_ids"])
                clauses.append(f"(cr.agent_id IN ({ph}) OR cr.hostname IN ({ph}))")
                params.extend(plan["endpoint_ids"])
                params.extend(plan["endpoint_ids"])
            where = " WHERE " + " AND ".join(clauses)
            sql = (
                f"SELECT SUBSTR(CAST(cr.collector_collected_at AS TEXT), 1, {slen}) AS t, COUNT(*) AS c "
                f"FROM collector_results cr{where} GROUP BY t ORDER BY t"
            )
            cur.execute(sql, tuple(params))
            buckets: list[dict[str, Any]] = []
            for t_val, c_val in cur.fetchall():
                raw_t = str(t_val or "").replace(" ", "T")
                if len(raw_t) == 10:
                    raw_t += "T00:00:00Z"
                elif len(raw_t) == 13:
                    raw_t += ":00:00Z"
                elif len(raw_t) == 16:
                    raw_t += ":00Z"
                elif raw_t and not raw_t.endswith("Z"):
                    raw_t += "Z"
                buckets.append({"timestamp": raw_t, "count": int(c_val)})
            return buckets

    def get_facets(self, principal: OperatorPrincipal, req: EventAggregateRequest) -> dict[str, Any]:
        plan = compile_search_plan(principal, req)
        tenant_id = plan["tenant_id"]
        watermark = read_tenant_watermark(self.storage, tenant_id)
        cache_key = self._cache_key("facets", principal, plan, int(watermark["ingest_seq"]))
        hit = api_cache.get(cache_key)
        if hit is not None:
            return hit

        with query_scheduler.admit("dashboard_aggregate", storage=self.storage) as (policy, qid):
            if self.backend == "clickhouse":
                facets = self._facets_clickhouse(plan, policy.max_execution_time, policy.max_threads, qid)
            else:
                facets = self._facets_postgres(plan)
        api_cache.set(cache_key, facets, ttl=15.0)
        return facets

    def _facets_clickhouse(
        self,
        plan: dict[str, Any],
        max_execution_time: int,
        max_threads: int,
        query_id: str,
    ) -> dict[str, Any]:
        ch = getattr(self.storage, "ch", None)
        if ch is None or not getattr(ch, "is_connected", lambda: False)():
            raise AnalyticsUnavailableError("ClickHouse analytics is unavailable")
        params: dict[str, Any] = {
            "tenants": tuple(_tenant_values_for_query(plan["tenant_id"])),
            "start": plan["start_time"],
            "end": plan["end_time"],
        }
        where = " WHERE tenant_id IN %(tenants)s AND timestamp >= %(start)s AND timestamp < %(end)s"
        settings = {"max_execution_time": max_execution_time, "max_threads": max_threads}

        def top(col: str, limit: int = 12) -> list[dict[str, Any]]:
            sql = (
                f"SELECT {col} AS val, count() AS c FROM telemetry_events{where} AND {col} != '' "
                f"GROUP BY val ORDER BY c DESC LIMIT {limit}"
            )
            r = self._run_ch_query(ch, sql, params, settings, f"{query_id}-{col}")
            return [{"value": str(row[0]), "count": int(row[1])} for row in (getattr(r, "result_rows", None) or [])]

        return {
            "event_types": top("collector_name", 20),
            "hostnames": top("hostname", 15),
            "users": top("username", 15),
            "statuses": top("status", 10),
            "processes": top("process_name", 15),
        }

    def _facets_postgres(self, plan: dict[str, Any]) -> dict[str, Any]:
        pg = getattr(self.storage, "pg", self.storage)
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            raw_cur = getattr(cur, "_cursor", cur)
            is_sqlite = type(raw_cur).__module__.startswith("sqlite3") or hasattr(cur, "_adapt_sql")
            has_tenant = _table_has_column(cur, "collector_results", "tenant_id", is_sqlite)
            if not has_tenant and plan["tenant_id"] != DEFAULT_TENANT_ID:
                return {"event_types": [], "hostnames": [], "users": [], "statuses": [], "processes": []}

            clauses: list[str] = []
            params: list[Any] = []
            if has_tenant:
                tvals = _tenant_values_for_query(plan["tenant_id"])
                clauses.append("cr.tenant_id IN (" + ",".join("%s" for _ in tvals) + ")")
                params.extend(tvals)
            start_b = plan["start_time"].isoformat(sep=" ") if is_sqlite else plan["start_time"]
            end_b = plan["end_time"].isoformat(sep=" ") if is_sqlite else plan["end_time"]
            clauses.append("cr.collector_collected_at >= %s AND cr.collector_collected_at < %s")
            params.extend([start_b, end_b])
            where = " WHERE " + " AND ".join(clauses)

            def query_dim(expr: str, join_rp: bool = False, lim: int = 15) -> list[dict[str, Any]]:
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
                "users": query_dim("rp.username", join_rp=True, lim=15),
                "statuses": query_dim("cr.status", lim=10),
                "processes": [],
            }
