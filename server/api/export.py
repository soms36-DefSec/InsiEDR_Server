from __future__ import annotations

import anyio
import csv
import io
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Generator, Iterable
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from server.api.deps import get_storage, dashboard_principal, DashboardPrincipal
from server.config import config
from server.risk.presentation import is_test_risk_event
from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id

router = APIRouter(prefix="/api", tags=["Streaming Export"])
bp = router  # Backward compatibility alias

CHUNK_BATCH_SIZE = 1000


def _format_timestamp(val: Any) -> str:
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val or "")


def _safe_csv_row(values: Iterable[Any]) -> list[Any]:
    from server.services import export_engine as engine

    return [engine.sanitize_spreadsheet_cell(v) for v in values]


def _safe_xlsx_row(values: Iterable[Any]) -> list[Any]:
    from server.services import export_engine as engine

    return [engine._xlsx_value(v) for v in values]


def _agent_tenant_lookup(storage) -> dict[str, str]:
    mapping: dict[str, str] = {}
    if storage is not None and callable(getattr(storage, "list_agents", None)):
        try:
            for agent in storage.list_agents(limit=5000, offset=0) or []:
                aid = str(agent.get("agent_id") or "")
                raw_tid = agent.get("tenant_id")
                if aid and raw_tid is not None and str(raw_tid).strip():
                    mapping[aid] = normalize_tenant_id(str(raw_tid))
        except Exception:
            pass
    return mapping


def _row_belongs_to_tenant(row: dict[str, Any], tenant_id: str | None, agent_tenants: dict[str, str]) -> bool:
    if not tenant_id:
        return True
    raw_tid = row.get("tenant_id")
    if raw_tid is not None and str(raw_tid).strip():
        return normalize_tenant_id(str(raw_tid)) == tenant_id
    aid = str(row.get("agent_id") or "")
    owner = agent_tenants.get(aid) or config.agent_tenants.get(aid, DEFAULT_TENANT_ID)
    return normalize_tenant_id(owner) == tenant_id


def _has_sql_storage(storage) -> bool:
    pg = getattr(storage, "pg", storage) if storage is not None else None
    return callable(getattr(pg, "connection", None))


def _iter_chunked_rows(
    storage,
    fetch_page: Callable[[int, int], list[dict[str, Any]]],
    limit: int,
    *,
    tenant_id: str | None = None,
) -> Generator[list[dict[str, Any]], None, None]:
    """Fetch rows in bounded CHUNK_BATCH_SIZE batches under export admission control when SQL-backed."""
    from server.services import export_engine as engine

    agent_tenants = _agent_tenant_lookup(storage) if tenant_id else {}
    sql_backed = _has_sql_storage(storage)
    offset = 0
    exported = 0
    while exported < limit:
        batch_limit = min(CHUNK_BATCH_SIZE, limit - exported)
        if sql_backed:
            with engine.admit_export_chunk(storage):
                rows = list(fetch_page(batch_limit, offset) or [])
        else:
            rows = list(fetch_page(batch_limit, offset) or [])
        if not rows:
            break
        filtered = [r for r in rows if _row_belongs_to_tenant(r, tenant_id, agent_tenants)] if tenant_id else rows
        if filtered:
            yield filtered[: limit - exported]
            exported += len(filtered[: limit - exported])
        offset += len(rows)
        if len(rows) < batch_limit:
            break


def _stream_csv_logs(
    storage,
    filters: dict[str, Any],
    limit: int,
    *,
    record_schema_version: int | None = None,
    agent_version: str | None = None,
    tenant_id: str | None = None,
) -> Generator[str, None, None]:
    """Generator yielding CSV rows in chunks for telemetry logs."""
    agent_tenants = _agent_tenant_lookup(storage) if tenant_id else {}
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    # Header
    writer.writerow([
        "id",
        "collected_at",
        "agent_id",
        "hostname",
        "username",
        "collector",
        "status",
        "payload_json",
    ])
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)

    offset = 0
    exported = 0
    cursor = None

    while exported < limit:
        batch_limit = min(CHUNK_BATCH_SIZE, limit - exported)
        page = None
        if getattr(type(storage),'cache_revision',None) is not None:
            page = storage.get_telemetry_page(limit=batch_limit,cursor=cursor,**filters)
            rows = page['logs']
        else:
            rows = storage.list_logs(limit=batch_limit, offset=offset, **filters)
        if not rows:
            break

        emitted_in_page = 0
        for row in rows:
            if tenant_id and not _row_belongs_to_tenant(row, tenant_id, agent_tenants):
                continue
            if not _row_matches_schema_version(row, record_schema_version, agent_version):
                continue
            payload_str = ""
            if row.get("payload"):
                payload_str = json.dumps(row["payload"], default=str)
            elif row.get("payload_json"):
                payload_str = str(row["payload_json"])
            elif row.get("encrypted_envelope_json"):
                payload_str = str(row["encrypted_envelope_json"])

            writer.writerow(_safe_csv_row([
                row.get("event_id") or row.get("id") or row.get("payload_id", ""),
                _format_timestamp(row.get("timestamp") or row.get("collected_at") or row.get("payload_collected_at") or row.get("received_at")),
                row.get("agent_id", ""),
                row.get("hostname", ""),
                row.get("username", ""),
                row.get("collector_name") or row.get("collector", ""),
                row.get("status") or row.get("validation_status", ""),
                payload_str or str(row.get("summary_preview") or ""),
            ]))
            emitted_in_page += 1
            if exported + emitted_in_page >= limit:
                break

        if emitted_in_page:
            yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)

        count = len(rows)
        exported += emitted_in_page
        offset += count
        if page is not None:
            cursor = page['next_cursor']
            if not cursor:
                break
        if count < batch_limit:
            break


def _stream_json_logs(
    storage,
    filters: dict[str, Any],
    limit: int,
    *,
    record_schema_version: int | None = None,
    agent_version: str | None = None,
    tenant_id: str | None = None,
) -> Generator[str, None, None]:
    """Generator yielding JSON lines (NDJSON) for telemetry logs."""
    agent_tenants = _agent_tenant_lookup(storage) if tenant_id else {}
    offset = 0
    exported = 0
    cursor = None

    while exported < limit:
        batch_limit = min(CHUNK_BATCH_SIZE, limit - exported)
        page = None
        if getattr(type(storage),'cache_revision',None) is not None:
            page = storage.get_telemetry_page(limit=batch_limit,cursor=cursor,**filters)
            rows = page['logs']
        else:
            rows = storage.list_logs(limit=batch_limit, offset=offset, **filters)
        if not rows:
            break

        emitted_in_page = 0
        for row in rows:
            if tenant_id and not _row_belongs_to_tenant(row, tenant_id, agent_tenants):
                continue
            if not _row_matches_schema_version(row, record_schema_version, agent_version):
                continue
            # Symmetrically guarantee canonical aliases for consumers
            if "id" not in row and "event_id" in row:
                row["id"] = row["event_id"]
            elif "id" not in row and "payload_id" in row:
                row["id"] = row["payload_id"]
            if "collected_at" not in row and "timestamp" in row:
                row["collected_at"] = row["timestamp"]
            elif "collected_at" not in row and "payload_collected_at" in row:
                row["collected_at"] = row["payload_collected_at"]
            if "collector" not in row and "collector_name" in row:
                row["collector"] = row["collector_name"]
            if "status" not in row and "validation_status" in row:
                row["status"] = row["validation_status"]
            yield json.dumps(row, default=str) + "\n"
            emitted_in_page += 1
            if exported + emitted_in_page >= limit:
                break

        count = len(rows)
        exported += emitted_in_page
        offset += count
        if page is not None:
            cursor = page['next_cursor']
            if not cursor:
                break
        if count < batch_limit:
            break


def _stream_csv_threats(storage, limit: int, *, tenant_id: str | None = None) -> Generator[str, None, None]:
    """Generator yielding CSV rows for risk events."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    writer.writerow([
        "id",
        "created_at",
        "payload_id",
        "agent_id",
        "username",
        "risk_level",
        "risk_score",
        "summary",
        "correlated_signals_json",
        "data_type",
    ])
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)

    for rows in _iter_chunked_rows(
        storage,
        lambda b_lim, off: storage.list_risk_events(limit=b_lim, offset=off),
        limit,
        tenant_id=tenant_id,
    ):
        for row in rows:
            signals_str = ""
            signals = row.get("correlated_signals_json")
            if isinstance(signals, (dict, list)):
                signals_str = json.dumps(signals)
            elif signals is not None:
                signals_str = str(signals)

            writer.writerow(_safe_csv_row([
                row.get("id", ""),
                _format_timestamp(row.get("created_at")),
                row.get("payload_id", ""),
                row.get("agent_id", ""),
                row.get("username", ""),
                (row.get("risk_level") or "").upper(),
                row.get("risk_score", 0.0),
                row.get("summary", ""),
                signals_str,
                "TEST" if is_test_risk_event(row, config.test_agent_ids) else "PRODUCTION",
            ]))

        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)


def _stream_json_threats(storage, limit: int, *, tenant_id: str | None = None) -> Generator[str, None, None]:
    """Generator yielding JSON lines for risk events."""
    for rows in _iter_chunked_rows(
        storage,
        lambda b_lim, off: storage.list_risk_events(limit=b_lim, offset=off),
        limit,
        tenant_id=tenant_id,
    ):
        for row in rows:
            tagged = dict(row)
            tagged["is_test"] = is_test_risk_event(row, config.test_agent_ids)
            yield json.dumps(tagged, default=str) + "\n"


def _row_matches_schema_version(
    row: dict[str, Any],
    record_schema_version: int | None,
    agent_version: str | None,
) -> bool:
    if record_schema_version is None and not agent_version:
        return True
    from server.storage.telemetry_projection import extract_agent_version, extract_record_schema_version

    payload_obj = row.get("payload") or row.get("payload_json")
    if isinstance(payload_obj, str):
        try:
            payload_obj = json.loads(payload_obj)
        except ValueError:
            payload_obj = {}
    if record_schema_version is not None:
        rsv = row.get("record_schema_version")
        if rsv is None:
            rsv = extract_record_schema_version(payload_obj, row)
        if rsv is None or int(rsv) != int(record_schema_version):
            return False
    if agent_version:
        av = row.get("agent_version")
        if av is None or not str(av).strip():
            av = extract_agent_version(payload_obj, row)
        if str(av or "").strip() != agent_version.strip():
            return False
    return True


def _resolve_time_alias(
    primary: str | None,
    alias: str | None,
    primary_name: str,
    alias_name: str,
) -> str | None:
    p = primary.strip() if isinstance(primary, str) and primary.strip() else None
    a = alias.strip() if isinstance(alias, str) and alias.strip() else None
    if p and a and p != a:
        from server.api.errors import ValidationError

        raise ValidationError(
            f"Conflicting query parameters: {primary_name}={p!r} vs {alias_name}={a!r}",
            status_code=422,
        )
    return p or a


def _parse_utc_dt(value: Any, *, is_end: bool = False) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    raw = str(value).strip()
    if not raw:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        day = datetime.fromisoformat(raw).replace(tzinfo=timezone.utc)
        return day + timedelta(days=1) - timedelta(microseconds=1) if is_end else day
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _extract_keystroke_metrics(r: dict[str, Any]) -> tuple[Any, Any, Any, Any, Any, Any, str]:
    """Extract biometric metrics while suppressing stale carried-over ending_gauges on empty windows."""
    p = r.get("payload") or r.get("payload_json") or {}
    if isinstance(p, str):
        try:
            p = json.loads(p)
        except Exception:
            p = {}
    if not isinstance(p, dict):
        p = {}
    features = r.get("features_json") or {}
    if isinstance(features, str):
        try:
            features = json.loads(features)
        except Exception:
            features = {}
    if not isinstance(features, dict):
        features = {}

    gauges = p.get("ending_gauges") if isinstance(p.get("ending_gauges"), dict) else {}
    counters = p.get("counters") if isinstance(p.get("counters"), dict) else {}

    # Detect explicit zero-activity window-summary records so stale ending_gauges never leak through.
    has_sample_counter = (
        "keystroke_samples" in counters
        or "keystroke_total_keys" in counters
        or "dwell_sample_count" in p
        or "total_keys_sampled" in p
    )
    sample_count = (
        p.get("dwell_sample_count")
        if "dwell_sample_count" in p
        else counters.get("keystroke_samples", 0)
    ) or 0
    total_keys = (
        p.get("total_keys_sampled")
        if "total_keys_sampled" in p
        else counters.get("keystroke_total_keys", 0)
    ) or 0
    raw_timings_list = p.get("keystroke_timings") or []
    def _safe_int(val: Any) -> int:
        try:
            return int(float(val))
        except (TypeError, ValueError):
            return 0

    is_empty_window = (
        has_sample_counter
        and _safe_int(sample_count) == 0
        and _safe_int(total_keys) == 0
        and not raw_timings_list
    )
    if is_empty_window:
        return ("", "", "", "", "", "", json.dumps([]))

    def _ks_val(key: str):
        for src in (p, gauges, features):
            v = src.get(key)
            if v is not None and v != "":
                return v
        return ""

    mean_flight = _ks_val("mean_flight_time_ms")
    std_flight = _ks_val("std_flight_time_ms")
    mean_dwell = _ks_val("mean_dwell_time_ms")
    std_dwell = _ks_val("std_dwell_time_ms")
    speed_cpm = _ks_val("typing_speed_cpm")
    backspace = _ks_val("backspace_ratio")
    if backspace == "":
        tk = (
            p.get("total_keys_sampled")
            or p.get("keystroke_total_keys")
            or counters.get("keystroke_total_keys")
            or features.get("keystroke_total_keys")
            or 0
        )
        bs_count = (
            p.get("backspace_count")
            or p.get("keystroke_backspaces")
            or counters.get("keystroke_backspaces")
            or features.get("keystroke_backspaces")
            or 0
        )
        if tk:
            backspace = round(float(bs_count) / float(tk), 3)
    return (mean_flight, std_flight, mean_dwell, std_dwell, speed_cpm, backspace, json.dumps(raw_timings_list))


@router.get("/v1/export/logs")
@router.get("/export/logs")
@router.get("/v1/export/logs.csv")
@router.get("/export/logs.csv")
@router.get("/v1/export/logs.json")
@router.get("/export/logs.json")
async def export_logs(
    request: Request,
    format: str = Query("csv"),
    limit: int = Query(50000),
    agent_id: str | None = None,
    hostname: str | None = None,
    username: str | None = None,
    collector: str | None = None,
    status: str | None = None,
    search: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    start: str | None = None,
    end: str | None = None,
    record_schema_version: int | None = Query(None, ge=0, description="Filter by payload record_schema_version (e.g. 2)"),
    agent_version: str | None = Query(None, description="Filter by payload agent_version (e.g. 2.1.0)"),
    include_payload: str | None = None,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Stream telemetry logs in CSV or JSON format with constant memory usage.

    Audit Phase X: with SQL storage this reads Log Explorer's projected rows through the export engine
    (5,000-row keyset chunks, PostgreSQL hot window + ClickHouse for replicated older ranges, payloads from
    PostgreSQL within 14 days and from ClickHouse after). The CSV header and NDJSON aliases are unchanged.
    """
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    eff_start = _resolve_time_alias(start_time, start, "start_time", "start")
    eff_end = _resolve_time_alias(end_time, end, "end_time", "end")

    path = request.url.path.lower()
    if path.endswith(".json") or path.endswith(".jsonl"):
        export_format = "json"
    elif path.endswith(".csv"):
        export_format = "csv"
    else:
        export_format = format.lower()

    bounded_limit = min(max(1, limit), 200000)
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    is_json = export_format in ("json", "jsonl")
    mimetype = "application/x-ndjson" if is_json else "text/csv; charset=utf-8"
    filename = f"insiedr_telemetry_{timestamp_str}.{'jsonl' if is_json else 'csv'}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-cache"}

    pg = getattr(storage, "pg", storage)
    if callable(getattr(pg, "connection", None)):
        from server.services import export_engine as engine

        req = engine.legacy_search_request(
            agent_id=agent_id, hostname=hostname, username=username, status=status, search=search,
            start_time=eff_start, end_time=eff_end,
        )
        # Validate before the 200 status line goes out; the generator only fetches rows.
        plan = engine.plan_export(operator, req, collector_names=[collector] if collector else None)
        include_payload = include_payload_flag(include_payload)
        chunks = engine.iter_export_chunks(
            storage,
            operator,
            plan,
            max_rows=bounded_limit,
            include_payload=include_payload,
            record_schema_version=record_schema_version,
            agent_version=agent_version.strip() if agent_version and agent_version.strip() else None,
        )
        writer = engine.iter_ndjson if is_json else engine.iter_csv
        return StreamingResponse(writer(chunks, include_payload=include_payload, legacy=True),
                                 media_type=mimetype, headers=headers)

    filters = {
        k: v for k, v in {
            "agent_id": agent_id,
            "hostname": hostname,
            "username": username,
            "collector": collector,
            "status": status,
            "search": search,
            "start_time": eff_start,
            "end_time": eff_end,
        }.items() if v
    }
    # Storage without SQL (RAM telemetry, tests): the pre-Phase-X page loop.
    eff_agent_ver = agent_version.strip() if agent_version and agent_version.strip() else None
    tenant_id = getattr(operator, "tenant_id", None)
    generator = (
        _stream_json_logs(
            storage, filters, bounded_limit,
            record_schema_version=record_schema_version, agent_version=eff_agent_ver, tenant_id=tenant_id,
        )
        if is_json
        else _stream_csv_logs(
            storage, filters, bounded_limit,
            record_schema_version=record_schema_version, agent_version=eff_agent_ver, tenant_id=tenant_id,
        )
    )
    return StreamingResponse(generator, media_type=mimetype, headers=headers)


def include_payload_flag(value: str | None) -> bool:
    """``include_payload`` defaults to on for the legacy URLs: their CSV always had a payload_json column."""
    if value is None:
        return True
    return str(value).strip().lower() not in ("0", "false", "no", "off")


@router.get("/v1/export/threats")
@router.get("/export/threats")
@router.get("/v1/export/threats.csv")
@router.get("/export/threats.csv")
@router.get("/v1/export/threats.json")
@router.get("/export/threats.json")
async def export_threats(
    request: Request,
    format: str = Query("csv"),
    limit: int = Query(50000),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Stream risk events and threat detections in CSV or JSON format."""
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    path = request.url.path.lower()
    if path.endswith(".json") or path.endswith(".jsonl"):
        export_format = "json"
    elif path.endswith(".csv"):
        export_format = "csv"
    else:
        export_format = format.lower()

    bounded_limit = min(max(1, limit), 200000)
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if export_format in ("json", "jsonl"):
        generator = _stream_json_threats(storage, bounded_limit, tenant_id=operator.tenant_id)
        mimetype = "application/x-ndjson"
        filename = f"insiedr_threats_{timestamp_str}.jsonl"
    else:
        generator = _stream_csv_threats(storage, bounded_limit, tenant_id=operator.tenant_id)
        mimetype = "text/csv; charset=utf-8"
        filename = f"insiedr_threats_{timestamp_str}.csv"

    return StreamingResponse(
        generator,
        media_type=mimetype,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-cache",
        },
    )


def _resolve_decrypted_payload(row: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve decrypted telemetry payload from raw row data.
    
    Tries stored plaintext payload first, then decrypts encrypted_envelope_json on the fly
    using server crypto plugins so raw_logs and parameters are never null in exported datasets.
    """
    if "_export_decrypted_payload" in row:
        return row["_export_decrypted_payload"]

    raw_payload_data = row.get("payload")
    if not raw_payload_data and row.get("payload_json"):
        try:
            raw_payload_data = json.loads(row["payload_json"])
        except Exception:
            raw_payload_data = None

    if isinstance(raw_payload_data, dict):
        row["_export_decrypted_payload"] = raw_payload_data
        return raw_payload_data

    # Attempt decrypting encrypted_envelope_json on the fly
    envelope = row.get("encrypted_envelope_json")
    if envelope:
        if isinstance(envelope, str):
            try:
                envelope = json.loads(envelope)
            except Exception:
                envelope = None
        if isinstance(envelope, dict):
            scheme = envelope.get("scheme") or row.get("crypto_scheme") or "aes-256-gcm"
            try:
                from server.plugin_registry import registry
                if not registry.schemes():
                    registry.initialize()
                plugin = registry.get(scheme)
                if plugin and hasattr(plugin, "decrypt"):
                    plaintext_bytes = plugin.decrypt(envelope)
                    from server.crypto.stored_payload import decode_stored_payload
                    resolved = decode_stored_payload(plaintext_bytes, envelope)
                    row["_export_decrypted_payload"] = resolved
                    return resolved
            except Exception:
                pass

    row["_export_decrypted_payload"] = None
    return None


def _prepare_training_export_page(storage, rows: list[dict[str, Any]]) -> None:
    """Resolve payloads once and bulk-load fallback features for this page."""
    fallback_ids = []
    for row in rows:
        payload = _resolve_decrypted_payload(row)
        if not isinstance(payload, dict) or not payload.get("collectors"):
            payload_id = row.get("id") or row.get("payload_id")
            if payload_id:
                fallback_ids.append(str(payload_id))

    if not fallback_ids:
        return
    get_vectors = getattr(storage, "get_feature_vectors", None)
    get_vector = getattr(storage, "get_feature_vector", None)
    if callable(get_vectors):
        vectors = get_vectors(fallback_ids)
    elif callable(get_vector):
        # Compatibility for third-party storage adapters without the page API.
        vectors = {
            payload_id: get_vector(payload_id)
            for payload_id in dict.fromkeys(fallback_ids)
        }
    else:
        vectors = {}
    for row in rows:
        payload_id = str(row.get("id") or row.get("payload_id") or "")
        if payload_id in vectors:
            row["features"] = vectors[payload_id]
            row["_features_loaded"] = True


def _freeze_export_window(filters: dict[str, Any]) -> dict[str, Any]:
    """Pin the export to the logs that existed when it started (bug 4).

    The training exports page newest-first with LIMIT/OFFSET; logs arriving mid-export would shift every later
    page, repeating rows and pushing the oldest ones past the row limit.
    """
    frozen = dict(filters)
    if not frozen.get("end_time"):
        frozen["end_time"] = datetime.now(timezone.utc).isoformat()
    return frozen


def _training_page(storage, filters: dict[str, Any], limit: int, offset: int,
                   seen: set[str], *, tenant_id: str | None = None,
                   agent_tenants: dict[str, str] | None = None) -> tuple[list[dict[str, Any]], int]:
    """One page of logs without rows already exported. Returns (new rows, rows fetched) so paging stays exact."""
    fetched = storage.list_logs(limit=limit, offset=offset, **filters)
    fresh = []
    for row in fetched:
        if tenant_id and not _row_belongs_to_tenant(row, tenant_id, agent_tenants or {}):
            continue
        key = str(row.get("payload_id") or row.get("id") or "")
        if key and key in seen:
            continue
        seen.add(key)
        fresh.append(row)
    return fresh, len(fetched)


def _extract_parameters(storage, row: dict[str, Any]) -> dict[str, Any]:
    """Extract model training feature parameters from a telemetry log record."""
    # 1. First extract on-the-fly from decrypted collector payload (Zero DB queries!)
    payload_obj = _resolve_decrypted_payload(row)

    if isinstance(payload_obj, dict):
        features: dict[str, Any] = {}
        if not payload_obj.get("collectors"):
            for key, value in payload_obj.items():
                if key not in ("collectors", "payload_id", "agent_id", "hostname", "username", "collected_at"):
                    features[key] = value
        for collector in payload_obj.get("collectors", []):
            # Every status counts: critical and failed windows are the ones the ML team most needs (bug 3).
            if not isinstance(collector, dict):
                continue
            col_payload = collector.get("payload")
            if not isinstance(col_payload, dict):
                continue
            for key, value in col_payload.items():
                if isinstance(value, dict):
                    for nested_key, nested_value in value.items():
                        if isinstance(nested_value, dict):
                            for feature_name, feature_value in nested_value.items():
                                features.setdefault(feature_name, feature_value)
                        else:
                            features.setdefault(nested_key, nested_value)
                else:
                    features.setdefault(key, value)
        if features:
            return features

    # 2. Check if row already has pre-attached features
    if isinstance(row.get("features"), dict) and row["features"]:
        return row["features"]

    if row.get("_features_loaded"):
        return row.get("features", {})

    # 3. Last resort fallback to storage.get_feature_vector
    payload_id = row.get("id") or row.get("payload_id")
    if payload_id and hasattr(storage, "get_feature_vector") and callable(storage.get_feature_vector):
        try:
            stored_features = storage.get_feature_vector(payload_id)
            if stored_features and isinstance(stored_features, dict):
                return stored_features
        except Exception:
            pass

    return {}


def _build_excel_training_dataset(
    storage,
    filters: dict[str, Any],
    limit: int,
    days: int,
    username: str | None,
    dest: str | None = None,
    *,
    tenant_id: str | None = None,
) -> bytes | str:
    """Build multi-tab Excel spreadsheet (.xlsx) for ML training dataset.

    Audit Phase X: a write-only workbook (rows stream to a spill file in the export directory, not the 64 MB
    ``/tmp`` tmpfs) instead of a styled in-memory workbook, which needed hundreds of MB at the 50k-row cap.
    Header rows keep their styling; data rows are plain. With ``dest`` the workbook is saved there and the path
    returned; otherwise the bytes are returned.
    """
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    from server.services import export_engine as engine

    engine._patch_openpyxl_tempdir()
    wb = Workbook(write_only=True)
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    center_align = Alignment(horizontal="center", vertical="center")

    def header_row(ws, names: list[str], color: str) -> list[Any]:
        fill = PatternFill(start_color=color, end_color=color, fill_type="solid")
        cells = []
        for name in names:
            cell = WriteOnlyCell(ws, value=name)
            cell.font = header_font
            cell.fill = fill
            cell.alignment = center_align
            cells.append(cell)
        return cells

    # Sheet 1: Dataset Overview (User, Collected At, Parameters, Raw Logs, Metadata)
    ws1 = wb.create_sheet("Dataset_Overview")
    headers_ws1 = [
        "User",
        "Collected At",
        "Parameters (Model Features)",
        "Raw Logs",
        "Agent ID",
        "Hostname",
        "Payload ID",
    ]
    for letter, width in zip("ABCDEFG", (18, 24, 45, 50, 18, 20, 36)):
        ws1.column_dimensions[letter].width = width
    ws1.freeze_panes = "A2"
    ws1.append(header_row(ws1, headers_ws1, "1E3A8A"))

    offset = 0
    exported = 0
    filters = _freeze_export_window(filters)
    seen: set[str] = set()
    all_rows_data = []
    all_feature_keys = set()

    while exported < limit:
        batch_limit = min(CHUNK_BATCH_SIZE, limit - exported)
        rows, fetched = _training_page(storage, filters, batch_limit, offset, seen)
        if not fetched:
            break
        _prepare_training_export_page(storage, rows)

        for row in rows:
            user = row.get("username") or "unknown"
            collected_at = _format_timestamp(row.get("collected_at") or row.get("payload_collected_at") or row.get("received_at"))
            agent_id = row.get("agent_id", "")
            hostname = row.get("hostname", "")
            payload_id = row.get("id") or row.get("payload_id", "")

            # Raw logs (never fall back to raw ciphertext envelope in exported datasets)
            raw_payload_data = _resolve_decrypted_payload(row)

            raw_logs_str = json.dumps(raw_payload_data, default=str) if isinstance(raw_payload_data, (dict, list)) else str(raw_payload_data or "")

            # Extracted model parameters
            parameters = _extract_parameters(storage, row)
            all_feature_keys.update(parameters.keys())
            parameters_str = json.dumps(parameters, default=str)

            ws1.append([engine._xlsx_value(v) for v in (
                user, collected_at, parameters_str, raw_logs_str, agent_id, hostname, payload_id,
            )])
            all_rows_data.append((user, collected_at, agent_id, hostname, parameters))

        count = fetched
        exported += count
        offset += count
        if count < batch_limit:
            break

    # Sheet 2: Tabular Feature Matrix (Exploded parameter columns for ML training)
    ws2 = wb.create_sheet("Tabular_Feature_Matrix")
    sorted_features = sorted(list(all_feature_keys))
    headers_ws2 = ["User", "Collected At", "Agent ID", "Hostname"] + sorted_features
    for letter, width in zip("ABCD", (18, 24, 18, 20)):
        ws2.column_dimensions[letter].width = width
    for col_idx, f_name in enumerate(sorted_features, start=5):
        ws2.column_dimensions[get_column_letter(col_idx)].width = max(len(f_name) + 3, 14)
    ws2.freeze_panes = "E2"
    ws2.append(header_row(ws2, headers_ws2, "0F766E"))

    for user, collected_at, agent_id, hostname, params in all_rows_data:
        row_vals = [engine._xlsx_value(v) for v in (user, collected_at, agent_id, hostname)]
        for f_name in sorted_features:
            val = params.get(f_name, 0.0)
            try:
                row_vals.append(float(val) if val is not None else 0.0)
            except (ValueError, TypeError):
                row_vals.append(engine._xlsx_value(str(val)))
        ws2.append(row_vals)

    # Sheet 3: Dataset Metadata
    ws3 = wb.create_sheet("Dataset_Metadata")
    for letter, width in zip("ABC", (28, 40, 55)):
        ws3.column_dimensions[letter].width = width
    ws3.append(header_row(ws3, ["Metadata Field", "Value", "Description"], "334155"))

    metadata_entries = [
        ("Dataset Purpose", "InsiEDR Machine Learning Model Training (Domain IF, XGBoost, RedRVFL)", "Telemetry parameter and raw log dataset"),
        ("Export Timestamp (UTC)", datetime.now(timezone.utc).isoformat(), "Time when dataset was extracted"),
        ("Target User Filter", username or "All Users", "Filtered user or entire fleet"),
        ("Time Window (Days)", f"Last {days} Days", "Rolling temporal window for sample collection"),
        ("Total Telemetry Samples", len(all_rows_data), "Number of telemetry records in dataset"),
        ("Total Unique Feature Parameters", len(sorted_features), "Number of distinct model features in feature matrix"),
        ("InsiEDR Protocol Version", "2.0", "Sensor wire format version"),
        ("Usage in Python", "df = pd.read_excel('filename.xlsx', sheet_name='Tabular_Feature_Matrix')", "Ready for pandas / scikit-learn"),
    ]
    for m_row in metadata_entries:
        ws3.append(list(m_row))

    if dest is not None:
        wb.save(dest)
        return dest
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _stream_csv_training_dataset(
    storage,
    filters: dict[str, Any],
    limit: int,
    *,
    tenant_id: str | None = None,
) -> Generator[str, None, None]:
    """Generator yielding CSV rows for ML model training dataset (User, Parameter, Raw Logs)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    # Header
    writer.writerow([
        "user",
        "collected_at",
        "parameters",
        "raw_logs",
        "agent_id",
        "hostname",
        "payload_id",
    ])
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)

    offset = 0
    exported = 0
    filters = _freeze_export_window(filters)
    seen: set[str] = set()

    while exported < limit:
        batch_limit = min(CHUNK_BATCH_SIZE, limit - exported)
        rows, fetched = _training_page(storage, filters, batch_limit, offset, seen)
        if not fetched:
            break
        _prepare_training_export_page(storage, rows)

        for row in rows:
            user = row.get("username") or "unknown"
            collected_at = _format_timestamp(row.get("collected_at") or row.get("payload_collected_at") or row.get("received_at"))
            agent_id = row.get("agent_id", "")
            hostname = row.get("hostname", "")
            payload_id = row.get("id") or row.get("payload_id", "")

            # Raw logs (never fall back to raw ciphertext envelope in exported datasets)
            raw_payload_data = _resolve_decrypted_payload(row)

            raw_logs_str = json.dumps(raw_payload_data, default=str) if isinstance(raw_payload_data, (dict, list)) else str(raw_payload_data or "")

            # Extracted model parameters
            parameters = _extract_parameters(storage, row)
            parameters_str = json.dumps(parameters, default=str)

            writer.writerow(_safe_csv_row([
                user,
                collected_at,
                parameters_str,
                raw_logs_str,
                agent_id,
                hostname,
                payload_id,
            ]))

        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)

        count = fetched
        exported += count
        offset += count
        if count < batch_limit:
            break


def _stream_json_training_dataset(
    storage,
    filters: dict[str, Any],
    limit: int,
    *,
    tenant_id: str | None = None,
) -> Generator[str, None, None]:
    """Generator yielding NDJSON lines for ML training dataset."""
    offset = 0
    exported = 0
    filters = _freeze_export_window(filters)
    seen: set[str] = set()

    while exported < limit:
        batch_limit = min(CHUNK_BATCH_SIZE, limit - exported)
        rows, fetched = _training_page(storage, filters, batch_limit, offset, seen)
        if not fetched:
            break
        _prepare_training_export_page(storage, rows)

        for row in rows:
            user = row.get("username") or "unknown"
            collected_at = _format_timestamp(row.get("collected_at") or row.get("payload_collected_at") or row.get("received_at"))
            agent_id = row.get("agent_id", "")
            hostname = row.get("hostname", "")
            payload_id = row.get("id") or row.get("payload_id", "")

            raw_payload_data = _resolve_decrypted_payload(row)

            parameters = _extract_parameters(storage, row)

            record = {
                "user": user,
                "collected_at": collected_at,
                "parameters": parameters,
                "raw_logs": raw_payload_data,
                "agent_id": agent_id,
                "hostname": hostname,
                "payload_id": payload_id,
            }
            yield json.dumps(record, default=str) + "\n"

        count = fetched
        exported += count
        offset += count
        if count < batch_limit:
            break


@router.get("/v1/export/training-dataset")
@router.get("/export/training-dataset")
@router.get("/v1/export/training-dataset.xlsx")
@router.get("/export/training-dataset.xlsx")
@router.get("/v1/export/training-dataset.csv")
@router.get("/export/training-dataset.csv")
@router.get("/v1/export/training-dataset.json")
@router.get("/export/training-dataset.json")
async def export_training_dataset(
    request: Request,
    username: str | None = Query(None, description="Target user (e.g. 'alice') or omit for all users"),
    days: int = Query(30, ge=1, le=365, description="Number of historical days (N) to include in dataset"),
    format: str = Query("xlsx", description="Format: 'xlsx' (Excel), 'csv', or 'json'"),
    limit: int = Query(100000, ge=1, description="Maximum number of log samples to export (default 100000, or higher for complete dataset)"),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Export training dataset containing User, Parameters, and Raw Logs over N days.
    
    Specifically engineered for training InsiEDR machine learning models (Domain Isolation Forest,
    Scenario XGBoost, and RedRVFL sequence model).
    """
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    path = request.url.path.lower()
    if path.endswith(".xlsx"):
        export_format = "xlsx"
    elif path.endswith(".csv"):
        export_format = "csv"
    elif path.endswith(".json") or path.endswith(".jsonl"):
        export_format = "json"
    else:
        export_format = format.lower()

    if export_format == "xlsx":
        bounded_limit = min(limit, 50000)
    else:
        bounded_limit = max(1, limit)
    start_time = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()

    filters: dict[str, Any] = {"start_time": start_time}
    if username and username.strip():
        filters["username"] = username.strip()

    user_label = username.strip() if username and username.strip() else "all_users"
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    tenant_id = getattr(operator, "tenant_id", None)

    if export_format == "xlsx":
        try:
            from starlette.background import BackgroundTask
            from server.api.v1.exports import file_download_response
            from server.services import export_engine as engine

            spill = engine.exports_dir() / f"export_training_{timestamp_str}_{uuid.uuid4().hex[:8]}.xlsx"
            await anyio.to_thread.run_sync(
                lambda: _build_excel_training_dataset(
                    storage=storage,
                    filters=filters,
                    limit=bounded_limit,
                    days=days,
                    username=username,
                    dest=str(spill),
                    tenant_id=tenant_id,
                )
            )
            filename = f"insiedr_training_dataset_{user_label}_{days}d_{timestamp_str}.xlsx"
            response = file_download_response(
                spill, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename, None
            )
            response.background = BackgroundTask(lambda: spill.unlink(missing_ok=True))
            return response
        except Exception as exc:
            import logging
            logging.getLogger("insiedr.export").error("Failed to generate Excel dataset: %s", exc, exc_info=True)
            return JSONResponse({"ok": False, "error": f"Failed to generate Excel dataset: {exc}"}, status_code=500)

    elif export_format in ("json", "jsonl"):
        generator = _stream_json_training_dataset(storage, filters, bounded_limit, tenant_id=tenant_id)
        filename = f"insiedr_training_dataset_{user_label}_{days}d_{timestamp_str}.jsonl"
        return StreamingResponse(
            generator,
            media_type="application/x-ndjson",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-cache",
            },
        )
    else:
        generator = _stream_csv_training_dataset(storage, filters, bounded_limit, tenant_id=tenant_id)
        filename = f"insiedr_training_dataset_{user_label}_{days}d_{timestamp_str}.csv"
        return StreamingResponse(
            generator,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-cache",
            },
        )


# --------------------------------------------------------------------------
# Normalized Features & Keystrokes Export (Excel .xlsx & CSV)
# --------------------------------------------------------------------------


def _write_only_header(ws, names: list[str], color: str) -> list[Any]:
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill

    font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    fill = PatternFill(start_color=color, end_color=color, fill_type="solid")
    align = Alignment(horizontal="center", vertical="center")
    cells = []
    for name in names:
        cell = WriteOnlyCell(ws, value=name)
        cell.font = font
        cell.fill = fill
        cell.alignment = align
        cells.append(cell)
    return cells


def _stream_csv_features(
    storage,
    filters: dict[str, Any],
    limit: int,
    *,
    tenant_id: str | None = None,
) -> Generator[str, None, None]:
    """Generator yielding CSV rows for normalized features."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    writer.writerow([
        "id",
        "payload_id",
        "collected_at",
        "agent_id",
        "username",
        "hostname",
        "collector",
        "feature_name",
        "value",
        "source_quality",
    ])
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)

    if not hasattr(storage, "list_normalized_features"):
        return

    for rows in _iter_chunked_rows(
        storage,
        lambda b_lim, off: storage.list_normalized_features(limit=b_lim, offset=off, **filters),
        limit,
        tenant_id=tenant_id,
    ):
        for row in rows:
            val = row.get("feature_value_numeric")
            if val is None:
                val = row.get("feature_value_text")
            if val is None and row.get("feature_value_json") is not None:
                val = json.dumps(row["feature_value_json"])

            writer.writerow(_safe_csv_row([
                row.get("id", ""),
                row.get("payload_id", ""),
                _format_timestamp(row.get("feature_timestamp") or row.get("created_at")),
                row.get("agent_id", ""),
                row.get("username", ""),
                row.get("hostname", ""),
                row.get("collector", ""),
                row.get("feature_name", ""),
                str(val if val is not None else ""),
                row.get("source_quality", ""),
            ]))

        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)


def _build_excel_features(
    storage,
    filters: dict[str, Any],
    limit: int,
    *,
    tenant_id: str | None = None,
    dest: str | None = None,
) -> bytes | str:
    """Build write-only streaming Excel workbook (.xlsx) for normalized features."""
    from openpyxl import Workbook
    from openpyxl.utils import get_column_letter
    from server.services import export_engine as engine

    engine._patch_openpyxl_tempdir()
    wb = Workbook(write_only=True)
    ws = wb.create_sheet("Normalized_Features")

    headers = [
        "Feature ID",
        "Payload ID",
        "Timestamp",
        "Agent ID",
        "Username",
        "Hostname",
        "Collector",
        "Feature Name",
        "Numeric Value",
        "Text / JSON Value",
        "Source Quality",
    ]
    for col_idx in range(1, len(headers) + 1):
        ws.column_dimensions[get_column_letter(col_idx)].width = 22
    ws.freeze_panes = "A2"
    ws.append(_write_only_header(ws, headers, "1E3A8A"))

    if hasattr(storage, "list_normalized_features"):
        for rows in _iter_chunked_rows(
            storage,
            lambda b_lim, off: storage.list_normalized_features(limit=b_lim, offset=off, **filters),
            limit,
            tenant_id=tenant_id,
        ):
            for r in rows:
                num_val = r.get("feature_value_numeric")
                txt_val = r.get("feature_value_text")
                if txt_val is None and r.get("feature_value_json") is not None:
                    txt_val = json.dumps(r["feature_value_json"])

                ws.append(_safe_xlsx_row([
                    r.get("id", ""),
                    r.get("payload_id", ""),
                    _format_timestamp(r.get("feature_timestamp") or r.get("created_at")),
                    r.get("agent_id", ""),
                    r.get("username", ""),
                    r.get("hostname", ""),
                    r.get("collector", ""),
                    r.get("feature_name", ""),
                    num_val if num_val is not None else "",
                    str(txt_val or ""),
                    r.get("source_quality", ""),
                ]))

    if dest is not None:
        wb.save(dest)
        return dest
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _build_excel_keystrokes(
    storage,
    limit: int,
    username: str | None = None,
    agent_id: str | None = None,
    *,
    start_time: str | None = None,
    end_time: str | None = None,
    tenant_id: str | None = None,
    dest: str | None = None,
) -> bytes | str:
    """Build write-only streaming Excel workbook (.xlsx) dedicated to Keystroke Dynamics biometrics."""
    from openpyxl import Workbook
    from openpyxl.utils import get_column_letter
    from server.services import export_engine as engine

    engine._patch_openpyxl_tempdir()
    wb = Workbook(write_only=True)
    ws = wb.create_sheet("Keystroke_Dynamics")

    headers = [
        "Username",
        "Hostname",
        "Agent ID",
        "Collected At",
        "Mean Flight (ms)",
        "Std Flight (ms)",
        "Mean Dwell (ms)",
        "Std Dwell (ms)",
        "Typing Speed (CPM)",
        "Backspace Ratio",
        "Raw Keystroke Timings [dwell, flight]",
    ]
    for col_idx in range(1, len(headers) + 1):
        ws.column_dimensions[get_column_letter(col_idx)].width = 45 if col_idx == len(headers) else 20
    ws.freeze_panes = "E2"
    ws.append(_write_only_header(ws, headers, "0D9488"))

    start_dt = _parse_utc_dt(start_time, is_end=False)
    end_dt = _parse_utc_dt(end_time, is_end=True)

    if hasattr(storage, "list_collector_results"):
        selected_collector: list[str] = []

        def _fetch_keystroke_rows(b_lim: int, off: int):
            if selected_collector:
                return storage.list_collector_results(
                    limit=b_lim, offset=off, collector=selected_collector[0], username=username
                )
            for candidate in ("keystroke-biometrics", "window-summary", "keystroke-collector"):
                res = storage.list_collector_results(
                    limit=b_lim, offset=off, collector=candidate, username=username
                )
                if res:
                    selected_collector.append(candidate)
                    return res
            return []

        for rows in _iter_chunked_rows(
            storage,
            _fetch_keystroke_rows,
            limit,
            tenant_id=tenant_id,
        ):
            for r in rows:
                if agent_id and str(r.get("agent_id") or "") != agent_id:
                    continue
                row_ts = r.get("collector_collected_at") or r.get("collected_at") or r.get("received_at")
                row_dt = _parse_utc_dt(row_ts)
                if start_dt and (row_dt is None or row_dt < start_dt):
                    continue
                if end_dt and (row_dt is None or row_dt > end_dt):
                    continue

                mean_flight, std_flight, mean_dwell, std_dwell, speed_cpm, backspace, raw_timings = (
                    _extract_keystroke_metrics(r)
                )

                ws.append(_safe_xlsx_row([
                    r.get("username", ""),
                    r.get("hostname", ""),
                    r.get("agent_id", ""),
                    _format_timestamp(row_ts),
                    mean_flight,
                    std_flight,
                    mean_dwell,
                    std_dwell,
                    speed_cpm,
                    backspace,
                    raw_timings,
                ]))

    if dest is not None:
        wb.save(dest)
        return dest
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _stream_csv_keystrokes(
    storage,
    limit: int,
    username: str | None = None,
    agent_id: str | None = None,
    *,
    start_time: str | None = None,
    end_time: str | None = None,
    tenant_id: str | None = None,
) -> Generator[str, None, None]:
    """Generator yielding CSV rows dedicated to Keystroke Dynamics."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    writer.writerow([
        "username",
        "hostname",
        "agent_id",
        "collected_at",
        "mean_flight_time_ms",
        "std_flight_time_ms",
        "mean_dwell_time_ms",
        "std_dwell_time_ms",
        "typing_speed_cpm",
        "backspace_ratio",
        "keystroke_timings",
    ])
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)

    if not hasattr(storage, "list_collector_results"):
        return

    start_dt = _parse_utc_dt(start_time, is_end=False)
    end_dt = _parse_utc_dt(end_time, is_end=True)

    selected_csv_collector: list[str] = []

    def _fetch_csv_keystroke_rows(b_lim: int, off: int):
        if selected_csv_collector:
            return storage.list_collector_results(
                limit=b_lim, offset=off, collector=selected_csv_collector[0], username=username
            )
        for candidate in ("keystroke-biometrics", "window-summary", "keystroke-collector"):
            res = storage.list_collector_results(
                limit=b_lim, offset=off, collector=candidate, username=username
            )
            if res:
                selected_csv_collector.append(candidate)
                return res
        return []

    for collector_rows in _iter_chunked_rows(
        storage,
        _fetch_csv_keystroke_rows,
        limit,
        tenant_id=tenant_id,
    ):
        for r in collector_rows:
            if agent_id and str(r.get("agent_id") or "") != agent_id:
                continue
            row_ts = r.get("collector_collected_at") or r.get("collected_at") or r.get("received_at")
            row_dt = _parse_utc_dt(row_ts)
            if start_dt and (row_dt is None or row_dt < start_dt):
                continue
            if end_dt and (row_dt is None or row_dt > end_dt):
                continue

            mean_flight, std_flight, mean_dwell, std_dwell, speed_cpm, backspace, raw_timings = (
                _extract_keystroke_metrics(r)
            )

            writer.writerow(_safe_csv_row([
                r.get("username", ""),
                r.get("hostname", ""),
                r.get("agent_id", ""),
                _format_timestamp(row_ts),
                mean_flight,
                std_flight,
                mean_dwell,
                std_dwell,
                speed_cpm,
                backspace,
                raw_timings,
            ]))
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)


@router.get("/v1/export/features")
@router.get("/export/features")
@router.get("/v1/export/features.xlsx")
@router.get("/export/features.xlsx")
@router.get("/v1/export/features.csv")
@router.get("/export/features.csv")
async def export_features(
    request: Request,
    format: str = Query("csv"),
    limit: int = Query(50000),
    agent_id: str | None = None,
    username: str | None = None,
    collector: str | None = None,
    feature_name: str | None = None,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Export normalized features from all 20 sensors in Excel (.xlsx) or CSV format."""
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    path = request.url.path.lower()
    if path.endswith(".xlsx"):
        export_format = "xlsx"
    elif path.endswith(".csv"):
        export_format = "csv"
    else:
        export_format = format.lower()

    bounded_limit = min(max(1, limit), 200000)
    filters = {
        k: v for k, v in {
            "agent_id": agent_id,
            "username": username,
            "collector": collector,
            "feature_name": feature_name,
        }.items() if v
    }

    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if export_format == "xlsx":
        try:
            from starlette.background import BackgroundTask
            from server.api.v1.exports import file_download_response
            from server.services import export_engine as engine

            spill = engine.exports_dir() / f"export_features_{timestamp_str}_{uuid.uuid4().hex[:8]}.xlsx"
            await anyio.to_thread.run_sync(
                lambda: _build_excel_features(
                    storage, filters, bounded_limit, tenant_id=operator.tenant_id, dest=str(spill)
                )
            )
            filename = f"insiedr_features_{timestamp_str}.xlsx"
            response = file_download_response(
                spill, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename, None
            )
            response.background = BackgroundTask(lambda: spill.unlink(missing_ok=True))
            return response
        except Exception as exc:
            return JSONResponse({"ok": False, "error": f"Failed to generate Excel features: {exc}"}, status_code=500)
    else:
        generator = _stream_csv_features(storage, filters, bounded_limit, tenant_id=operator.tenant_id)
        filename = f"insiedr_features_{timestamp_str}.csv"
        return StreamingResponse(
            generator,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-cache",
            },
        )


@router.get("/v1/export/keystrokes")
@router.get("/export/keystrokes")
@router.get("/v1/export/keystrokes.xlsx")
@router.get("/export/keystrokes.xlsx")
@router.get("/v1/export/keystrokes.csv")
@router.get("/export/keystrokes.csv")
async def export_keystrokes(
    request: Request,
    format: str = Query("xlsx"),
    limit: int = Query(50000),
    username: str | None = None,
    agent_id: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    start: str | None = None,
    end: str | None = None,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Export keystroke dynamics biometric feature logs in Excel (.xlsx) or CSV format."""
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    eff_start = _resolve_time_alias(start_time, start, "start_time", "start")
    eff_end = _resolve_time_alias(end_time, end, "end_time", "end")

    path = request.url.path.lower()
    if path.endswith(".xlsx"):
        export_format = "xlsx"
    elif path.endswith(".csv"):
        export_format = "csv"
    else:
        export_format = format.lower()

    bounded_limit = min(max(1, limit), 200000)
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if export_format == "xlsx":
        try:
            from starlette.background import BackgroundTask
            from server.api.v1.exports import file_download_response
            from server.services import export_engine as engine

            spill = engine.exports_dir() / f"export_keystrokes_{timestamp_str}_{uuid.uuid4().hex[:8]}.xlsx"
            await anyio.to_thread.run_sync(
                lambda: _build_excel_keystrokes(
                    storage, bounded_limit, username=username, agent_id=agent_id,
                    start_time=eff_start, end_time=eff_end,
                    tenant_id=operator.tenant_id, dest=str(spill),
                )
            )
            filename = f"insiedr_keystroke_biometrics_{timestamp_str}.xlsx"
            response = file_download_response(
                spill, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename, None
            )
            response.background = BackgroundTask(lambda: spill.unlink(missing_ok=True))
            return response
        except Exception as exc:
            return JSONResponse({"ok": False, "error": f"Failed to generate Excel keystrokes: {exc}"}, status_code=500)
    else:
        generator = _stream_csv_keystrokes(
            storage, bounded_limit, username=username, agent_id=agent_id,
            start_time=eff_start, end_time=eff_end, tenant_id=operator.tenant_id,
        )
        filename = f"insiedr_keystroke_biometrics_{timestamp_str}.csv"
        return StreamingResponse(
            generator,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-cache",
            },
        )


# ------------------------------------------------------------------------------
# Collector-Specific Dataset Export & Dynamic Feature Schema
# ------------------------------------------------------------------------------

def _normalize_collector_payload_for_record(payload: Any, row_username: str | None = None) -> Any:
    """Normalize collector payload by unwrapping per-user dictionaries (e.g. logon collector)
    so columns represent actual feature metrics instead of username-prefixed keys.
    Filters out system accounts like DWM-* and UMFD-*.
    """
    if not isinstance(payload, dict) or not payload:
        return payload

    is_user_keyed = (
        len(payload) > 0
        and all(isinstance(v, dict) for v in payload.values())
        and any(
            any(k in v for k in ("logon_count", "logoff_count", "first_logon_time", "interactive_duration_seconds", "event_count", "failed_logons"))
            for v in payload.values()
        )
    )
    if is_user_keyed:
        if row_username:
            clean_u = row_username.strip().lower()
            for k, v in payload.items():
                k_clean = k.strip().lower()
                if k_clean == clean_u or clean_u in k_clean or k_clean in clean_u:
                    return v
        for k, v in payload.items():
            k_upper = k.strip().upper()
            if not any(k_upper.startswith(prefix) for prefix in ("DWM-", "UMFD-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")):
                return v
        return next(iter(payload.values()))

    return payload


def _resolve_collector_payload(record: dict[str, Any], target_collector: str) -> dict[str, Any]:
    raw_payload = record.get("payload") or record.get("payload_json") or {}
    if isinstance(raw_payload, str) and raw_payload.strip():
        try:
            raw_payload = json.loads(raw_payload)
        except Exception:
            raw_payload = {}

    if (not raw_payload or not isinstance(raw_payload, dict)):
        decrypted = _resolve_decrypted_payload(record)
        if isinstance(decrypted, dict):
            for col_entry in decrypted.get("collectors", []):
                col_name = str(col_entry.get("collector") or "").lower()
                target_col = target_collector.lower()
                if col_name == target_col or col_name.replace("-", "_") == target_col.replace("-", "_"):
                    raw_payload = col_entry.get("payload") or {}
                    break

    return _normalize_collector_payload_for_record(raw_payload, record.get("username"))


def flatten_collector_payload(
    payload: Any,
    prefix: str = "",
    sep: str = "_",
    *,
    explode_events: bool = True,
) -> dict[str, Any]:
    """Recursively flatten nested dictionary features into single-level column keys.
    Preserves types: int, float, bool, str.
    When ``explode_events`` is False, lists of dicts are kept compact as ``<key>_count`` and
    ``<key>_json`` rather than exploded horizontally into thousands of sparse columns.
    """
    flat: dict[str, Any] = {}
    if not isinstance(payload, dict):
        return flat
    for k, v in payload.items():
        if str(k).startswith("_"):
            continue
        clean_key = str(k).strip().replace(" ", "_").replace("-", "_").replace(".", "_")
        col_name = f"{prefix}{sep}{clean_key}" if prefix else clean_key
        if isinstance(v, dict):
            flat.update(flatten_collector_payload(v, prefix=col_name, sep=sep, explode_events=explode_events))
        elif isinstance(v, (list, tuple)):
            if not v:
                if not explode_events:
                    flat[f"{col_name}_count"] = 0
                flat[col_name] = ""
            elif all(isinstance(x, (int, float, str, bool)) for x in v):
                flat[col_name] = ";".join(str(x) for x in v)
            elif not explode_events:
                flat[f"{col_name}_count"] = len(v)
                flat[f"{col_name}_json"] = json.dumps(v, default=str, separators=(",", ":"))
            else:
                for index, item in enumerate(v):
                    flat.update(
                        flatten_collector_payload(
                            {str(index): item}, prefix=col_name, sep=sep, explode_events=explode_events
                        )
                    )
        elif isinstance(v, bool):
            flat[col_name] = v
        elif isinstance(v, (int, float)):
            flat[col_name] = v
        elif v is None:
            flat[col_name] = ""
        else:
            flat[col_name] = str(v)
    return flat


def _normalize_iso_date_bound(val: str | None, is_end: bool = False) -> str | None:
    if not val or not val.strip():
        return None
    s = val.strip()
    if len(s) == 10 and s.count("-") == 2:
        return f"{s}T23:59:59Z" if is_end else f"{s}T00:00:00Z"
    return s


def _build_collector_filename(collector: str, start_date: str | None, end_date: str | None, username: str | None) -> str:
    clean_col = re.sub(r"[^\w\-]", "_", (collector or "collector").strip().lower())
    if username and username.strip():
        sanitized_user = re.sub(r"[^\w\-]", "_", username.strip())
        clean_u = f"_{sanitized_user}"
    else:
        clean_u = ""
    clean_start = start_date.strip().split("T")[0] if start_date and start_date.strip() else None
    clean_end = end_date.strip().split("T")[0] if end_date and end_date.strip() else None

    if clean_start and clean_end:
        return f"{clean_col}{clean_u}_{clean_start}_to_{clean_end}.csv"
    elif clean_start:
        return f"{clean_col}{clean_u}_from_{clean_start}.csv"
    elif clean_end:
        return f"{clean_col}{clean_u}_until_{clean_end}.csv"
    else:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return f"{clean_col}{clean_u}_dataset_{ts}.csv"


KNOWN_COLLECTOR_FEATURES: dict[str, list[str]] = {
    "logon": [
        "event_count", "failed_logons", "successful_logons", "logon_type",
        "interactive_duration_seconds", "first_logon_time", "logoff_count",
        "etw_lifecycle_events_started_count", "etw_lifecycle_events_stopped_count",
    ],
    "file": [
        "file_access_count", "sensitive_file_access", "daily_file_access_entropy",
        "modification_count", "creation_count", "deletion_count", "read_count",
    ],
    "process": [
        "total_processes", "unsigned_executables", "elevated_processes",
        "abnormal_parents", "injection_attempts", "process_tree_depth",
        "process_count", "spawn_rate",
    ],
    "network": [
        "connection_count", "outbound_connections", "inbound_connections",
        "unique_remote_ips", "high_port_traffic", "dns_queries",
        "failed_connections", "bytes_sent", "bytes_received",
    ],
    "device": [
        "usb_events", "mass_storage_connected", "unknown_devices",
        "pci_devices", "device_count",
    ],
    "http": [
        "http_requests", "post_requests", "get_requests", "unusual_user_agents",
        "large_uploads", "status_4xx_count", "status_5xx_count",
    ],
    "lsass_monitor": [
        "handle_requests", "memory_dump_attempts", "mimikatz_signatures",
        "suspicious_access_mask",
    ],
    "registry": [
        "persistence_keys_modified", "run_key_count", "service_registry_changes",
        "uac_bypass_attempts",
    ],
    "keystroke-collector": [
        "flight_time_mean", "hold_time_mean", "digraph_latency",
        "typing_speed_wpm", "backspace_rate", "error_rate",
    ],
    "keystroke_collector": [
        "flight_time_mean", "hold_time_mean", "digraph_latency",
        "typing_speed_wpm", "backspace_rate", "error_rate",
    ],
}


def _stream_csv_collector_dataset(
    storage,
    collector: str,
    filters: dict[str, Any],
    limit: int,
    *,
    tenant_id: str | None = None,
    agent_id: str | None = None,
    hostname: str | None = None,
    record_schema_version: int | None = None,
    agent_version: str | None = None,
    explode_events: bool = False,
    include_legacy_schema: bool = False,
) -> Generator[str, None, None]:
    """Stream CSV rows for a specific collector with dynamic column unrolling.
    
    Zero-disk spooling, constant memory generator capable of streaming 500,000+
    samples at full line rate without exceeding container memory or filling /tmp.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    base_columns = ["timestamp", "username", "hostname", "agent_id", "status"]
    base_col_set = set(base_columns)
    call_filters = dict(filters)
    call_filters["collector"] = collector
    call_filters["exact_collector"] = True

    columns: set[str] = set()
    if include_legacy_schema:
        clean_collector = (collector or "").strip().lower()
        clean_collector_alt = clean_collector.replace("-", "_")
        for col_key in (clean_collector, clean_collector_alt):
            if col_key in KNOWN_COLLECTOR_FEATURES:
                columns.update(KNOWN_COLLECTOR_FEATURES[col_key])

    def _safe_flat(raw_flat: dict[str, Any]) -> dict[str, Any]:
        # Avoid duplicate CSV headers overwriting top-level base_columns (e.g. payload.status vs row status).
        out: dict[str, Any] = {}
        for k, v in raw_flat.items():
            key = f"payload_{k}" if k in base_col_set else k
            out[key] = v
        return out

    def _matches_host(record: dict[str, Any]) -> bool:
        if agent_id and str(record.get("agent_id") or "").lower() != agent_id.lower():
            return False
        if hostname and str(record.get("hostname") or "").lower() != hostname.lower():
            return False
        return True

    sample_limit = limit
    prefetched_rows: list[tuple[list[str], dict[str, Any]]] = []
    agent_tenants = _agent_tenant_lookup(storage) if tenant_id else {}
    offset = 0
    emitted = 0
    exhausted = False

    while len(prefetched_rows) < sample_limit:
        batch_limit = CHUNK_BATCH_SIZE
        rows = storage.list_collector_results(limit=batch_limit, offset=offset, **call_filters)
        if not rows:
            exhausted = True
            break
        consumed_in_page = 0
        for record in rows:
            consumed_in_page += 1
            if tenant_id and not _row_belongs_to_tenant(record, tenant_id, agent_tenants):
                continue
            if not _matches_host(record):
                continue
            payload = _resolve_collector_payload(record, collector)
            if not _row_matches_schema_version({**record, "payload": payload}, record_schema_version, agent_version):
                continue
            flat = _safe_flat(flatten_collector_payload(payload, explode_events=explode_events))
            columns.update(flat.keys())
            if len(columns) > 10000:
                raise ValueError("Collector export exceeds 10000 distinct feature columns")
            base = [
                _format_timestamp(record.get("collected_at") or record.get("collector_collected_at") or record.get("received_at")),
                record.get("username") or "",
                record.get("hostname") or "",
                record.get("agent_id") or "",
                record.get("status") or "success",
            ]
            prefetched_rows.append((base, flat))
            if len(prefetched_rows) >= sample_limit:
                break
        offset += consumed_in_page
        if consumed_in_page == len(rows) and len(rows) < batch_limit:
            exhausted = True
            break

    feature_columns = sorted(columns)
    writer.writerow(base_columns + feature_columns)
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)

    # Stream the prefetched sample batch
    for index, (base, flat) in enumerate(prefetched_rows):
        writer.writerow(_safe_csv_row(base + [flat.get(column, "") for column in feature_columns]))
        emitted += 1
        if (index + 1) % 100 == 0:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)

    if buffer.tell():
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)

    # Free memory of prefetched rows immediately
    has_more = (not exhausted) and (emitted < limit)
    prefetched_rows.clear()
    del prefetched_rows

    # Stream remaining rows directly without spooling (stop on emitted count, not scanned offset)
    if has_more:
        while emitted < limit:
            batch_limit = CHUNK_BATCH_SIZE
            rows = storage.list_collector_results(limit=batch_limit, offset=offset, **call_filters)
            if not rows:
                break
            for index, record in enumerate(rows):
                if tenant_id and not _row_belongs_to_tenant(record, tenant_id, agent_tenants):
                    continue
                if not _matches_host(record):
                    continue
                payload = _resolve_collector_payload(record, collector)
                if not _row_matches_schema_version({**record, "payload": payload}, record_schema_version, agent_version):
                    continue
                flat = _safe_flat(flatten_collector_payload(payload, explode_events=explode_events))
                base = [
                    _format_timestamp(record.get("collected_at") or record.get("collector_collected_at") or record.get("received_at")),
                    record.get("username") or "",
                    record.get("hostname") or "",
                    record.get("agent_id") or "",
                    record.get("status") or "success",
                ]
                writer.writerow(_safe_csv_row(base + [flat.get(column, "") for column in feature_columns]))
                emitted += 1
                if emitted >= limit:
                    break
                if (index + 1) % 100 == 0:
                    yield buffer.getvalue()
                    buffer.seek(0)
                    buffer.truncate(0)

            if buffer.tell():
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate(0)

            offset += len(rows)
            if len(rows) < batch_limit:
                break


@router.get("/v1/export/collectors")
@router.get("/export/collectors")
def get_export_collectors(
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Return available telemetry collectors and known users for export filtering."""
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    from server.api.cache import api_cache
    tenant_key = str(getattr(operator, "tenant_id", "") or "global")
    cache_key = f"export:collectors:{id(storage)}:{tenant_key}"
    cached = api_cache.get(cache_key)
    if cached is not None:
        return cached

    collectors = getattr(storage, "get_distinct_collectors", lambda: [
        "logon", "file", "process", "network", "device", "http",
        "lsass_monitor", "registry", "keystroke-collector"
    ])()
    usernames = getattr(storage, "get_distinct_usernames", lambda: [])()

    res = {
        "ok": True,
        "collectors": collectors,
        "usernames": usernames,
    }
    api_cache.set(cache_key, res, ttl=60.0)
    return res


@router.get("/v1/export/collector-preview")
@router.get("/export/collector-preview")
def preview_collector_dataset(
    collector: str = Query(..., description="Target collector name (e.g. 'logon', 'file', 'process')"),
    start_date: str | None = Query(None, description="Start date (YYYY-MM-DD or ISO timestamp)"),
    end_date: str | None = Query(None, description="End date (YYYY-MM-DD or ISO timestamp)"),
    username: str | None = Query(None, description="Filter by user or omit for all"),
    limit: int = Query(50, ge=1, le=200, description="Preview sample limit"),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Preview collector-specific dataset schema and matching records before full export."""
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    if not collector or not collector.strip():
        return JSONResponse({"ok": False, "error": "Collector parameter is required"}, status_code=400)

    start_iso = _normalize_iso_date_bound(start_date, is_end=False)
    end_iso = _normalize_iso_date_bound(end_date, is_end=True)

    filters: dict[str, Any] = {"collector": collector.strip(), "exact_collector": True}
    if username and username.strip():
        filters["username"] = username.strip()
    if start_iso:
        filters["start_time"] = start_iso
    if end_iso:
        filters["end_time"] = end_iso

    raw_rows = storage.list_collector_results(limit=limit, offset=0, **filters)
    tenant_id = getattr(operator, "tenant_id", None)
    agent_tenants = _agent_tenant_lookup(storage) if tenant_id else {}
    rows = [r for r in raw_rows if not tenant_id or _row_belongs_to_tenant(r, tenant_id, agent_tenants)]

    base_columns = ["timestamp", "username", "hostname", "agent_id", "status"]
    base_col_set = set(base_columns)
    discovered_keys = set()
    flattened_rows = []

    for r in rows:
        raw_payload = _resolve_collector_payload(r, collector.strip())
        raw_flat = flatten_collector_payload(raw_payload, explode_events=False)
        flat = {(f"payload_{k}" if k in base_col_set else k): v for k, v in raw_flat.items()}
        discovered_keys.update(flat.keys())
        ts = _format_timestamp(r.get("collected_at") or r.get("collector_collected_at") or r.get("received_at"))

        item = {
            "timestamp": ts,
            "username": r.get("username") or "",
            "hostname": r.get("hostname") or "",
            "agent_id": r.get("agent_id") or "",
            "status": r.get("status") or "success",
        }
        item.update(flat)
        flattened_rows.append(item)

    feature_columns = sorted(list(discovered_keys))
    all_columns = base_columns + feature_columns

    # Normalize rows to ensure every column exists
    preview_rows = []
    for r in flattened_rows:
        row_dict = {}
        for c in all_columns:
            row_dict[c] = r.get(c, "")
        preview_rows.append(row_dict)

    return {
        "ok": True,
        "collector": collector.strip(),
        "total_samples": len(rows),
        "columns": all_columns,
        "feature_columns": feature_columns,
        "preview_rows": preview_rows,
        "filename": _build_collector_filename(collector, start_date, end_date, username),
    }


@router.get("/v1/export/collector-dataset.csv")
@router.get("/v1/export/collector-dataset")
@router.get("/export/collector-dataset.csv")
@router.get("/export/collector-dataset")
async def export_collector_dataset(
    request: Request,
    collector: str = Query(..., description="Target collector name (e.g. 'logon', 'file', 'process')"),
    start_date: str | None = Query(None, description="Start date (YYYY-MM-DD or ISO timestamp)"),
    end_date: str | None = Query(None, description="End date (YYYY-MM-DD or ISO timestamp)"),
    start_time: str | None = Query(None, description="Start ISO timestamp alias"),
    end_time: str | None = Query(None, description="End ISO timestamp alias"),
    start: str | None = Query(None, description="Start ISO timestamp alias"),
    end: str | None = Query(None, description="End ISO timestamp alias"),
    username: str | None = Query(None, description="Filter by user or omit for all"),
    agent_id: str | None = Query(None, description="Filter by agent_id or omit for all"),
    hostname: str | None = Query(None, description="Filter by hostname or omit for all"),
    record_schema_version: int | None = Query(None, ge=0, description="Filter by payload record_schema_version (e.g. 2)"),
    agent_version: str | None = Query(None, description="Filter by payload agent_version (e.g. 2.1.0)"),
    explode_events: bool = Query(False, description="When true, expand variable-length event arrays into events_0_*, events_1_* columns"),
    include_legacy_schema: bool = Query(False, description="When true, pad CSV with legacy KNOWN_COLLECTOR_FEATURES columns"),
    limit: int | None = Query(None, ge=1, description="Maximum number of log samples to export (omit for full dataset export)"),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Export collector-specific dataset with unrolled feature columns in CSV format."""
    if storage is None:
        return JSONResponse({"ok": False, "error": "Storage is not configured"}, status_code=503)

    if not collector or not collector.strip():
        return JSONResponse({"ok": False, "error": "Collector parameter is required"}, status_code=400)

    eff_start_raw = _resolve_time_alias(
        _resolve_time_alias(start_date, start_time, "start_date", "start_time"),
        start,
        "start_date/start_time",
        "start",
    )
    eff_end_raw = _resolve_time_alias(
        _resolve_time_alias(end_date, end_time, "end_date", "end_time"),
        end,
        "end_date/end_time",
        "end",
    )

    max_records = getattr(config, "max_export_records", 500000)
    bounded_limit = min(max(1, limit), max_records) if limit is not None else max_records
    start_iso = _normalize_iso_date_bound(eff_start_raw, is_end=False)
    end_iso = _normalize_iso_date_bound(eff_end_raw, is_end=True)

    filters: dict[str, Any] = {}
    if username and username.strip():
        filters["username"] = username.strip()
    if start_iso:
        filters["start_time"] = start_iso
    if end_iso:
        filters["end_time"] = end_iso

    filename = _build_collector_filename(collector, eff_start_raw, eff_end_raw, username)
    generator = _stream_csv_collector_dataset(
        storage,
        collector.strip(),
        filters,
        bounded_limit,
        tenant_id=operator.tenant_id,
        agent_id=agent_id.strip() if agent_id and agent_id.strip() else None,
        hostname=hostname.strip() if hostname and hostname.strip() else None,
        record_schema_version=record_schema_version,
        agent_version=agent_version.strip() if agent_version and agent_version.strip() else None,
        explode_events=explode_events,
        include_legacy_schema=include_legacy_schema,
    )

    return StreamingResponse(
        generator,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-cache",
        },
    )
