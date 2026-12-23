"""Bounded-memory telemetry export (audit Phase X).

Exports read the same rows, columns and severity as Log Explorer: they call ``EventQueryService``'s own PostgreSQL
and ClickHouse search code with the same compiled filter plan, only with 5,000-row keyset chunks instead of
250-row pages. Nothing holds more than one chunk in memory.

* **Routing** (L2): the part of the range inside the hot window (``INSIEDR_HOT_WINDOW_MINUTES``) is read from
  PostgreSQL; the older part from ClickHouse when it is connected and replication covers it, otherwise from
  PostgreSQL. ``INSIEDR_TELEMETRY_READ_BACKEND=postgres|clickhouse`` forces one store, as for searches.
* **Admission**: every chunk runs inside ``query_scheduler.admit("export_job")`` (concurrency 1, ClickHouse
  ``max_execution_time`` 30 s and ``max_threads`` 1, PostgreSQL ``statement_timeout`` 30 s per chunk). Between
  chunks the slot is free, so interactive searches and ingest are never queued behind a whole export. A busy slot
  is retried for up to ``INSIEDR_EXPORT_ADMIT_WAIT_SECONDS`` (120) instead of failing the export.
* **Consistency**: the export pins the tenant's committed ``ingest_seq`` when it starts, so rows that arrive
  while it runs are left out instead of shifting the keyset.
* **Payloads** are fetched only when asked for, one query per chunk: PostgreSQL ``payload_json`` for rows inside
  its retention (``payload_json_pg_days``, 14 days, NULL afterwards per L4), ClickHouse ``raw_payload_json`` for
  everything else.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from server.api.deps import DashboardPrincipal
from server.api.errors import AnalyticsUnavailableError, QueryBusyError, ValidationError
from server.services import telemetry_router as router
from server.services.filter_compiler import MAX_SEARCH_WINDOW_DAYS, EventSearchRequest, compile_search_plan
from server.services.query_scheduler import query_scheduler

logger = logging.getLogger("insiedr.services.export_engine")

#: Columns of the CSV/XLSX export (the first 14 are the pre-Phase-X job columns, in the same order).
EXPORT_COLUMNS = [
    "event_id", "event_time", "ingest_time", "endpoint_id", "hostname", "user_name", "event_type",
    "event_action", "severity", "process_name", "file_path", "dest_ip", "status", "summary_preview",
    "file_hash", "process_guid", "usb_device_id", "payload_id",
    "canonical_event_id", "record_schema_version", "agent_version",
]
PAYLOAD_COLUMN = "payload_json"
#: Header of the pre-Phase-X ``/api/export/logs`` CSV, kept unchanged for researchers' scripts.
LEGACY_CSV_COLUMNS = ["id", "collected_at", "agent_id", "hostname", "username", "collector", "status", "payload_json"]

XLSX_HARD_LIMIT = 1_048_575  # Excel's 1,048,576 rows minus the header row
XLSX_CELL_LIMIT = 32_767


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        val = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        val = default
    return max(lo, min(hi, val))


def chunk_rows() -> int:
    """Rows per keyset chunk (``INSIEDR_EXPORT_CHUNK_ROWS``, default 5,000)."""
    return _env_int("INSIEDR_EXPORT_CHUNK_ROWS", 5000, 100, 20000)


def xlsx_max_rows() -> int:
    """Row cap for XLSX (``INSIEDR_EXPORT_XLSX_MAX_ROWS``, default 200,000; Excel's own limit is 1,048,576)."""
    return _env_int("INSIEDR_EXPORT_XLSX_MAX_ROWS", 200_000, 1, XLSX_HARD_LIMIT)


def max_export_rows() -> int:
    """Largest job (``INSIEDR_MAX_EXPORT_RECORDS``, default 2,000,000)."""
    from server.config import config

    return max(1, int(config.max_export_records))


def xlsx_cap_message(cap: int) -> str:
    return (
        f"XLSX exports stop at {cap:,} rows. Export as CSV or NDJSON for larger results "
        "(they stream with no row cap besides the job limit)."
    )


class ExportCancelled(Exception):
    """Raised inside the row iterator when the job was cancelled."""


class ExportStorageError(Exception):
    """The export directory is missing, not writable or out of space."""


# --------------------------------------------------------------------------------------------- export directory

_dir_lock = threading.Lock()
_dir_cache: dict[str, Path] = {}


def _writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".probe-{uuid.uuid4().hex[:8]}"
        probe.write_bytes(b"")
        probe.unlink()
        return True
    except OSError:
        return False


def exports_dir() -> Path:
    """Directory for job files and XLSX spill files, never the 64 MB ``/tmp`` tmpfs unless nothing else works.

    Order: ``INSIEDR_EXPORTS_DIR``; ``data/exports`` (``/app/data/exports``, a volume once compose mounts one);
    ``<INSIEDR_DLQ_DIR>/exports`` (the bind-mounted, writable ``/app/data/dlq`` volume; DLQ replay only globs
    files in its top level); the system temp dir as a last resort.
    """
    from server.config import config

    explicit = os.environ.get("INSIEDR_EXPORTS_DIR", "").strip()
    key = f"{explicit}|{config.dlq_dir}"
    with _dir_lock:
        hit = _dir_cache.get(key)
        if hit is not None and hit.is_dir():
            return hit
        candidates = [Path(explicit)] if explicit else [Path("data") / "exports", Path(config.dlq_dir) / "exports"]
        candidates.append(Path(tempfile.gettempdir()) / "insiedr-exports")
        for cand in candidates:
            resolved = cand.resolve()
            if _writable(resolved):
                if cand is not candidates[0]:
                    logger.warning("Export directory %s is not writable; using %s", candidates[0], resolved)
                _dir_cache[key] = resolved
                return resolved
            if explicit:
                break
    raise ExportStorageError(
        "No writable export directory. Set INSIEDR_EXPORTS_DIR to a directory on a volume (e.g. /app/data/exports)."
    )


def min_free_bytes() -> int:
    """Free space an export keeps on its volume (``INSIEDR_EXPORT_MIN_FREE_MB``, default 1024 MB)."""
    return _env_int("INSIEDR_EXPORT_MIN_FREE_MB", 1024, 0, 1 << 20) * 1024 * 1024


def check_free_space(path: Path) -> None:
    try:
        free = shutil.disk_usage(path).free
    except OSError:
        return
    if free < min_free_bytes():
        raise ExportStorageError(
            f"Not enough free disk space for exports ({free // (1024 * 1024)} MB free on {path}; "
            f"INSIEDR_EXPORT_MIN_FREE_MB={min_free_bytes() // (1024 * 1024)}). Delete old exports or narrow the range."
        )


_openpyxl_patched = False


def _patch_openpyxl_tempdir() -> None:
    """Write-only worksheets spill rows to temp files; keep them off the 64 MB ``/tmp`` tmpfs (it is RAM)."""
    global _openpyxl_patched
    if _openpyxl_patched:
        return
    import openpyxl.worksheet._writer as ws_writer

    def create_temporary_file(suffix: str = "") -> str:
        try:
            directory = str(exports_dir())
        except ExportStorageError:
            directory = None
        fd, name = tempfile.mkstemp(suffix=suffix, prefix="openpyxl.", dir=directory)
        os.close(fd)
        ws_writer.ALL_TEMP_FILES.append(name)
        return name

    ws_writer.create_temporary_file = create_temporary_file
    _openpyxl_patched = True


# --------------------------------------------------------------------------------------------- planning


@dataclass(frozen=True)
class Segment:
    backend: str
    start: datetime
    end: datetime
    reason: str


@dataclass
class ExportStats:
    rows: int = 0
    chunks: int = 0
    truncated: bool = False
    backends: list[str] = field(default_factory=list)
    payload_sources: dict[str, int] = field(default_factory=dict)

    def note_backend(self, backend: str) -> None:
        if backend not in self.backends:
            self.backends.append(backend)


def plan_export(
    principal: DashboardPrincipal,
    req: EventSearchRequest,
    *,
    collector_names: list[str] | None = None,
) -> dict[str, Any]:
    """Compile Log Explorer's filter plan for an export (no page limit, cursor or snapshot)."""
    plan = compile_search_plan(principal, req)
    plan = dict(plan, cursor=None, snapshot=None, workload="export_job")
    if collector_names:
        plan["collector_names"] = [c for c in collector_names if c]
    return plan


def export_segments(storage: Any, plan: dict[str, Any], watermark: dict[str, Any], *,
                    now: datetime | None = None) -> list[Segment]:
    """Split the range into PostgreSQL (hot) and ClickHouse (cold, replicated) parts, in output order."""
    start: datetime = plan["start_time"]
    end: datetime = plan["end_time"]
    mode = router.read_mode(storage)
    if mode == router.PG:
        segments = [Segment(router.PG, start, end, "forced_postgres")]
    elif mode == router.CH:
        segments = [Segment(router.CH, start, end, "forced_clickhouse")]
    elif not router.clickhouse_available(storage):
        segments = [Segment(router.PG, start, end, "clickhouse_unavailable")]
    else:
        current = now or datetime.now(timezone.utc)
        split = min(max(start, current - router.hot_window()), end)
        segments = []
        if split > start:
            status = router.replication_status(storage, plan["tenant_id"], watermark)
            if status.covers(split):
                segments.append(Segment(router.CH, start, split, "cold_range"))
            else:
                segments.append(Segment(router.PG, start, split, "replication_behind"))
        if split < end:
            segments.append(Segment(router.PG, split, end, "hot_window"))
        if len(segments) == 2 and segments[0].backend == segments[1].backend:
            segments = [Segment(router.PG, start, end, segments[0].reason)]
    if plan.get("sort") != "event_time_asc":
        segments.reverse()
    return segments


# --------------------------------------------------------------------------------------------- fetching


@contextmanager
def admit_export_chunk(storage: Any) -> Iterator[tuple[Any, str]]:
    """``query_scheduler.admit("export_job")`` for one chunk, waiting (not failing) while the slot is busy."""
    deadline = time.monotonic() + _env_int("INSIEDR_EXPORT_ADMIT_WAIT_SECONDS", 120, 1, 3600)
    delay = 0.2
    while True:
        try:
            ctx = query_scheduler.admit("export_job", storage=storage)
            admitted = ctx.__enter__()
        except QueryBusyError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(delay)
            delay = min(2.0, delay * 1.5)
            continue
        break
    try:
        yield admitted
    except BaseException as exc:
        if not ctx.__exit__(type(exc), exc, exc.__traceback__):
            raise
    else:
        ctx.__exit__(None, None, None)


def _fetch_chunk(service: Any, storage: Any, seg: Segment, plan: dict[str, Any], snapshot_seq: int,
                 cursor_pos: tuple[Any, Any] | None) -> tuple[list[dict[str, Any]], bool, tuple[Any, Any] | None]:
    with admit_export_chunk(storage) as (policy, qid):
        if seg.backend == router.CH:
            items, has_more, _ = service._search_clickhouse(
                plan, snapshot_seq, cursor_pos, "", policy.max_execution_time, policy.max_threads, qid
            )
            keyset = (items[-1]["event_time"], items[-1]["event_id"]) if items else None
        else:
            raw_key: list[Any] = []
            items, has_more, _ = service._search_postgres(
                plan, snapshot_seq, cursor_pos, timeout_ms=int(policy.max_execution_time) * 1000, keyset_out=raw_key
            )
            if raw_key:
                keyset = raw_key[0]
            else:
                keyset = (items[-1]["event_time"], items[-1]["event_id"]) if items else None
    return items, has_more, keyset


def _parse_time(value: str) -> datetime | None:
    return router._as_utc(value)


def payload_retention_days() -> int:
    try:
        from server.storage.retention_policy import RetentionPolicy

        return int(RetentionPolicy.from_env().payload_json_pg_days)
    except Exception:
        return 14


def _payload_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), default=str)
    text = str(value)
    # "{}" is what ClickHouse holds for a payload stored only encrypted.
    return text if text not in ("", "null", "{}") else None


def _pg_payloads(storage: Any, ids: list[int]) -> dict[int, str]:
    pg = getattr(storage, "pg", storage)
    out: dict[int, str] = {}
    if not ids or not callable(getattr(pg, "connection", None)):
        return out
    with pg.connection() as conn, closing(conn.cursor()) as cur:
        for i in range(0, len(ids), 1000):
            part = ids[i:i + 1000]
            cur.execute(
                "SELECT id, payload_json FROM collector_results WHERE id IN (" + ",".join("%s" for _ in part) + ")",
                tuple(part),
            )
            for row_id, payload in cur.fetchall():
                text = _payload_text(payload)
                if text is not None:
                    out[int(row_id)] = text
    return out


def _ch_payloads(storage: Any, tenant_id: str, items: list[dict[str, Any]], *,
                 by_event_id: bool) -> dict[Any, str | None]:
    ch = getattr(storage, "ch", None)
    if not items or not router.clickhouse_available(storage):
        return {}
    times = [t for t in (_parse_time(it["event_time"]) for it in items) if t is not None]
    if not times:
        return {}
    from server.services.event_query_service import EventQueryService, _tenant_values_for_query

    params: dict[str, Any] = {
        "tenants": tuple(_tenant_values_for_query(tenant_id)),
        # Rows are stored at millisecond precision; widen by a second so rounding never drops an edge row.
        "start": min(times) - timedelta(seconds=1),
        "end": max(times) + timedelta(seconds=1),
    }
    if by_event_id:
        params["ids"] = tuple(str(it["event_id"]) for it in items)
        key_sql = "toString(event_id) IN %(ids)s"
        select = "toString(event_id) AS k, raw_payload_json"
    else:
        params["pids"] = tuple(sorted({str(it["payload_id"]) for it in items if it.get("payload_id")}))
        if not params["pids"]:
            return {}
        key_sql = "payload_id IN %(pids)s"
        select = "payload_id, collector_name, raw_payload_json"
    sql = (
        f"SELECT {select} FROM telemetry_events WHERE tenant_id IN %(tenants)s "
        "AND event_time >= %(start)s AND event_time <= %(end)s "
        "AND timestamp >= %(start)s AND timestamp <= %(end)s "
        f"AND {key_sql}"
    )
    policy = query_scheduler.policies["export_job"]
    try:
        res = EventQueryService._run_ch_query(
            ch, sql, params, {"max_execution_time": policy.max_execution_time, "max_threads": policy.max_threads},
            f"insiedr-export-payload-{uuid.uuid4().hex[:12]}",
        )
    except Exception as exc:
        logger.warning("Export payload lookup on ClickHouse failed: %s", exc)
        return {}
    out: dict[Any, str | None] = {}
    for row in getattr(res, "result_rows", None) or []:
        if by_event_id:
            text = _payload_text(row[1])
            if text is not None:
                out[str(row[0])] = text
        else:
            text = _payload_text(row[2])
            if text is not None:
                key = (str(row[0]), str(row[1]))
                out[key] = text if out.get(key, text) == text else None  # several events of one type: do not guess
    return out


def _envelopes(storage: Any, payload_ids: list[str]) -> dict[str, Any]:
    """Encrypted envelopes by payload id: PostgreSQL first, then ClickHouse, which keeps them longer."""
    out: dict[str, Any] = {}
    pg = getattr(storage, "pg", storage)
    if callable(getattr(pg, "connection", None)):
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                "SELECT payload_id, encrypted_envelope_json FROM raw_payloads WHERE payload_id IN ("
                + ",".join("%s" for _ in payload_ids) + ")",
                tuple(payload_ids),
            )
            out = {str(pid): envelope for pid, envelope in cur.fetchall() if envelope}
    missing = tuple(pid for pid in payload_ids if pid not in out)
    if missing and router.clickhouse_available(storage):
        from server.services.event_query_service import EventQueryService

        policy = query_scheduler.policies["export_job"]
        try:
            res = EventQueryService._run_ch_query(
                storage.ch, "SELECT payload_id, encrypted_envelope_json FROM raw_payloads WHERE payload_id IN %(pids)s",
                {"pids": missing}, {"max_execution_time": policy.max_execution_time, "max_threads": policy.max_threads},
                f"insiedr-export-envelope-{uuid.uuid4().hex[:12]}",
            )
            out.update({str(r[0]): r[1] for r in getattr(res, "result_rows", None) or [] if r[1]})
        except Exception as exc:
            logger.warning("Export envelope lookup on ClickHouse failed: %s", exc)
    return out


def _attach_decrypted(storage: Any, items: list[dict[str, Any]]) -> int:
    """Fill payloads stored only encrypted (INSIEDR_STORE_PLAINTEXT_PAYLOADS=false) and the columns read from them."""
    from server.crypto.stored_payload import decrypt_stored_envelope, find_collector_entry
    from server.storage.telemetry_projection import (
        PROJECTION_COLUMNS,
        extract_agent_version,
        extract_record_schema_version,
        project_collector_row,
    )

    groups: dict[str, list[dict[str, Any]]] = {}
    for it in items:
        if not it.get(PAYLOAD_COLUMN) and it.get("payload_id"):
            groups.setdefault(str(it["payload_id"]), []).append(it)
    hits = failed = 0
    ids = list(groups)
    for start in range(0, len(ids), 100):  # envelopes can be large, so only 100 are in memory at once
        for pid, envelope in _envelopes(storage, ids[start:start + 100]).items():
            try:
                decrypted = decrypt_stored_envelope(envelope)
            except Exception:
                failed += 1
                continue
            for it in groups.get(pid, []):
                entry = find_collector_entry(
                    decrypted, it.get("event_type"), payload_id=pid,
                    event_ids=(it.get("canonical_event_id"), it.get("event_id")), collected_at=it["event_time"])
                payload = entry.get("payload") if entry else None
                if payload is None:
                    continue
                it[PAYLOAD_COLUMN] = json.dumps(payload, separators=(",", ":"), default=str)
                projected = project_collector_row(it.get("event_type"), it.get("status"), payload, payload_id=pid)
                it.update({c: projected[c] for c in PROJECTION_COLUMNS
                           if c not in ("event_time", "ingested_at", "username")})
                it["record_schema_version"] = extract_record_schema_version(payload, entry)
                it["agent_version"] = extract_agent_version(payload, entry, decrypted) or None
                hits += 1
    if failed:
        logger.warning("Export could not decrypt %d stored payloads (is their AES key still configured?)", failed)
    return hits


def attach_payloads(storage: Any, backend: str, tenant_id: str, items: list[dict[str, Any]],
                    stats: ExportStats | None = None, *, now: datetime | None = None) -> None:
    """Set ``item['payload_json']`` for one chunk from stored plaintext, else by decrypting the stored envelope."""
    _attach_stored(storage, backend, tenant_id, items, stats, now=now)
    if all(it.get(PAYLOAD_COLUMN) for it in items):
        return
    hits = _attach_decrypted(storage, items)
    if hits and stats is not None:
        stats.payload_sources["decrypted"] = stats.payload_sources.get("decrypted", 0) + hits
        if "missing" in stats.payload_sources:
            stats.payload_sources["missing"] = max(0, stats.payload_sources["missing"] - hits)


def _attach_stored(storage: Any, backend: str, tenant_id: str, items: list[dict[str, Any]],
                   stats: ExportStats | None = None, *, now: datetime | None = None) -> None:
    """Set ``item['payload_json']`` for one chunk: PostgreSQL inside its payload retention, else ClickHouse."""
    if not items:
        return
    counts = stats.payload_sources if stats is not None else {}
    if backend == router.CH:
        found = _ch_payloads(storage, tenant_id, items, by_event_id=True)
        for it in items:
            it[PAYLOAD_COLUMN] = found.get(str(it["event_id"]))
        counts["clickhouse"] = counts.get("clickhouse", 0) + sum(1 for it in items if it[PAYLOAD_COLUMN])
        return
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=payload_retention_days())
    recent_ids: list[int] = []
    for it in items:
        it[PAYLOAD_COLUMN] = None
        ts = _parse_time(it["event_time"])
        if ts is None or ts >= cutoff:
            try:
                recent_ids.append(int(it["event_id"]))
            except (TypeError, ValueError):
                pass
    pg_found = _pg_payloads(storage, recent_ids)
    missing: list[dict[str, Any]] = []
    for it in items:
        try:
            text = pg_found.get(int(it["event_id"]))
        except (TypeError, ValueError):
            text = None
        if text is not None:
            it[PAYLOAD_COLUMN] = text
        else:
            missing.append(it)
    counts["postgres"] = counts.get("postgres", 0) + len(items) - len(missing)
    if missing:
        # Older than PostgreSQL's payload retention (payload_json is NULL there since L4): ClickHouse keeps it, under
        # canonical_event_id. Rows from before migration 027 have only the payload id and collector to go by.
        by_id = [dict(it, event_id=it["canonical_event_id"]) for it in missing if it.get("canonical_event_id")]
        by_name = [it for it in missing if not it.get("canonical_event_id")]
        ch_found = {**_ch_payloads(storage, tenant_id, by_id, by_event_id=True),
                    **_ch_payloads(storage, tenant_id, by_name, by_event_id=False)}
        hits = 0
        for it in missing:
            text = ch_found.get(it.get("canonical_event_id")
                                or (str(it.get("payload_id") or ""), str(it.get("event_type") or "")))
            if text is not None:
                it[PAYLOAD_COLUMN] = text
                hits += 1
        counts["clickhouse"] = counts.get("clickhouse", 0) + hits
        counts["missing"] = counts.get("missing", 0) + len(missing) - hits


def _fill_versions(item: dict[str, Any]) -> None:
    """Read the version columns from the attached payload for rows whose store has none (ClickHouse searches)."""
    if item.get("record_schema_version") is not None and item.get("agent_version"):
        return
    from server.storage.telemetry_projection import extract_agent_version, extract_record_schema_version

    try:
        payload = json.loads(item.get(PAYLOAD_COLUMN) or "null")
    except ValueError:
        payload = None
    item["record_schema_version"] = extract_record_schema_version(item, payload)
    item["agent_version"] = extract_agent_version(item, payload) or None


def iter_export_chunks(
    storage: Any,
    principal: DashboardPrincipal,
    plan: dict[str, Any],
    *,
    max_rows: int,
    include_payload: bool = False,
    record_schema_version: int | None = None,
    agent_version: str | None = None,
    chunk_size: int | None = None,
    stats: ExportStats | None = None,
    should_cancel: Callable[[], bool] | None = None,
) -> Iterator[list[dict[str, Any]]]:
    """Yield lists of Log Explorer items (at most ``chunk_size`` each) for ``plan``, up to ``max_rows`` rows."""
    from server.config import config
    from server.services.event_query_service import EventQueryService
    from server.services.live_query_cache import live_watermarks

    stats = stats if stats is not None else ExportStats()
    size = int(chunk_size or chunk_rows())
    service = EventQueryService(storage)
    tenant_id = plan["tenant_id"]
    watermark = live_watermarks.read(storage, tenant_id)
    snapshot_seq = int(watermark.get("ingest_seq") or 0)
    segments = export_segments(storage, plan, watermark)
    remaining = max(0, int(max_rows))
    seen_event_ids: set[str] = set()
    # Cross-segment dedup key for PostgreSQL<->ClickHouse hot-window boundaries where
    # PG uses integer event_id and CH uses UUID event_id for the exact same record.
    prev_segment_keys: set[tuple[str, str, str]] = set()
    for idx, seg in enumerate(segments):
        seg_plan = dict(plan, start_time=seg.start, end_time=seg.end, cursor=None)
        cursor_pos = None
        curr_segment_keys: set[tuple[str, str, str]] = set()
        while remaining > 0:
            if should_cancel is not None and should_cancel():
                raise ExportCancelled()
            seg_plan["limit"] = min(size, remaining)
            try:
                items, has_more, next_pos = _fetch_chunk(service, storage, seg, seg_plan, snapshot_seq, cursor_pos)
            except AnalyticsUnavailableError:
                # A ClickHouse keyset cannot continue on PostgreSQL (different ids), so only a segment that has
                # not produced rows yet may switch stores.
                if seg.backend != router.CH or cursor_pos is not None or router.read_mode(storage) != router.AUTO:
                    raise
                logger.warning("ClickHouse failed at the start of an export segment; reading it from PostgreSQL")
                seg = Segment(router.PG, seg.start, seg.end, "clickhouse_error")
                continue
            cursor_pos = next_pos
            if not items:
                break
            deduped: list[dict[str, Any]] = []
            for it in items:
                eid = str(it.get("event_id") or "")
                if eid and eid in seen_event_ids:
                    continue
                pid = str(it.get("payload_id") or "")
                cid = str(it.get("canonical_event_id") or "")
                bkey = (cid, "", "") if cid else (
                    (pid, str(it.get("event_type") or ""), str(it.get("event_time") or "")) if pid else None
                )
                if idx > 0 and bkey is not None and bkey in prev_segment_keys:
                    continue
                if eid:
                    seen_event_ids.add(eid)
                if bkey is not None:
                    curr_segment_keys.add(bkey)
                deduped.append(it)
            if not deduped:
                if not has_more:
                    break
                continue
            stats.note_backend(seg.backend)
            need_schema_filter = record_schema_version is not None or bool(agent_version)
            # Encrypted-only storage keeps the payload-derived columns blank, so every export reads the payloads.
            if include_payload or need_schema_filter or not config.store_plaintext_payloads:
                attach_payloads(storage, seg.backend, tenant_id, deduped, stats)
                for it in deduped:
                    _fill_versions(it)
                    if not include_payload:
                        it.pop(PAYLOAD_COLUMN, None)
            if need_schema_filter:
                deduped = [
                    it for it in deduped
                    if (record_schema_version is None or it["record_schema_version"] == record_schema_version)
                    and (not agent_version or it["agent_version"] == agent_version.strip())
                ]
                if not deduped:
                    if not has_more:
                        break
                    continue
            stats.chunks += 1
            stats.rows += len(deduped)
            remaining -= len(deduped)
            yield deduped
            if not has_more:
                break
            if remaining <= 0:
                stats.truncated = True
        prev_segment_keys.update(curr_segment_keys)
        if remaining <= 0:
            if not stats.truncated:
                stats.truncated = _more_rows_after(service, storage, segments[idx + 1:], plan, snapshot_seq)
            return


def _more_rows_after(service: Any, storage: Any, segments: list[Segment], plan: dict[str, Any],
                     snapshot_seq: int) -> bool:
    for seg in segments:
        probe = dict(plan, start_time=seg.start, end_time=seg.end, cursor=None, limit=1)
        try:
            items, _more, _key = _fetch_chunk(service, storage, seg, probe, snapshot_seq, None)
        except Exception as exc:  # the probe only decides the "more rows exist" notice
            logger.debug("Export truncation probe failed: %s", exc)
            return False
        if items:
            return True
    return False


# --------------------------------------------------------------------------------------------- writers


_FORMULA_TRIGGER_CHARS = frozenset("=+-@\t\r")
_PLAIN_NEGATIVE_NUM = re.compile(r"^-\d+(?:\.\d+)?$")


def sanitize_spreadsheet_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula triggers on string values while preserving numeric scalars."""
    if value is None:
        return ""
    if not isinstance(value, str):
        return value
    if not value:
        return value
    stripped = value.lstrip(" \t\r\n")
    if value[0] in ("\t", "\r") or (
        stripped and stripped[0] in _FORMULA_TRIGGER_CHARS and not _PLAIN_NEGATIVE_NUM.fullmatch(stripped)
    ):
        return "'" + value
    return value


def _cell(value: Any) -> Any:
    return sanitize_spreadsheet_cell(value)


def csv_header(include_payload: bool) -> list[str]:
    return EXPORT_COLUMNS + ([PAYLOAD_COLUMN] if include_payload else [])


def csv_row(item: dict[str, Any], include_payload: bool) -> list[Any]:
    row = [_cell(item.get(col)) for col in EXPORT_COLUMNS]
    if include_payload:
        row.append(_cell(item.get(PAYLOAD_COLUMN)))
    return row


def legacy_csv_row(item: dict[str, Any]) -> list[Any]:
    return [_cell(v) for v in (
        item.get("event_id", ""), item.get("event_time", ""), item.get("endpoint_id", ""),
        item.get("hostname", ""), item.get("user_name", ""), item.get("event_type", ""), item.get("status", ""),
        item.get(PAYLOAD_COLUMN) or item.get("summary_preview") or "",
    )]


def ndjson_record(item: dict[str, Any], include_payload: bool, *, legacy: bool = False) -> dict[str, Any]:
    rec = {col: item.get(col) for col in EXPORT_COLUMNS}
    if include_payload:
        raw = item.get(PAYLOAD_COLUMN)
        try:
            rec["payload"] = json.loads(raw) if raw else None
        except (TypeError, ValueError):
            rec["payload"] = raw
    if legacy:
        # Aliases the pre-Phase-X /api/export/logs.json rows carried.
        rec.update(id=item.get("event_id"), collected_at=item.get("event_time"), agent_id=item.get("endpoint_id"),
                   username=item.get("user_name"), collector=item.get("event_type"))
    return rec


def iter_csv(chunks: Iterable[list[dict[str, Any]]], *, include_payload: bool, legacy: bool = False) -> Iterator[str]:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(LEGACY_CSV_COLUMNS if legacy else csv_header(include_payload))
    yield buf.getvalue()
    for chunk in chunks:
        buf.seek(0)
        buf.truncate(0)
        for item in chunk:
            writer.writerow(legacy_csv_row(item) if legacy else csv_row(item, include_payload))
        yield buf.getvalue()


def iter_ndjson(chunks: Iterable[list[dict[str, Any]]], *, include_payload: bool, legacy: bool = False) -> Iterator[str]:
    for chunk in chunks:
        yield "".join(
            json.dumps(ndjson_record(item, include_payload, legacy=legacy), default=str, separators=(",", ":")) + "\n"
            for item in chunk
        )


_ILLEGAL_XLSX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _xlsx_value(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, str):
        value = _ILLEGAL_XLSX.sub("", value)
        if len(value) > XLSX_CELL_LIMIT:
            value = value[: XLSX_CELL_LIMIT - 14] + "…[truncated]"
        value = sanitize_spreadsheet_cell(value)
    return value


def write_xlsx(chunks: Iterable[list[dict[str, Any]]], dest: Path, *, include_payload: bool,
               on_chunk: Callable[[int], None] | None = None) -> int:
    """Write-only workbook: rows go straight to a spill file in the export dir; memory stays flat."""
    _patch_openpyxl_tempdir()
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Font

    wb = Workbook(write_only=True)
    ws = wb.create_sheet("Events")
    header = csv_header(include_payload)
    widths = {"event_id": 12, "event_time": 26, "ingest_time": 26, "summary_preview": 60, PAYLOAD_COLUMN: 80}
    from openpyxl.utils import get_column_letter

    for idx, col in enumerate(header, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = widths.get(col, 18)
    ws.freeze_panes = "A2"
    bold = Font(bold=True)
    cells = []
    for col in header:
        cell = WriteOnlyCell(ws, value=col)
        cell.font = bold
        cells.append(cell)
    ws.append(cells)
    rows = 0
    for chunk in chunks:
        for item in chunk:
            ws.append([_xlsx_value(v) for v in csv_row(item, include_payload)])
        rows += len(chunk)
        if on_chunk is not None:
            on_chunk(rows)
    wb.save(str(dest))
    return rows


def legacy_search_request(
    *,
    agent_id: str | None,
    hostname: str | None,
    username: str | None,
    status: str | None,
    search: str | None,
    start_time: str | None,
    end_time: str | None,
) -> EventSearchRequest:
    """Map the pre-Phase-X ``/api/export/logs`` query parameters onto a Log Explorer search."""
    now = datetime.now(timezone.utc)
    end = _parse_bound(end_time, is_end=True) or now
    start = _parse_bound(start_time, is_end=False) or (end - timedelta(days=MAX_SEARCH_WINDOW_DAYS))
    # Older rows are past both stores' retention; clamp instead of rejecting old scripts' wide ranges.
    start = max(start, end - timedelta(days=MAX_SEARCH_WINDOW_DAYS))
    if start >= end:
        raise ValidationError("start_time must precede end_time", status_code=422)
    filters: dict[str, Any] = {}
    if agent_id:
        filters["endpoint_ids"] = [agent_id]
    if hostname:
        filters["hostname"] = hostname
    if username:
        filters["user_name"] = username
    if status:
        filters["statuses"] = [status]
    return EventSearchRequest(time_range={"start": start, "end": end}, filters=filters, search=(search or "")[:256])


def _parse_bound(value: str | None, *, is_end: bool) -> datetime | None:
    if not value or not str(value).strip():
        return None
    raw = str(value).strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        day = datetime.fromisoformat(raw).replace(tzinfo=timezone.utc)
        return day + timedelta(days=1) if is_end else day
    parsed = router._as_utc(raw)
    if parsed is None:
        raise ValidationError(f"Invalid timestamp: {raw}", status_code=422)
    return parsed
