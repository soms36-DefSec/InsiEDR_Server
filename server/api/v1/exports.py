"""/api/v1/exports asynchronous tenant-scoped export jobs (audit Phase X: smooth export).

* A job streams rows through ``server.services.export_engine`` (5,000-row keyset chunks, PostgreSQL for the hot
  window, ClickHouse for replicated older ranges, payloads only on request) into
  ``<exports dir>/export_<id>.<ext>.part`` and renames it when complete, so memory stays flat for any size.
* Jobs run one at a time on a dedicated ``TaskWorker`` (``server/task_queue.py``) with its own in-process queue.
  The shared TaskWorker also runs F1 risk evaluation; a several-minute export there would delay scoring.
  ``soc_exports`` is the durable record: pending jobs are queued again and interrupted ones marked failed when the
  worker starts after a restart.
* Files expire after ``INSIEDR_EXPORT_TTL_HOURS`` (24); the worker deletes them and marks the job ``expired``.
* Downloads stream from the file with ``Content-Length`` and single-range ``Range`` support (resumable).
"""
from __future__ import annotations

import json
import logging
import os
import queue
import re
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Literal

import anyio
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from server.api.deps import DashboardPrincipal, extract_client_ip, get_storage, dashboard_principal
from server.api.errors import NotFoundError, ServiceUnavailableError
from server.security.audit import record_audit_event
from server.security.tenant_scope import assert_tenant_access, reject_supplied_tenant
from server.services import export_engine as engine
from server.services.filter_compiler import EventSearchRequest
from server.services.notification_service import notification_service

logger = logging.getLogger("insiedr.api.v1.exports")

router = APIRouter(prefix="/api/v1/exports", tags=["SOC Exports v1"])

EXPORT_TASK = "soc_export"
MEDIA_TYPES = {
    "csv": "text/csv; charset=utf-8",
    "ndjson": "application/x-ndjson",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
ACTIVE_STATUSES = ("pending", "running")


def _exports_root() -> Path:
    return engine.exports_dir()


def ttl_hours() -> float:
    try:
        return max(0.01, float(os.environ.get("INSIEDR_EXPORT_TTL_HOURS", "24")))
    except (TypeError, ValueError):
        return 24.0


class ExportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = Field(default=None, max_length=64)
    format: Literal["csv", "ndjson", "xlsx"] = "csv"
    search: EventSearchRequest = Field(default_factory=EventSearchRequest)
    max_rows: int = Field(default=10000, ge=1, le=engine.XLSX_HARD_LIMIT * 2)
    include_payload: bool = False


# --------------------------------------------------------------------------------------------- persistence


def _pg(storage: Any) -> Any:
    pg = getattr(storage, "pg", storage)
    return pg if pg is not None and callable(getattr(pg, "connection", None)) else None


def _execute(pg: Any, sql: str, params: tuple = ()) -> int:
    with pg.connection() as conn, closing(conn.cursor()) as cur:
        cur.execute(sql, params)
        count = int(getattr(cur, "rowcount", 0) or 0)
        conn.commit()
        return count


_COLUMNS = ("export_id, tenant_id, actor, status, format, row_count, error_message, created_at, completed_at, "
            "filters_json, file_path")


def _fetch(pg: Any, sql: str, params: tuple) -> list[dict[str, Any]]:
    with pg.connection() as conn, closing(conn.cursor()) as cur:
        cur.execute(sql, params)
        names = [c[0] for c in cur.description or []]
        return [dict(zip(names, r)) for r in cur.fetchall()]


def _load(pg: Any, export_id: str) -> dict[str, Any] | None:
    rows = _fetch(pg, f"SELECT {_COLUMNS} FROM soc_exports WHERE export_id = %s", (export_id,))
    return rows[0] if rows else None


def _spec(filters_json: Any) -> dict[str, Any]:
    """``filters_json`` holds ``{"version": 2, "search", "options", "result"}``; older rows hold the search only."""
    try:
        data = json.loads(filters_json) if isinstance(filters_json, str) else dict(filters_json or {})
    except (TypeError, ValueError):
        data = {}
    if isinstance(data, dict) and data.get("version") == 2:
        return {"search": data.get("search") or {}, "options": data.get("options") or {},
                "result": data.get("result") or {}}
    return {"search": data if isinstance(data, dict) else {}, "options": {}, "result": {}}


def _iso(value: Any) -> str | None:
    dt = engine.router._as_utc(value)
    return dt.isoformat().replace("+00:00", "Z") if dt else (str(value) if value else None)


def _record(row: dict[str, Any]) -> dict[str, Any]:
    export_id = str(row["export_id"])
    status = str(row["status"])
    spec = _spec(row.get("filters_json"))
    options, result = spec["options"], spec["result"]
    file_path = str(row.get("file_path") or "")
    size = None
    if status == "completed" and file_path:
        try:
            size = os.path.getsize(file_path)
        except OSError:
            size = None
    completed = engine.router._as_utc(row.get("completed_at"))
    expires = (completed + timedelta(hours=ttl_hours())).isoformat().replace("+00:00", "Z") \
        if completed and status == "completed" else None
    time_range = (spec["search"] or {}).get("time_range") or {}
    return {
        "export_id": export_id,
        "tenant_id": str(row["tenant_id"]),
        "actor": str(row["actor"]),
        "status": status,
        "format": str(row["format"]),
        "row_count": int(row.get("row_count") or 0),
        "max_rows": options.get("max_rows"),
        "include_payload": bool(options.get("include_payload", False)),
        "error_message": row.get("error_message"),
        "notice": result.get("notice"),
        "truncated": bool(result.get("truncated", False)),
        "backends": result.get("backends") or [],
        "time_range": {"start": time_range.get("start"), "end": time_range.get("end")},
        "file_size_bytes": size,
        "created_at": _iso(row.get("created_at")),
        "completed_at": _iso(row.get("completed_at")),
        "expires_at": expires,
        "download_url": f"/api/v1/exports/{export_id}/download" if status == "completed" and size is not None else None,
    }


# --------------------------------------------------------------------------------------------- job runner


class _ExportJobQueue:
    """In-process queue in the TaskWorker queue protocol; ``soc_exports`` is the durable record."""

    is_blocking = True

    def __init__(self) -> None:
        self._q: queue.Queue[dict[str, Any]] = queue.Queue()
        self.storage: Any = None
        self._last_cleanup = 0.0

    def enqueue(self, payload: dict[str, Any]) -> None:
        self._q.put(payload)

    def claim_next(self) -> dict[str, Any] | None:
        try:
            payload = self._q.get(timeout=1.0)
        except queue.Empty:
            return None
        return {"id": payload["export_id"], "task_type": EXPORT_TASK, "payload": payload,
                "attempts": 1, "max_attempts": 1}

    def complete(self, task_id: Any) -> None:
        return None

    def fail(self, task_id: Any, task: dict[str, Any], error: str) -> None:
        logger.error("Export job %s crashed: %s", task_id, error)

    def reap_stale(self, stale_seconds: float = 600.0) -> int:
        """TaskWorker calls this once a minute; used here for the TTL sweep (every 5 minutes)."""
        now = time.monotonic()
        if self.storage is not None and now - self._last_cleanup >= 300:
            self._last_cleanup = now
            try:
                cleanup_expired_exports(self.storage)
            except Exception as exc:
                logger.warning("Export TTL cleanup failed: %s", exc)
        return 0


class ExportJobRunner:
    """At most one export job at a time per process, on its own TaskWorker thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.queue = _ExportJobQueue()
        self._worker: Any = None
        self._storage: Any = None
        self.active: set[str] = set()

    def ensure_started(self, storage: Any) -> None:
        from server.task_queue import TaskWorker

        with self._lock:
            new_storage = storage is not self._storage
            self._storage = storage
            self.queue.storage = storage
            thread = getattr(self._worker, "_thread", None)
            if self._worker is None or thread is None or not thread.is_alive():
                worker = TaskWorker(self.queue, poll_interval=1.0)
                worker.register(EXPORT_TASK, self._handle)
                worker.start()
                self._worker = worker
        if new_storage:
            self._recover(storage)

    def submit(self, storage: Any, export_id: str) -> None:
        self.ensure_started(storage)
        self.queue.enqueue({"export_id": export_id, "storage": storage})

    def stop(self) -> None:
        with self._lock:
            if self._worker is not None:
                self._worker.stop(timeout=1.0)
            self._worker = None
            self._storage = None

    def _handle(self, payload: dict[str, Any]) -> None:
        export_id = payload["export_id"]
        self.active.add(export_id)
        try:
            run_export_job(payload["storage"], export_id)
        finally:
            self.active.discard(export_id)

    def _recover(self, storage: Any) -> None:
        """After a restart: interrupted jobs fail (re-running one that crashed the process could loop), pending run."""
        pg = _pg(storage)
        if pg is None:
            return
        try:
            _execute(
                pg,
                "UPDATE soc_exports SET status = 'failed', completed_at = CURRENT_TIMESTAMP, "
                "error_message = 'Interrupted by a server restart; start the export again.' WHERE status = 'running'",
            )
            pending = _fetch(pg, "SELECT export_id FROM soc_exports WHERE status = 'pending' ORDER BY created_at", ())
            for row in pending:
                self.queue.enqueue({"export_id": str(row["export_id"]), "storage": storage})
            cleanup_expired_exports(storage)
        except Exception as exc:
            logger.warning("Export job recovery failed: %s", exc)


export_jobs = ExportJobRunner()


def _friendly_error(exc: Exception) -> str:
    known = ("ExportStorageError", "QueryTimeoutError", "QueryBusyError", "AnalyticsUnavailableError",
             "ValidationError", "ServiceUnavailableError")
    if type(exc).__name__ in known:
        msg = str(getattr(exc, "message", "") or exc)
    else:
        msg = f"Export failed ({type(exc).__name__}): {exc}"
    return msg[:500]


def _notify(tenant_id: str, payload: dict[str, Any]) -> None:
    try:
        notification_service.publish_notification("export.completed", tenant_id=tenant_id, payload=payload)
    except Exception as exc:
        logger.debug("export.completed notification failed: %s", exc)


def _metric(name: str, amount: int = 1) -> None:
    try:
        from server.monitoring.ingestion_metrics import ingestion_metrics

        ingestion_metrics.inc(name, amount)
    except Exception:
        pass


def run_export_job(storage: Any, export_id: str) -> None:
    pg = _pg(storage)
    if pg is None:
        return
    row = _load(pg, export_id)
    if row is None or row["status"] != "pending":
        return
    if _execute(pg, "UPDATE soc_exports SET status = 'running' WHERE export_id = %s AND status = 'pending'",
                (export_id,)) != 1:
        return  # cancelled, or claimed by another process

    tenant_id = str(row["tenant_id"])
    fmt = str(row["format"])
    spec = _spec(row.get("filters_json"))
    options = spec["options"]
    include_payload = bool(options.get("include_payload", False))
    principal = DashboardPrincipal(actor=str(row["actor"]), tenant_id=tenant_id)
    stats = engine.ExportStats()
    part: Path | None = None
    started = time.monotonic()
    try:
        root = _exports_root()
        engine.check_free_space(root)
        dest = root / f"export_{export_id}.{fmt}"
        part = dest.with_name(dest.name + ".part")
        plan = engine.plan_export(principal, EventSearchRequest.model_validate(spec["search"]))
        max_rows = min(int(options.get("max_rows") or 10000), engine.max_export_rows())
        if fmt == "xlsx":
            max_rows = min(max_rows, engine.xlsx_max_rows())

        state = {"checked": 0.0, "cancelled": False}

        def should_cancel() -> bool:
            # One indexed primary-key read every 2 s at most; also the progress write.
            now = time.monotonic()
            if now - state["checked"] >= 2.0:
                state["checked"] = now
                _execute(pg, "UPDATE soc_exports SET row_count = %s WHERE export_id = %s AND status = 'running'",
                         (stats.rows, export_id))
                current = _load(pg, export_id)
                state["cancelled"] = current is None or current["status"] == "cancelled"
                engine.check_free_space(root)
            return state["cancelled"]

        chunks = engine.iter_export_chunks(storage, principal, plan, max_rows=max_rows,
                                           include_payload=include_payload, stats=stats, should_cancel=should_cancel)
        if fmt == "xlsx":
            engine.write_xlsx(chunks, part, include_payload=include_payload)
        else:
            writer = engine.iter_csv if fmt == "csv" else engine.iter_ndjson
            with part.open("w", encoding="utf-8", newline="") as fh:
                for text in writer(chunks, include_payload=include_payload):
                    fh.write(text)
        os.replace(part, dest)
        part = None

        notice = None
        if stats.truncated:
            if fmt == "xlsx" and max_rows >= engine.xlsx_max_rows():
                notice = engine.xlsx_cap_message(max_rows)
            else:
                notice = (f"Stopped at {max_rows:,} rows; more rows match these filters. "
                          "Narrow the time range or filters, or raise the row limit.")
        result = {"truncated": stats.truncated, "notice": notice, "backends": stats.backends,
                  "chunks": stats.chunks, "payload_sources": stats.payload_sources,
                  "seconds": round(time.monotonic() - started, 2)}
        filters_json = json.dumps({"version": 2, "search": spec["search"], "options": options, "result": result},
                                  default=str)
        updated = _execute(
            pg,
            "UPDATE soc_exports SET status = 'completed', row_count = %s, file_path = %s, error_message = NULL, "
            "filters_json = %s, completed_at = CURRENT_TIMESTAMP WHERE export_id = %s AND status = 'running'",
            (stats.rows, str(dest), filters_json, export_id),
        )
        if updated != 1:
            # Cancelled between the last progress check and the end: drop the file instead of orphaning it.
            dest.unlink(missing_ok=True)
            raise engine.ExportCancelled()
        _metric("export_jobs_completed_total")
        _metric("export_rows_total", stats.rows)
        _notify(tenant_id, {"export_id": export_id, "status": "completed", "row_count": stats.rows, "format": fmt,
                            "truncated": stats.truncated, "download_url": f"/api/v1/exports/{export_id}/download"})
    except engine.ExportCancelled:
        logger.info("Export %s cancelled after %d rows", export_id, stats.rows)
    except Exception as exc:
        logger.warning("Export %s failed after %d rows: %s", export_id, stats.rows, exc)
        message = _friendly_error(exc)
        try:
            _execute(
                pg,
                "UPDATE soc_exports SET status = 'failed', row_count = %s, error_message = %s, "
                "completed_at = CURRENT_TIMESTAMP WHERE export_id = %s AND status = 'running'",
                (stats.rows, message, export_id),
            )
        except Exception:
            logger.exception("Could not record the failure of export %s", export_id)
        _metric("export_jobs_failed_total")
        _notify(tenant_id, {"export_id": export_id, "status": "failed", "row_count": stats.rows, "format": fmt,
                            "error_message": message})
    finally:
        if part is not None:
            try:
                part.unlink(missing_ok=True)
            except OSError:
                pass


def cleanup_expired_exports(storage: Any, *, now: datetime | None = None) -> int:
    """Delete files older than the TTL (``expired``) and stray partial or spill files. Returns files removed."""
    pg = _pg(storage)
    current = now or datetime.now(timezone.utc)
    cutoff = current - timedelta(hours=ttl_hours())
    removed = 0
    try:
        root = _exports_root()
    except engine.ExportStorageError:
        return 0
    if pg is not None:
        rows = _fetch(
            pg,
            "SELECT export_id, file_path, completed_at FROM soc_exports "
            "WHERE status = 'completed' AND file_path IS NOT NULL ORDER BY created_at LIMIT 500",
            (),
        )
        for row in rows:
            done = engine.router._as_utc(row.get("completed_at"))
            if done is None or done > cutoff:
                continue
            path = Path(str(row["file_path"]))
            if path.resolve().parent == root and path.is_file():
                path.unlink(missing_ok=True)
                removed += 1
            _execute(pg, "UPDATE soc_exports SET status = 'expired', file_path = NULL "
                         "WHERE export_id = %s AND status = 'completed'", (str(row["export_id"]),))
    # Files no job points to any more: partial files of crashed jobs and openpyxl spill files.
    stray_cutoff = current.timestamp() - max(3600.0, ttl_hours() * 3600.0)
    part_cutoff = current.timestamp() - 6 * 3600.0
    active = {f"export_{eid}" for eid in export_jobs.active}
    for entry in root.iterdir():
        name = entry.name
        if not entry.is_file() or not name.startswith(("export_", "openpyxl.")):
            continue
        if any(name.startswith(a) for a in active):
            continue
        try:
            mtime = entry.stat().st_mtime
        except OSError:
            continue
        limit = part_cutoff if name.endswith(".part") or name.startswith("openpyxl.") else stray_cutoff
        if mtime < limit:
            entry.unlink(missing_ok=True)
            removed += 1
    return removed


# --------------------------------------------------------------------------------------------- routes


@router.post("", status_code=202)
async def start_export(
    body: ExportCreateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    if storage is None or _pg(storage) is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    reject_supplied_tenant(body.tenant_id, operator.tenant_id)
    reject_supplied_tenant(body.search.tenant_id, operator.tenant_id)
    # Validate the filters now (422) instead of failing the job later.
    engine.plan_export(operator, body.search)

    max_rows = min(body.max_rows, engine.max_export_rows())
    notice = None
    if body.format == "xlsx" and max_rows > engine.xlsx_max_rows():
        max_rows = engine.xlsx_max_rows()
        notice = engine.xlsx_cap_message(max_rows)

    export_id = str(uuid.uuid4())
    pg = _pg(storage)
    search_json = json.loads(body.search.model_dump_json())
    filters_json = json.dumps({"version": 2, "search": search_json,
                               "options": {"max_rows": max_rows, "include_payload": body.include_payload},
                               "result": {}})

    def _insert() -> None:
        _execute(
            pg,
            "INSERT INTO soc_exports (export_id, tenant_id, actor, status, format, filters_json) "
            "VALUES (%s, %s, %s, 'pending', %s, %s)",
            (export_id, operator.tenant_id, operator.actor, body.format, filters_json),
        )

    await anyio.to_thread.run_sync(_insert)
    record_audit_event(
        storage,
        tenant_id=operator.tenant_id,
        actor=operator.actor,
        action="export.create",
        resource_type="export",
        resource_id=export_id,
        outcome="allowed",
        ip_address=extract_client_ip(request),
        details={"format": body.format, "max_rows": max_rows, "include_payload": body.include_payload},
    )
    await anyio.to_thread.run_sync(export_jobs.submit, storage, export_id)
    return {
        "export_id": export_id,
        "status": "pending",
        "format": body.format,
        "max_rows": max_rows,
        "notice": notice,
        "status_url": f"/api/v1/exports/{export_id}",
    }


@router.get("")
async def list_exports(
    limit: int = Query(20, ge=1, le=50),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    pg = _pg(storage) if storage is not None else None
    if pg is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    def _list() -> list[dict[str, Any]]:
        export_jobs.ensure_started(storage)
        rows = _fetch(pg, f"SELECT {_COLUMNS} FROM soc_exports WHERE tenant_id = %s "
                          "ORDER BY created_at DESC LIMIT %s", (operator.tenant_id, int(limit)))
        return [_record(r) for r in rows]

    items = await anyio.to_thread.run_sync(_list)
    return {"items": items, "ttl_hours": ttl_hours(), "xlsx_max_rows": engine.xlsx_max_rows(),
            "max_rows": engine.max_export_rows()}


async def _load_for(storage: Any, operator: DashboardPrincipal, export_id: str) -> tuple[Any, dict[str, Any]]:
    pg = _pg(storage) if storage is not None else None
    if pg is None:
        raise NotFoundError("Export job not found", status_code=404)
    row = await anyio.to_thread.run_sync(_load, pg, export_id)
    if row is None:
        raise NotFoundError(f"Export '{export_id}' not found", status_code=404)
    assert_tenant_access(operator.tenant_id, str(row["tenant_id"]))
    return pg, row


@router.get("/{export_id}")
async def get_export_status(
    export_id: str,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    _pg_conn, row = await _load_for(storage, operator, export_id)
    return _record(row)


@router.delete("/{export_id}")
async def cancel_or_delete_export(
    export_id: str,
    request: Request,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Cancel a pending/running job (it stops at its next chunk) or delete a finished job's file."""
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    pg, row = await _load_for(storage, operator, export_id)

    def _apply() -> dict[str, Any]:
        if row["status"] in ACTIVE_STATUSES:
            _execute(pg, "UPDATE soc_exports SET status = 'cancelled', completed_at = CURRENT_TIMESTAMP, "
                         "error_message = 'Cancelled from the dashboard.' WHERE export_id = %s "
                         "AND status IN ('pending', 'running')", (export_id,))
        elif row.get("file_path"):
            path = Path(str(row["file_path"]))
            if path.resolve().parent == _exports_root():
                path.unlink(missing_ok=True)
            _execute(pg, "UPDATE soc_exports SET status = 'deleted', file_path = NULL WHERE export_id = %s",
                     (export_id,))
        return _record(_load(pg, export_id) or row)

    record = await anyio.to_thread.run_sync(_apply)
    record_audit_event(storage, tenant_id=operator.tenant_id, actor=operator.actor, action="export.cancel",
                       resource_type="export", resource_id=export_id, outcome="allowed",
                       ip_address=extract_client_ip(request))
    return record


_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


def _iter_file(path: Path, start: int, end: int, block: int = 256 * 1024) -> Iterator[bytes]:
    with path.open("rb") as fh:
        fh.seek(start)
        remaining = end - start + 1
        while remaining > 0:
            data = fh.read(min(block, remaining))
            if not data:
                break
            remaining -= len(data)
            yield data


def file_download_response(path: Path, media_type: str, filename: str, range_header: str | None) -> Response:
    """Stream a file with Content-Length; honour one ``Range: bytes=a-b`` so browsers can resume."""
    size = path.stat().st_size
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
        # The app's GZipMiddleware skips responses that already declare an encoding. Compressing here would drop
        # Content-Length and make Range offsets refer to the gzip stream instead of the file.
        "Content-Encoding": "identity",
    }
    match = _RANGE_RE.match((range_header or "").strip())
    if match and (match.group(1) or match.group(2)):
        first, last = match.group(1), match.group(2)
        if first:
            start = int(first)
            end = min(int(last), size - 1) if last else size - 1
        else:
            start = max(0, size - int(last))
            end = size - 1
        if start >= size or start > end:
            return Response(status_code=416, headers={"Content-Range": f"bytes */{size}", "Accept-Ranges": "bytes"})
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        headers["Content-Length"] = str(end - start + 1)
        return StreamingResponse(_iter_file(path, start, end), status_code=206, media_type=media_type, headers=headers)
    headers["Content-Length"] = str(size)
    return StreamingResponse(_iter_file(path, 0, size - 1), media_type=media_type, headers=headers)


@router.get("/{export_id}/download")
async def download_export(
    export_id: str,
    request: Request,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    _pg_conn, row = await _load_for(storage, operator, export_id)
    status, fmt, file_path = str(row["status"]), str(row["format"]), str(row.get("file_path") or "")
    if status == "expired":
        raise NotFoundError("This export has expired; start it again", status_code=410)
    if status != "completed" or not file_path:
        raise NotFoundError("Export file is not ready", status_code=404)
    resolved = Path(file_path).resolve()
    if not resolved.is_file() or resolved.parent != _exports_root():
        raise NotFoundError("Export file missing on disk", status_code=404)

    range_header = request.headers.get("range")
    if not range_header or range_header.strip().startswith("bytes=0-"):
        # Audit the start of a download once, not every resumed range.
        record_audit_event(
            storage,
            tenant_id=operator.tenant_id,
            actor=operator.actor,
            action="export.download",
            resource_type="export",
            resource_id=export_id,
            outcome="allowed",
            ip_address=extract_client_ip(request),
        )
    return file_download_response(resolved, MEDIA_TYPES.get(fmt, "application/octet-stream"),
                                  f"insiedr-export-{export_id}.{fmt}", range_header)
