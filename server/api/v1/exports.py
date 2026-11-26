"""/api/v1/exports asynchronous tenant-scoped export jobs."""
from __future__ import annotations

import csv
import io
import json
import os
import threading
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any, Literal

import anyio
from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field

from server.api.deps import OperatorPrincipal, extract_client_ip, get_storage, require_operator
from server.api.errors import NotFoundError, ServiceUnavailableError
from server.config import config
from server.security.audit import record_audit_event
from server.security.tenant_scope import assert_tenant_access, reject_supplied_tenant
from server.services.event_query_service import EventQueryService
from server.services.filter_compiler import EventSearchRequest
from server.services.notification_service import notification_service
from server.services.query_scheduler import query_scheduler

router = APIRouter(prefix="/api/v1/exports", tags=["SOC Exports v1"])

def _exports_root() -> Path:
    return Path(os.environ.get("INSIEDR_EXPORTS_DIR", "exports")).resolve()


class ExportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = Field(default=None, max_length=64)
    format: Literal["csv", "ndjson"] = "csv"
    search: EventSearchRequest = Field(default_factory=EventSearchRequest)
    max_rows: int = Field(default=10000, ge=1, le=200000)


def _run_export_job(
    export_id: str,
    storage: Any,
    principal: OperatorPrincipal,
    req: ExportCreateRequest,
) -> None:
    pg = getattr(storage, "pg", storage)
    exports_root = _exports_root()
    exports_root.mkdir(parents=True, exist_ok=True)
    ext = "csv" if req.format == "csv" else "ndjson"
    dest = exports_root / f"export_{export_id}.{ext}"
    max_rows = min(req.max_rows, config.max_export_records)

    def _update_status(status: str, *, row_count: int = 0, file_path: str | None = None, error_message: str | None = None) -> None:
        if pg is None or not callable(getattr(pg, "connection", None)):
            return
        try:
            with pg.connection() as conn, closing(conn.cursor()) as cur:
                cur.execute(
                    """
                    UPDATE soc_exports
                    SET status = %s,
                        row_count = %s,
                        file_path = COALESCE(%s, file_path),
                        error_message = %s,
                        completed_at = CASE WHEN %s IN ('completed', 'failed') THEN CURRENT_TIMESTAMP ELSE completed_at END
                    WHERE export_id = %s AND tenant_id = %s
                    """,
                    (status, row_count, file_path, error_message, status, export_id, principal.tenant_id),
                )
                conn.commit()
        except Exception:
            pass

    _update_status("running")
    try:
        with query_scheduler.admit("export_job", storage=storage):
            service = EventQueryService(storage)
            cursor = None
            snapshot = req.search.snapshot
            rows_written = 0

            with dest.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.writer(fh) if req.format == "csv" else None
                if writer is not None:
                    writer.writerow([
                        "event_id", "event_time", "ingest_time", "endpoint_id", "hostname",
                        "user_name", "event_type", "event_action", "severity",
                        "process_name", "file_path", "dest_ip", "status", "summary_preview",
                    ])

                while rows_written < max_rows:
                    page_limit = min(250, max_rows - rows_written)
                    page_req = req.search.model_copy(
                        update={"limit": page_limit, "cursor": cursor, "snapshot": snapshot}
                    )
                    res = service.search_events(principal, page_req)
                    items = res["items"]
                    if not items:
                        break
                    for item in items:
                        if writer is not None:
                            writer.writerow([
                                item["event_id"], item["event_time"], item["ingest_time"],
                                item["endpoint_id"], item["hostname"], item["user_name"],
                                item["event_type"], item["event_action"], item["severity"],
                                item["process_name"], item.get("file_path") or "",
                                item.get("dest_ip") or "", item.get("status") or "",
                                item.get("summary_preview") or "",
                            ])
                        else:
                            fh.write(json.dumps(item, default=str) + "\n")
                        rows_written += 1
                    snapshot = res["pagination"]["snapshot"]
                    cursor = res["pagination"]["next_cursor"]
                    if not res["pagination"]["has_more"] or not cursor:
                        break

        _update_status("completed", row_count=rows_written, file_path=str(dest))
        notification_service.publish_notification(
            "export.completed",
            tenant_id=principal.tenant_id,
            payload={
                "export_id": export_id,
                "status": "completed",
                "row_count": rows_written,
                "format": req.format,
            },
        )
    except Exception as exc:
        _update_status("failed", error_message=str(exc)[:500])


@router.post("", status_code=202)
async def start_export(
    body: ExportCreateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("exports:create")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    reject_supplied_tenant(body.tenant_id, operator.tenant_id)
    reject_supplied_tenant(body.search.tenant_id, operator.tenant_id)

    export_id = str(uuid.uuid4())
    pg = getattr(storage, "pg", storage)
    if pg is not None and callable(getattr(pg, "connection", None)):
        def _insert() -> None:
            with pg.connection() as conn, closing(conn.cursor()) as cur:
                cur.execute(
                    """
                    INSERT INTO soc_exports (export_id, tenant_id, actor, status, format, filters_json)
                    VALUES (%s, %s, %s, 'pending', %s, %s)
                    """,
                    (
                        export_id,
                        operator.tenant_id,
                        operator.actor,
                        body.format,
                        body.search.model_dump_json(),
                    ),
                )
                conn.commit()
        await anyio.to_thread.run_sync(_insert)

    record_audit_event(
        storage,
        tenant_id=operator.tenant_id,
        actor=operator.actor,
        roles=operator.roles,
        action="export.create",
        resource_type="export",
        resource_id=export_id,
        outcome="allowed",
        ip_address=extract_client_ip(request),
        details={"format": body.format, "max_rows": body.max_rows},
    )

    worker = threading.Thread(
        target=_run_export_job,
        args=(export_id, storage, operator, body),
        name=f"soc-export-{export_id[:8]}",
        daemon=True,
    )
    worker.start()

    return {
        "export_id": export_id,
        "status": "pending",
        "format": body.format,
        "status_url": f"/api/v1/exports/{export_id}",
    }


@router.get("/{export_id}")
async def get_export_status(
    export_id: str,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("exports:read")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    pg = getattr(storage, "pg", storage)
    if pg is None or not callable(getattr(pg, "connection", None)):
        raise NotFoundError("Export job not found", status_code=404)

    def _load() -> dict[str, Any] | None:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                SELECT export_id, tenant_id, actor, status, format, row_count,
                       error_message, created_at, completed_at
                FROM soc_exports
                WHERE export_id = %s
                """,
                (export_id,),
            )
            row = cur.fetchone()
            if not row:
                return None
            return {
                "export_id": str(row[0]),
                "tenant_id": str(row[1]),
                "actor": str(row[2]),
                "status": str(row[3]),
                "format": str(row[4]),
                "row_count": int(row[5] or 0),
                "error_message": row[6],
                "created_at": str(row[7]) if row[7] else None,
                "completed_at": str(row[8]) if row[8] else None,
                "download_url": f"/api/v1/exports/{export_id}/download" if row[3] == "completed" else None,
            }

    record = await anyio.to_thread.run_sync(_load)
    if record is None:
        raise NotFoundError(f"Export '{export_id}' not found", status_code=404)
    assert_tenant_access(operator.tenant_id, record["tenant_id"])
    return record


@router.get("/{export_id}/download")
async def download_export(
    export_id: str,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("exports:read")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    pg = getattr(storage, "pg", storage)
    if pg is None or not callable(getattr(pg, "connection", None)):
        raise NotFoundError("Export file not found", status_code=404)

    def _load_path() -> tuple[str, str, str] | None:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                "SELECT tenant_id, status, format, file_path FROM soc_exports WHERE export_id = %s",
                (export_id,),
            )
            row = cur.fetchone()
            if not row:
                return None
            return str(row[0]), str(row[1]), str(row[2]), str(row[3] or "")

    info = await anyio.to_thread.run_sync(_load_path)
    if info is None:
        raise NotFoundError(f"Export '{export_id}' not found", status_code=404)
    tid, status, fmt, file_path = info
    assert_tenant_access(operator.tenant_id, tid)
    if status != "completed" or not file_path:
        raise NotFoundError("Export file is not ready", status_code=404)

    resolved = Path(file_path).resolve()
    if not resolved.is_file() or resolved.parent != _exports_root():
        raise NotFoundError("Export file missing on disk", status_code=404)

    record_audit_event(
        storage,
        tenant_id=operator.tenant_id,
        actor=operator.actor,
        roles=operator.roles,
        action="export.download",
        resource_type="export",
        resource_id=export_id,
        outcome="allowed",
        ip_address=extract_client_ip(request),
    )
    media = "text/csv" if fmt == "csv" else "application/x-ndjson"
    return FileResponse(resolved, media_type=media, filename=f"insiedr-export-{export_id}.{fmt}")
