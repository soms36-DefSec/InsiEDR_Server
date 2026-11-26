"""FastAPI endpoints for normalized endpoint_events investigations and PG case workflows."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import anyio
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from server.api.deps import (
    OperatorPrincipal,
    extract_client_ip,
    get_storage,
    require_operator,
)
from server.api.errors import AnalyticsUnavailableError
from server.security.audit import record_audit_event
from server.security.tenant_scope import reject_supplied_tenant
from server.storage.endpoint_events import EndpointEventsQueryService
from server.storage.operational_repo import OperationalRepository

router = APIRouter(prefix="/api", tags=["Endpoint Events & Cases"])


def _ch_reader(storage: Any) -> EndpointEventsQueryService:
    ch = getattr(storage, "ch", None)
    if ch is None or not getattr(ch, "is_connected", lambda: False)():
        raise AnalyticsUnavailableError("ClickHouse analytics is unavailable")
    return EndpointEventsQueryService(ch)


def _pg_repo(storage: Any) -> OperationalRepository:
    pg = getattr(storage, "pg", storage)
    if pg is None:
        raise RuntimeError("PostgreSQL operational storage is unavailable")
    repo = OperationalRepository(pg)
    if getattr(pg, "_is_sqlite", False):
        repo.ensure_sqlite_schema()
    return repo


class AlertStatusUpdate(BaseModel):
    tenant_id: str | None = None
    status: str = Field(..., pattern="^(new|triaged|investigating|resolved|false_positive)$")


class CaseCreateRequest(BaseModel):
    tenant_id: str | None = None
    title: str = Field(..., min_length=1, max_length=256)
    status: str = Field(default="open", min_length=1, max_length=64)
    assigned_to: str | None = None


class CaseEventAttachRequest(BaseModel):
    tenant_id: str | None = None
    event_id: str = Field(..., min_length=1)
    endpoint_id: str = Field(..., min_length=1)
    event_time: datetime


@router.get("/endpoint-events")
@router.get("/v1/endpoint-events")
async def query_endpoint_events(
    endpoint_id: str = Query(..., min_length=1),
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    cursor: str | None = Query(None, max_length=1024),
    event_type: str | None = None,
    process_name: str | None = None,
    tenant_id: str | None = Query(default=None),
    limit: int = Query(100, ge=1, le=100),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(tenant_id, operator.tenant_id)
    now = datetime.now(timezone.utc)
    end_dt = end_time.replace(tzinfo=timezone.utc) if (end_time and end_time.tzinfo is None) else (end_time or now)
    start_dt = (
        start_time.replace(tzinfo=timezone.utc)
        if (start_time and start_time.tzinfo is None)
        else (start_time or (end_dt - timedelta(hours=1)))
    )
    reader = _ch_reader(storage)
    try:
        res = await anyio.to_thread.run_sync(
            lambda: reader.investigate_endpoint(
                tenant_id=scoped_tenant,
                endpoint_id=endpoint_id,
                start_time=start_dt,
                end_time=end_dt,
                cursor=cursor,
                event_type=event_type,
                process_name=process_name,
                limit=limit,
            )
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=422)
    return {"ok": True, **res}


@router.get("/endpoint-events/hourly")
@router.get("/v1/endpoint-events/hourly")
async def query_endpoint_events_hourly(
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    endpoint_id: str | None = None,
    tenant_id: str | None = Query(default=None),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(tenant_id, operator.tenant_id)
    now = datetime.now(timezone.utc)
    end_dt = end_time.replace(tzinfo=timezone.utc) if (end_time and end_time.tzinfo is None) else (end_time or now)
    start_dt = (
        start_time.replace(tzinfo=timezone.utc)
        if (start_time and start_time.tzinfo is None)
        else (start_time or (end_dt - timedelta(hours=24)))
    )
    reader = _ch_reader(storage)
    try:
        buckets = await anyio.to_thread.run_sync(
            lambda: reader.hourly_summary(
                tenant_id=scoped_tenant,
                start_time=start_dt,
                end_time=end_dt,
                endpoint_id=endpoint_id,
            )
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=422)
    return {"ok": True, "buckets": buckets}


@router.get("/endpoint-events/usb-correlation")
@router.get("/v1/endpoint-events/usb-correlation")
async def query_usb_file_correlation(
    endpoint_id: str = Query(..., min_length=1),
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    tenant_id: str | None = Query(default=None),
    limit: int = Query(1000, ge=1, le=1000),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(tenant_id, operator.tenant_id)
    now = datetime.now(timezone.utc)
    end_dt = end_time.replace(tzinfo=timezone.utc) if (end_time and end_time.tzinfo is None) else (end_time or now)
    start_dt = (
        start_time.replace(tzinfo=timezone.utc)
        if (start_time and start_time.tzinfo is None)
        else (start_time or (end_dt - timedelta(hours=4)))
    )
    reader = _ch_reader(storage)
    try:
        res = await anyio.to_thread.run_sync(
            lambda: reader.investigate_usb_file_copy(
                tenant_id=scoped_tenant,
                endpoint_id=endpoint_id,
                start_time=start_dt,
                end_time=end_dt,
                limit=limit,
            )
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=422)
    return {"ok": True, **res}


@router.get("/endpoint-events/{event_id}")
@router.get("/v1/endpoint-events/{event_id}")
async def get_single_endpoint_event(
    event_id: str,
    endpoint_id: str = Query(..., min_length=1),
    start_time: datetime = Query(...),
    end_time: datetime = Query(...),
    tenant_id: str | None = Query(default=None),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(tenant_id, operator.tenant_id)
    reader = _ch_reader(storage)
    try:
        event = await anyio.to_thread.run_sync(
            lambda: reader.get_event(
                tenant_id=scoped_tenant,
                endpoint_id=endpoint_id,
                event_id=event_id,
                start_time=start_time,
                end_time=end_time,
            )
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=422)
    if event is None:
        return JSONResponse({"ok": False, "error": "Event not found"}, status_code=404)
    return {"ok": True, "event": event}


@router.get("/alerts/active")
@router.get("/v1/alerts/active")
async def list_active_detection_alerts(
    tenant_id: str | None = Query(default=None),
    limit: int = Query(100, ge=1, le=500),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("alerts:read")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(tenant_id, operator.tenant_id)
    repo = _pg_repo(storage)
    alerts = await anyio.to_thread.run_sync(lambda: repo.list_active_alerts(scoped_tenant, limit=limit))
    return {"ok": True, "alerts": alerts}


@router.patch("/alerts/{alert_id}")
@router.patch("/v1/alerts/{alert_id}")
async def update_detection_alert_status(
    alert_id: str,
    body: AlertStatusUpdate,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("alerts:write")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(body.tenant_id, operator.tenant_id)
    repo = _pg_repo(storage)
    updated = await anyio.to_thread.run_sync(
        lambda: repo.update_alert_status(tenant_id=scoped_tenant, alert_id=alert_id, status=body.status)
    )
    if not updated:
        return JSONResponse({"ok": False, "error": "Alert not found"}, status_code=404)
    record_audit_event(
        storage,
        tenant_id=scoped_tenant,
        actor=operator.actor,
        roles=operator.roles,
        action="alert.status.update",
        resource_type="detection_alert",
        resource_id=alert_id,
        ip_address=extract_client_ip(request),
        details={"status": body.status},
    )
    return {"ok": True, "alert_id": alert_id, "status": body.status}


@router.post("/cases")
@router.post("/v1/cases")
async def create_investigation_case(
    body: CaseCreateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("cases:write")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(body.tenant_id, operator.tenant_id)
    repo = _pg_repo(storage)
    case_id = await anyio.to_thread.run_sync(
        lambda: repo.create_case(
            tenant_id=scoped_tenant,
            title=body.title,
            status=body.status,
            assigned_to=body.assigned_to,
        )
    )
    record_audit_event(
        storage,
        tenant_id=scoped_tenant,
        actor=operator.actor,
        roles=operator.roles,
        action="case.create",
        resource_type="investigation_case",
        resource_id=case_id,
        ip_address=extract_client_ip(request),
        details={"title": body.title, "status": body.status},
    )
    return {"ok": True, "case_id": case_id}


@router.post("/cases/{case_id}/events")
@router.post("/v1/cases/{case_id}/events")
async def attach_event_to_case(
    case_id: str,
    body: CaseEventAttachRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("cases:write")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(body.tenant_id, operator.tenant_id)
    repo = _pg_repo(storage)
    attached = await anyio.to_thread.run_sync(
        lambda: repo.attach_case_event(
            tenant_id=scoped_tenant,
            case_id=case_id,
            event_id=body.event_id,
            endpoint_id=body.endpoint_id,
            event_time=body.event_time,
        )
    )
    if not attached:
        return JSONResponse({"ok": False, "error": "Case not found"}, status_code=404)
    record_audit_event(
        storage,
        tenant_id=scoped_tenant,
        actor=operator.actor,
        roles=operator.roles,
        action="case.event.attach",
        resource_type="investigation_case",
        resource_id=case_id,
        ip_address=extract_client_ip(request),
        details={"event_id": body.event_id, "endpoint_id": body.endpoint_id},
    )
    return {"ok": True, "case_id": case_id, "event_id": body.event_id}


@router.get("/cases/{case_id}/events")
@router.get("/v1/cases/{case_id}/events")
async def get_case_events(
    case_id: str,
    tenant_id: str | None = Query(default=None),
    hydrate: bool = Query(False),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("cases:read")),
):
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is unavailable"}, status_code=503)
    scoped_tenant = reject_supplied_tenant(tenant_id, operator.tenant_id)
    repo = _pg_repo(storage)
    reader = _ch_reader(storage) if hydrate else None
    events = await anyio.to_thread.run_sync(
        lambda: repo.get_case_events(tenant_id=scoped_tenant, case_id=case_id, ch_reader=reader)
    )
    return {"ok": True, "case_id": case_id, "events": events}
