"""/api/v1/events endpoints: cursor-paginated search, detail, histogram, facets, and watermark."""
from __future__ import annotations

import asyncio
import uuid
from typing import Literal

import anyio
from fastapi import APIRouter, Depends, Query, Request
from pydantic import ValidationError as PydanticValidationError

from server.api.deps import DashboardPrincipal, get_storage, dashboard_principal
from server.api.errors import ValidationError
from server.services.event_query_service import TAIL_MAX_LIMIT, EventQueryService
from server.services.filter_compiler import EventAggregateRequest, EventSearchRequest
from server.services.query_scheduler import query_scheduler
from server.storage.watermark import read_tenant_watermark

router = APIRouter(prefix="/api/v1/events", tags=["SOC Events v1"])


async def _run_cancellable(request: Request, storage, fn):
    """Execute blocking DB search in worker thread and propagate disconnects to ClickHouse."""
    qid = f"insiedr-http-{uuid.uuid4().hex[:12]}"
    done = asyncio.Event()

    async def watch_disconnect() -> None:
        while not done.is_set():
            try:
                if await request.is_disconnected():
                    query_scheduler.cancel_query(qid, storage)
                    return
            except Exception:
                return
            await asyncio.sleep(0.2)

    watcher = asyncio.create_task(watch_disconnect())
    try:
        return await anyio.to_thread.run_sync(lambda: fn(qid))
    finally:
        done.set()
        watcher.cancel()
        try:
            await watcher
        except BaseException:
            pass


@router.post("/search")
async def search_events(
    body: EventSearchRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    service = EventQueryService(storage)
    return await _run_cancellable(request, storage, lambda qid: service.search_events(operator, body, query_id=qid))


@router.post("/histogram")
async def events_histogram(
    body: EventAggregateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    service = EventQueryService(storage)
    return await _run_cancellable(request, storage, lambda qid: service.get_histogram(operator, body, query_id=qid))


@router.post("/facets")
async def events_facets(
    body: EventAggregateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    service = EventQueryService(storage)
    return await _run_cancellable(request, storage, lambda qid: service.get_facets(operator, body, query_id=qid))


@router.get("/watermark")
async def events_watermark(
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    return await anyio.to_thread.run_sync(lambda: read_tenant_watermark(storage, operator.tenant_id))


@router.get("/tail")
async def events_tail(
    request: Request,
    after_seq: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=TAIL_MAX_LIMIT),
    event_types: list[str] = Query(default_factory=list, max_length=32),
    endpoint_ids: list[str] = Query(default_factory=list, max_length=100),
    statuses: list[str] = Query(default_factory=list, max_length=16),
    severity_min: int = Query(0, ge=0, le=100),
    user_name: str | None = Query(None, max_length=128),
    hostname: str | None = Query(None, max_length=128),
    process_name: str | None = Query(None, max_length=128),
    search: str = Query("", max_length=256),
    search_scope: Literal["metadata", "payload"] = "metadata",
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Rows committed after ``after_seq`` (ingest order), with the same filters as /search minus the time range."""
    try:
        req = EventSearchRequest(
            filters={
                "event_types": event_types,
                "endpoint_ids": endpoint_ids,
                "statuses": statuses,
                "severity_min": severity_min,
                "user_name": user_name,
                "hostname": hostname,
                "process_name": process_name,
            },
            search=search,
            search_scope=search_scope,
        )
    except PydanticValidationError as exc:
        raise ValidationError(str(exc), status_code=422) from exc
    service = EventQueryService(storage)
    return await _run_cancellable(
        request, storage, lambda qid: service.tail_events(operator, req, after_seq=after_seq, limit=limit, query_id=qid)
    )


@router.get("/{event_id}")
async def get_event_detail(
    event_id: str,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    service = EventQueryService(storage)
    return await anyio.to_thread.run_sync(lambda: service.get_event_detail(operator, event_id))
