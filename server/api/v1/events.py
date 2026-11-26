"""/api/v1/events endpoints: cursor-paginated search, detail, histogram, facets, and watermark."""
from __future__ import annotations

import asyncio
import uuid

import anyio
from fastapi import APIRouter, Depends, Request

from server.api.deps import OperatorPrincipal, get_storage, require_operator
from server.services.event_query_service import EventQueryService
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
        return await anyio.to_thread.run_sync(fn)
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
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    service = EventQueryService(storage)
    return await _run_cancellable(request, storage, lambda: service.search_events(operator, body))


@router.post("/histogram")
async def events_histogram(
    body: EventAggregateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    service = EventQueryService(storage)
    return await _run_cancellable(request, storage, lambda: service.get_histogram(operator, body))


@router.post("/facets")
async def events_facets(
    body: EventAggregateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    service = EventQueryService(storage)
    return await _run_cancellable(request, storage, lambda: service.get_facets(operator, body))


@router.get("/watermark")
async def events_watermark(
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    return await anyio.to_thread.run_sync(lambda: read_tenant_watermark(storage, operator.tenant_id))


@router.get("/{event_id}")
async def get_event_detail(
    event_id: str,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("events:read")),
):
    service = EventQueryService(storage)
    return await anyio.to_thread.run_sync(lambda: service.get_event_detail(operator, event_id))
