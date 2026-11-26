from __future__ import annotations

import anyio
import inspect
from typing import Literal
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from server.config import config
from server.api.ingest import process_encrypted_request, IngestError
from server.api.deps import get_storage, require_operator, OperatorPrincipal

router = APIRouter(prefix="/api", tags=["Telemetry & Ingestion"])
bp = router  # Backward compatibility alias
metrics_router = APIRouter()


@metrics_router.get("/internal/metrics", include_in_schema=False, response_class=PlainTextResponse)
async def ingest_metrics(request: Request) -> PlainTextResponse:
    from server.monitoring.ingestion_metrics import ingestion_metrics
    in_flight = getattr(request.app.state, "ingest_in_flight", 0)
    return PlainTextResponse(
        ingestion_metrics.render_prometheus(in_flight=in_flight),
        media_type="text/plain; version=0.0.4",
    )


@router.get("/collector-states/{agent_id}")
@router.get("/v1/collector-states/{agent_id}")
async def get_collector_states(
    agent_id: str,
    stale_after_seconds: int = Query(600, ge=1),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("operator:read")),
):
    """Current observations across sparse payloads, with explicit freshness.

    An omitted collector keeps its last observation; it is never synthesized as
    zero. Timestamps describe collection time, and failures remain visible.
    """
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured", "states": []}, status_code=503)
    if hasattr(storage, "get_agent"):
        agent = await anyio.to_thread.run_sync(lambda: storage.get_agent(agent_id))
        if isinstance(agent, dict):
            from server.security.tenant_scope import assert_tenant_access, DEFAULT_TENANT_ID, normalize_tenant_id
            raw_tid = agent.get("tenant_id")
            owner_tid = (
                normalize_tenant_id(raw_tid)
                if isinstance(raw_tid, str) and raw_tid.strip()
                else config.agent_tenants.get(agent_id, DEFAULT_TENANT_ID)
            )
            assert_tenant_access(operator.tenant_id, owner_tid)
    states = await anyio.to_thread.run_sync(
        lambda: storage.get_latest_collector_states(agent_id)
    ) if hasattr(storage, "get_latest_collector_states") else []
    now = datetime.now(timezone.utc)
    for state in states:
        observed = state.get("collector_collected_at")
        try:
            if isinstance(observed, str):
                observed = datetime.fromisoformat(observed.replace("Z", "+00:00"))
            if observed.tzinfo is None:
                observed = observed.replace(tzinfo=timezone.utc)
            age = max(0.0, (now - observed).total_seconds())
        except (AttributeError, TypeError, ValueError):
            age = None
        state["age_seconds"] = age
        state["stale"] = age is None or age > stale_after_seconds
    return {"ok": True, "agent_id": agent_id, "states": states,
            "as_of": now, "stale_after_seconds": stale_after_seconds}


@router.post("/logs")
@router.post("/v1/logs")
async def post_logs(request: Request):
    state = request.app.state
    state.ingest_in_flight = getattr(state, "ingest_in_flight", 0) + 1
    try:
        status_code, body = await process_encrypted_request(request)
        return JSONResponse(content=body, status_code=status_code)
    except IngestError as exc:
        return JSONResponse(content={"ok": False, "error": str(exc)}, status_code=exc.status_code,
                            headers={"Retry-After": "5"} if exc.status_code == 503 else None)
    finally:
        state.ingest_in_flight -= 1

