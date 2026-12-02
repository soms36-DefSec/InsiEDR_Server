from __future__ import annotations

import logging

import anyio
from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse

from server.api.deps import DashboardPrincipal, get_storage, dashboard_principal
from server.config import config
from server.risk.presentation import annotate_risk_event
from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id

logger = logging.getLogger("insiedr.api.analysis")

# Every route in this module returns fleet or user telemetry. Keep authorization
# at the router boundary so new analysis endpoints inherit the same requirement.
router = APIRouter(
    prefix="/api",
    tags=["Threat Intelligence & Analysis"],
    dependencies=[Depends(dashboard_principal)],
)
bp = router  # Backward compatibility alias


def _belongs_to_tenant(record: dict, tenant_id: str) -> bool:
    aid = str(record.get("agent_id") or "")
    raw_tid = record.get("tenant_id")
    owner_tid = (
        normalize_tenant_id(str(raw_tid))
        if raw_tid
        else config.agent_tenants.get(aid, DEFAULT_TENANT_ID)
    )
    return owner_tid == tenant_id


@router.get("/user-risk-scores/{username}")
@router.get("/v1/user-risk-scores/{username}")
async def get_user_risk_scores(
    username: str,
    limit: int = Query(50, ge=1, le=500),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Returns historical risk scores for a user"""
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured"}, status_code=503)

    try:
        raw_scores = await anyio.to_thread.run_sync(
            lambda: storage.get_user_risk_scores(username, limit=limit)
        )
        risk_scores = []
        for rs in raw_scores:
            if isinstance(rs, dict) and not _belongs_to_tenant(rs, operator.tenant_id):
                continue
            _patch_risk_level(rs)
            risk_scores.append(rs)
        return {"ok": True, "username": username, "risk_scores": risk_scores}
    except Exception:
        logger.exception("Failed to read user risk scores")
        return JSONResponse({"ok": False, "error": "internal server error"}, status_code=500)


def _patch_risk_level(event: dict):
    annotate_risk_event(event)


@router.get("/risk-events")
@router.get("/v1/risk-events")
async def get_risk_events(
    limit: int = Query(500, ge=1, le=500),
    offset: int = Query(0, ge=0),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    """Returns paginated risk events for historical timeline views."""
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured"}, status_code=503)

    try:
        raw_events = await anyio.to_thread.run_sync(
            lambda: storage.list_risk_events(limit=limit, offset=offset)
        )
        risk_events = []
        for event in raw_events:
            if not _belongs_to_tenant(event, operator.tenant_id):
                continue
            _patch_risk_level(event)
            risk_events.append(event)
        return {"ok": True, "risk_events": risk_events}
    except Exception:
        logger.exception("Failed to read risk events")
        return JSONResponse({"ok": False, "error": "internal server error"}, status_code=500)



