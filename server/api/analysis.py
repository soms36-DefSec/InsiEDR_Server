from __future__ import annotations

import logging

import anyio
from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse

from server.api.deps import OperatorPrincipal, get_storage, require_operator
from server.config import config
from server.risk.presentation import annotate_risk_event
from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id

logger = logging.getLogger("insiedr.api.analysis")

# Every route in this module returns fleet or user telemetry. Keep authorization
# at the router boundary so new analysis endpoints inherit the same requirement.
router = APIRouter(
    prefix="/api",
    tags=["Threat Intelligence & Analysis"],
    dependencies=[Depends(require_operator("operator:read"))],
)
bp = router  # Backward compatibility alias


@router.get("/user-collectors/{username}")
@router.get("/v1/user-collectors/{username}")
async def get_user_collectors(username: str, storage=Depends(get_storage)):
    """Returns all collectors and their latest data for a user"""
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured"}, status_code=503)

    try:
        collectors = await anyio.to_thread.run_sync(
            lambda: storage.get_user_collectors(username)
        )
        return {"ok": True, "username": username, "collectors": collectors}
    except Exception:
        logger.exception("Failed to read user collector data")
        return JSONResponse({"ok": False, "error": "internal server error"}, status_code=500)


@router.get("/user-risk-scores/{username}")
@router.get("/v1/user-risk-scores/{username}")
async def get_user_risk_scores(
    username: str,
    limit: int = Query(50, ge=1, le=500),
    storage=Depends(get_storage),
):
    """Returns historical risk scores for a user"""
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured"}, status_code=503)

    try:
        risk_scores = await anyio.to_thread.run_sync(
            lambda: storage.get_user_risk_scores(username, limit=limit)
        )
        for rs in risk_scores:
            _patch_risk_level(rs)
        return {"ok": True, "username": username, "risk_scores": risk_scores}
    except Exception:
        logger.exception("Failed to read user risk scores")
        return JSONResponse({"ok": False, "error": "internal server error"}, status_code=500)


@router.get("/user-predictions/{username}")
@router.get("/v1/user-predictions/{username}")
async def get_user_predictions(username: str, storage=Depends(get_storage)):
    """Returns latest model predictions for a user, enriched for UI consumption"""
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured"}, status_code=503)

    try:
        raw_predictions = await anyio.to_thread.run_sync(
            lambda: storage.get_user_predictions(username)
        )
        if raw_predictions is None:
            return {"ok": True, "username": username, "predictions": None, "message": "No predictions available"}

        st = raw_predictions.get("short_term") or {}
        contrib = st.get("contributions") or {}

        scenario_name = contrib.get("predicted_scenario") or "normal"
        scenario_conf = float(contrib.get("scenario_confidence", st.get("confidence", 0.0)))
        rvfl_err = float(contrib.get("rvfl_error", 0.0))
        score = float(st.get("score", 0.0))

        # Determine behavioral risk level and recommended protocol
        if rvfl_err >= 0.08 or score >= 90.0:
            b_risk = "CRITICAL" if score >= 90.0 else "HIGH"
            action = "Isolate endpoint and revoke active sessions immediately."
        elif rvfl_err >= 0.03 or score >= 70.0:
            b_risk = "HIGH" if score >= 70.0 else "MEDIUM"
            action = "Escalate for analyst review; monitor telemetry closely."
        elif score >= 40.0:
            b_risk = "MEDIUM"
            action = "Minor baseline variance detected; standard monitoring."
        else:
            b_risk = "LOW"
            action = "Normal baseline behavior; no action required."

        predictions = {
            "behavioral_risk": b_risk,
            "rvfl_error": rvfl_err,
            "score": score,
            "confidence": scenario_conf,
            "predicted_scenario": {
                "scenario": scenario_name,
                "confidence": scenario_conf,
            },
            "recommended_action": action,
            "domain_scores": contrib.get("domain_scores", {}),
            "summary": st.get("summary", ""),
            "short_term": st,
            "long_term": raw_predictions.get("long_term"),
        }
        return {"ok": True, "username": username, "predictions": predictions}
    except Exception:
        logger.exception("Failed to read user predictions")
        return JSONResponse({"ok": False, "error": "internal server error"}, status_code=500)


@router.get("/user-analysis/{username}")
@router.get("/v1/user-analysis/{username}")
async def get_user_analysis(username: str, storage=Depends(get_storage)):
    """Combined endpoint: returns collectors, risk scores, and predictions for a user"""
    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured"}, status_code=503)

    try:
        def load_user_analysis():
            return (
                storage.get_user_collectors(username),
                storage.get_user_risk_scores(username, limit=50),
                storage.get_user_predictions(username),
            )

        collectors, risk_scores, predictions = await anyio.to_thread.run_sync(load_user_analysis)
        for rs in risk_scores:
            _patch_risk_level(rs)

        return {
            "ok": True,
            "username": username,
            "collectors": collectors,
            "risk_scores": risk_scores,
            "predictions": predictions,
        }
    except Exception:
        logger.exception("Failed to build user analysis")
        return JSONResponse({"ok": False, "error": "internal server error"}, status_code=500)


def _patch_risk_level(event: dict):
    annotate_risk_event(event)


@router.get("/risk-events")
@router.get("/v1/risk-events")
async def get_risk_events(
    limit: int = Query(500, ge=1, le=500),
    offset: int = Query(0, ge=0),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("alerts:read")),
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
            aid = str(event.get("agent_id") or "")
            raw_tid = event.get("tenant_id")
            owner_tid = (
                normalize_tenant_id(str(raw_tid))
                if raw_tid
                else config.agent_tenants.get(aid, DEFAULT_TENANT_ID)
            )
            if owner_tid != operator.tenant_id:
                continue
            _patch_risk_level(event)
            risk_events.append(event)
        return {"ok": True, "risk_events": risk_events}
    except Exception:
        logger.exception("Failed to read risk events")
        return JSONResponse({"ok": False, "error": "internal server error"}, status_code=500)



