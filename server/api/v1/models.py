"""/api/v1/models: read-only view of the model registry (Phase M2)."""
from __future__ import annotations

import anyio
from fastapi import APIRouter, Depends

from server.api.deps import OperatorPrincipal, get_storage, require_operator
from server.models.registry import get_active_model, list_registered

router = APIRouter(prefix="/api/v1/models", tags=["Model Registry v1"])


def _active_payload(storage) -> dict:
    active = get_active_model().to_dict()
    rows = list_registered(storage, limit=1) or []
    if rows and rows[0].get("is_active"):
        # PostgreSQL holds the durable run status (written by the runner process).
        active["last_run_at"] = rows[0].get("last_run_at") or active["last_run_at"]
        active["last_run_status"] = rows[0].get("last_run_status") or active["last_run_status"]
    return active


@router.get("")
async def list_models(
    storage=Depends(get_storage),
    _operator: OperatorPrincipal = Depends(require_operator("operator:read")),
):
    def _gather() -> dict:
        rows = list_registered(storage)
        if rows is None:  # no PostgreSQL (tests, SQLite demo): show the in-memory discovery
            active = get_active_model().to_dict()
            rows = [{key: active.get(key) for key in (
                "model_dir", "name", "version", "contract_version", "manifest_hash", "status",
                "error", "package_verified", "discovered_at", "last_run_at", "last_run_status")}
                | {"is_active": True}]
        return {"ok": True, "count": len(rows), "models": rows}
    return await anyio.to_thread.run_sync(_gather)


@router.get("/active")
async def active_model(
    storage=Depends(get_storage),
    _operator: OperatorPrincipal = Depends(require_operator("operator:read")),
):
    model = await anyio.to_thread.run_sync(_active_payload, storage)
    return {"ok": True, "model": model}
