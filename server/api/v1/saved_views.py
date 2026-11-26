"""/api/v1/saved-views analyst workspace persistence in PostgreSQL."""
from __future__ import annotations

import json
import uuid
from contextlib import closing
from typing import Any

import anyio
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from server.api.deps import OperatorPrincipal, extract_client_ip, get_storage, require_operator
from server.api.errors import NotFoundError, ServiceUnavailableError, ValidationError
from server.security.audit import record_audit_event
from server.security.tenant_scope import reject_supplied_tenant

router = APIRouter(prefix="/api/v1/saved-views", tags=["SOC Saved Views v1"])


class SavedViewCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    view_id: str | None = Field(default=None, max_length=64)
    tenant_id: str | None = Field(default=None, max_length=64)
    view_name: str = Field(..., min_length=1, max_length=128)
    filters: dict[str, Any] = Field(default_factory=dict)
    columns: list[Any] = Field(default_factory=list)
    sort_config: dict[str, Any] = Field(default_factory=dict)
    time_config: dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = False


def _parse_json(val: Any, default: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str) and val.strip():
        try:
            return json.loads(val)
        except Exception:
            return default
    return default


@router.get("")
async def list_saved_views(
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("saved_views:read")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    pg = getattr(storage, "pg", storage)
    if pg is None or not callable(getattr(pg, "connection", None)):
        return {"items": []}

    def _load() -> list[dict[str, Any]]:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                SELECT view_id, tenant_id, analyst_id, view_name, filters, columns,
                       sort_config, time_config, is_shared, created_at, updated_at
                FROM soc_saved_views
                WHERE tenant_id = %s AND (analyst_id = %s OR is_shared = TRUE OR is_shared = 1)
                ORDER BY updated_at DESC
                LIMIT 100
                """,
                (operator.tenant_id, operator.analyst_id),
            )
            items = []
            for row in cur.fetchall():
                items.append(
                    {
                        "view_id": str(row[0]),
                        "tenant_id": str(row[1]),
                        "analyst_id": str(row[2]),
                        "view_name": str(row[3]),
                        "filters": _parse_json(row[4], {}),
                        "columns": _parse_json(row[5], []),
                        "sort_config": _parse_json(row[6], {}),
                        "time_config": _parse_json(row[7], {}),
                        "is_shared": bool(row[8]),
                        "created_at": str(row[9]) if row[9] else None,
                        "updated_at": str(row[10]) if row[10] else None,
                    }
                )
            return items

    items = await anyio.to_thread.run_sync(_load)
    return {"items": items}


@router.post("")
async def upsert_saved_view(
    body: SavedViewCreateRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("saved_views:write")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    reject_supplied_tenant(body.tenant_id, operator.tenant_id)

    pg = getattr(storage, "pg", storage)
    if pg is None or not callable(getattr(pg, "connection", None)):
        raise ServiceUnavailableError("PostgreSQL storage is unavailable", status_code=503)

    if body.view_id:
        try:
            view_id = str(uuid.UUID(body.view_id)).lower()
        except ValueError as exc:
            raise ValidationError("Invalid view_id UUID", status_code=422) from exc
    else:
        view_id = str(uuid.uuid4())

    def _save() -> dict[str, Any]:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                INSERT INTO soc_saved_views (
                    view_id, tenant_id, analyst_id, view_name, filters,
                    columns, sort_config, time_config, is_shared, created_at, updated_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
                )
                ON CONFLICT (view_id) DO UPDATE SET
                    view_name = EXCLUDED.view_name,
                    filters = EXCLUDED.filters,
                    columns = EXCLUDED.columns,
                    sort_config = EXCLUDED.sort_config,
                    time_config = EXCLUDED.time_config,
                    is_shared = EXCLUDED.is_shared,
                    updated_at = CURRENT_TIMESTAMP
                WHERE soc_saved_views.tenant_id = EXCLUDED.tenant_id
                  AND soc_saved_views.analyst_id = EXCLUDED.analyst_id
                """,
                (
                    view_id,
                    operator.tenant_id,
                    operator.analyst_id,
                    body.view_name.strip(),
                    json.dumps(body.filters),
                    json.dumps(body.columns),
                    json.dumps(body.sort_config),
                    json.dumps(body.time_config),
                    1 if getattr(pg, "_is_sqlite", False) else body.is_shared,
                ),
            )
            conn.commit()
        return {
            "view_id": view_id,
            "tenant_id": operator.tenant_id,
            "analyst_id": operator.analyst_id,
            "view_name": body.view_name.strip(),
            "filters": body.filters,
            "columns": body.columns,
            "sort_config": body.sort_config,
            "time_config": body.time_config,
            "is_shared": body.is_shared,
        }

    saved = await anyio.to_thread.run_sync(_save)
    record_audit_event(
        storage,
        tenant_id=operator.tenant_id,
        actor=operator.actor,
        roles=operator.roles,
        action="saved_view.save",
        resource_type="saved_view",
        resource_id=view_id,
        outcome="allowed",
        ip_address=extract_client_ip(request),
    )
    return saved


@router.delete("/{view_id}")
async def delete_saved_view(
    view_id: str,
    request: Request,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("saved_views:write")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)
    pg = getattr(storage, "pg", storage)
    if pg is None or not callable(getattr(pg, "connection", None)):
        raise ServiceUnavailableError("PostgreSQL storage is unavailable", status_code=503)

    def _delete() -> int:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                "DELETE FROM soc_saved_views WHERE view_id = %s AND tenant_id = %s AND analyst_id = %s",
                (view_id, operator.tenant_id, operator.analyst_id),
            )
            count = cur.rowcount
            conn.commit()
            return count

    deleted = await anyio.to_thread.run_sync(_delete)
    if not deleted:
        raise NotFoundError(f"Saved view '{view_id}' not found", status_code=404)

    record_audit_event(
        storage,
        tenant_id=operator.tenant_id,
        actor=operator.actor,
        roles=operator.roles,
        action="saved_view.delete",
        resource_type="saved_view",
        resource_id=view_id,
        outcome="allowed",
        ip_address=extract_client_ip(request),
    )
    return {"deleted": True, "view_id": view_id}
