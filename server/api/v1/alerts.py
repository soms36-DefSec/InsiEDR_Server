"""/api/v1/alerts detection queue and triage workflow routes."""
from __future__ import annotations

from contextlib import closing
from typing import Any, Literal

import anyio
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from server.api.deps import DashboardPrincipal, extract_client_ip, get_storage, dashboard_principal
from server.api.errors import NotFoundError, ServiceUnavailableError
from server.config import config
from server.risk.presentation import annotate_risk_event
from server.security.audit import record_audit_event
from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id
from server.services.notification_service import notification_service

router = APIRouter(prefix="/api/v1/alerts", tags=["SOC Alerts v1"])


class AlertPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "triaged", "investigating", "resolved", "false_positive", "suppressed"]
    assignee: str | None = Field(default=None, max_length=128)
    note: str | None = Field(default=None, max_length=2000)


def _triage_map(pg: Any, tenant_id: str) -> dict[str, dict[str, Any]]:
    if pg is None or not callable(getattr(pg, "connection", None)):
        return {}
    try:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                "SELECT alert_id, status, assignee, note, updated_by, updated_at "
                "FROM soc_alert_triage WHERE tenant_id = %s",
                (tenant_id,),
            )
            return {
                str(r[0]): {
                    "triage_status": str(r[1]),
                    "assignee": r[2],
                    "note": r[3],
                    "updated_by": r[4],
                    "updated_at": str(r[5]) if r[5] else None,
                }
                for r in cur.fetchall()
            }
    except Exception:
        return {}


@router.get("")
async def list_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    def _load() -> dict[str, Any]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "open": 0}
        if not config.enable_detection_pipeline:
            return {"items": [], "counts": counts}

        raw_events = (
            list(storage.list_risk_events(limit=limit, offset=offset) or [])
            if hasattr(storage, "list_risk_events")
            else []
        )
        pg = getattr(storage, "pg", storage)
        triage = _triage_map(pg, operator.tenant_id)
        test_ids = config.test_agent_ids

        items: list[dict[str, Any]] = []
        for ev in raw_events:
            aid = str(ev.get("agent_id") or "")
            if aid in test_ids:
                continue
            ev_tid = ev.get("tenant_id")
            owner_tid = (
                normalize_tenant_id(str(ev_tid))
                if ev_tid
                else config.agent_tenants.get(aid, DEFAULT_TENANT_ID)
            )
            if owner_tid != operator.tenant_id:
                continue

            annotate_risk_event(ev)
            alert_id = str(ev.get("id") or ev.get("payload_id") or "")
            tinfo = triage.get(alert_id, {})
            triage_status = tinfo.get("triage_status", "open")
            lvl = str(ev.get("active_risk_level") or ev.get("risk_level") or "LOW").upper()

            if severity and lvl.lower() != severity.strip().lower():
                continue
            if status and triage_status.lower() != status.strip().lower():
                continue

            counts[lvl.lower()] = counts.get(lvl.lower(), 0) + 1
            if triage_status in ("open", "triaged", "investigating"):
                counts["open"] += 1

            items.append(
                {
                    "alert_id": alert_id,
                    "payload_id": str(ev.get("payload_id") or ""),
                    "endpoint_id": aid,
                    "hostname": str(ev.get("hostname") or aid),
                    "user_name": str(ev.get("username") or ""),
                    "severity": lvl,
                    "risk_score": float(ev.get("active_risk_score") or ev.get("risk_score") or 0.0),
                    "summary": str(ev.get("summary") or ""),
                    "status": triage_status,
                    "assignee": tinfo.get("assignee"),
                    "note": tinfo.get("note"),
                    "updated_by": tinfo.get("updated_by"),
                    "created_at": str(ev.get("created_at") or ""),
                }
            )
        return {"items": items, "counts": counts}

    return await anyio.to_thread.run_sync(_load)


@router.patch("/{alert_id}")
async def update_alert(
    alert_id: str,
    body: AlertPatchRequest,
    request: Request,
    storage=Depends(get_storage),
    operator: DashboardPrincipal = Depends(dashboard_principal),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    pg = getattr(storage, "pg", storage)
    if pg is None or not callable(getattr(pg, "connection", None)):
        raise ServiceUnavailableError("Operational PostgreSQL storage unavailable", status_code=503)

    def _update() -> bool:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            # Verify cross-tenant ownership if alert exists in risk_events with numeric id
            if alert_id.isdigit():
                try:
                    cur.execute("SELECT agent_id, tenant_id FROM risk_events WHERE id = %s", (int(alert_id),))
                    row = cur.fetchone()
                    if row:
                        raw_tid = row[1] if len(row) > 1 else None
                        owner_tid = (
                            normalize_tenant_id(str(raw_tid))
                            if raw_tid
                            else config.agent_tenants.get(str(row[0] or ""), DEFAULT_TENANT_ID)
                        )
                        if owner_tid != operator.tenant_id:
                            return False
                except Exception:
                    conn.rollback()
                    try:
                        cur.execute("SELECT agent_id FROM risk_events WHERE id = %s", (int(alert_id),))
                        row = cur.fetchone()
                        if row:
                            owner_tid = config.agent_tenants.get(str(row[0] or ""), DEFAULT_TENANT_ID)
                            if owner_tid != operator.tenant_id:
                                return False
                    except Exception:
                        conn.rollback()

            cur.execute(
                """
                INSERT INTO soc_alert_triage (alert_id, tenant_id, status, assignee, note, updated_by, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (tenant_id, alert_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    assignee = COALESCE(EXCLUDED.assignee, soc_alert_triage.assignee),
                    note = COALESCE(EXCLUDED.note, soc_alert_triage.note),
                    updated_by = EXCLUDED.updated_by,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (alert_id, operator.tenant_id, body.status, body.assignee, body.note, operator.actor),
            )
            conn.commit()
            return True

    ok = await anyio.to_thread.run_sync(_update)
    if not ok:
        raise NotFoundError(f"Alert '{alert_id}' not found", status_code=404)

    record_audit_event(
        storage,
        tenant_id=operator.tenant_id,
        actor=operator.actor,
        action="alert.update",
        resource_type="alert",
        resource_id=alert_id,
        outcome="allowed",
        ip_address=extract_client_ip(request),
        details={"status": body.status},
    )
    notification_service.publish_notification(
        "alert.updated",
        tenant_id=operator.tenant_id,
        payload={"alert_id": alert_id, "status": body.status, "updated_by": operator.actor},
    )
    return {"alert_id": alert_id, "status": body.status, "assignee": body.assignee, "note": body.note}
