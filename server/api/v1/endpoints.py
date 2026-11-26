"""/api/v1/endpoints inventory and endpoint investigation timeline routes."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import anyio
from fastapi import APIRouter, Depends, Query

from server.api.deps import OperatorPrincipal, get_storage, require_operator
from server.api.errors import NotFoundError, ServiceUnavailableError
from server.config import config
from server.risk.presentation import annotate_risk_event
from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id
from server.services.event_query_service import EventQueryService
from server.services.filter_compiler import EventSearchRequest

router = APIRouter(prefix="/api/v1/endpoints", tags=["SOC Endpoints v1"])


def _filter_tenant_agents(agents: list[dict[str, Any]], tenant_id: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for agent in agents:
        raw_tid = agent.get("tenant_id")
        if raw_tid is None or not str(raw_tid).strip():
            # Respect configured agent_tenants mapping when DB row lacks tenant_id.
            aid = str(agent.get("agent_id") or "")
            resolved = config.agent_tenants.get(aid, DEFAULT_TENANT_ID)
        else:
            resolved = normalize_tenant_id(str(raw_tid))
        if resolved == tenant_id:
            result.append(agent)
    return result


@router.get("")
async def list_endpoints(
    limit: int = Query(500, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("endpoints:read")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    def _load() -> dict[str, Any]:
        threshold = getattr(config, "agent_online_threshold_seconds", 300)
        pc_status = (
            storage.get_pc_status(seconds_since_online=threshold)
            if hasattr(storage, "get_pc_status")
            else {"total_pcs": 0, "online_pcs": 0, "offline_pcs": 0, "endpoints": []}
        )
        raw_agents = storage.list_agents(limit=limit, offset=offset) if hasattr(storage, "list_agents") else []
        agents = _filter_tenant_agents(list(raw_agents or []), operator.tenant_id)

        agent_ids = [str(a.get("agent_id")) for a in agents if a.get("agent_id")]
        risk_events: list[dict[str, Any]] = []
        if agent_ids and hasattr(storage, "get_latest_risk_events_for_agents"):
            try:
                res = storage.get_latest_risk_events_for_agents(agent_ids)
                if isinstance(res, list):
                    risk_events = res
            except Exception:
                risk_events = []
        elif hasattr(storage, "list_risk_events"):
            try:
                res = storage.list_risk_events(limit=500, offset=0)
                if isinstance(res, list):
                    risk_events = [r for r in res if isinstance(r, dict) and str(r.get("agent_id") or "") in set(agent_ids)]
            except Exception:
                risk_events = []

        risk_by_agent: dict[str, dict[str, Any]] = {}
        for ev in risk_events:
            annotate_risk_event(ev)
            aid = str(ev.get("agent_id") or "")
            if aid and aid not in risk_by_agent:
                risk_by_agent[aid] = ev

        now = datetime.now(timezone.utc)
        test_ids = config.test_agent_ids
        items: list[dict[str, Any]] = []
        online_count = 0
        for agent in agents:
            aid = str(agent.get("agent_id") or "")
            if aid in test_ids:
                continue
            last_seen = agent.get("last_seen_at")
            is_online = False
            if last_seen:
                try:
                    dt = (
                        last_seen
                        if isinstance(last_seen, datetime)
                        else datetime.fromisoformat(str(last_seen).replace("Z", "+00:00"))
                    )
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    is_online = (now - dt).total_seconds() <= threshold
                except Exception:
                    is_online = str(agent.get("status") or "").lower() == "active"
            elif str(agent.get("status") or "").lower() == "active":
                is_online = True

            if is_online:
                online_count += 1

            risk = risk_by_agent.get(aid, {})
            items.append(
                {
                    "endpoint_id": aid,
                    "agent_id": aid,
                    "hostname": str(agent.get("hostname") or aid),
                    "user_name": str(agent.get("username_last_seen") or ""),
                    "status": "online" if is_online else "offline",
                    "raw_status": str(agent.get("status") or "unknown"),
                    "os_version": str(agent.get("os_version") or agent.get("os_system") or ""),
                    "last_seen_at": str(last_seen or ""),
                    "risk_score": float(risk.get("active_risk_score") or risk.get("risk_score") or 0.0),
                    "risk_level": str(risk.get("active_risk_level") or risk.get("risk_level") or "LOW"),
                    "risk_summary": str(risk.get("summary") or ""),
                }
            )

        total_count = len(items)
        if not items and isinstance(pc_status, dict) and operator.tenant_id == DEFAULT_TENANT_ID:
            for ep in pc_status.get("endpoints") or []:
                st = str(ep.get("status") or "offline")
                if st == "online":
                    online_count += 1
                items.append(
                    {
                        "endpoint_id": str(ep.get("hostname") or ""),
                        "agent_id": str(ep.get("hostname") or ""),
                        "hostname": str(ep.get("hostname") or ""),
                        "user_name": "",
                        "status": st,
                        "raw_status": st,
                        "os_version": "",
                        "last_seen_at": str(ep.get("last_seen_at") or ""),
                        "risk_score": 0.0,
                        "risk_level": "LOW",
                        "risk_summary": "",
                    }
                )
            total_count = len(items)

        return {
            "items": items,
            "summary": {
                "total": total_count,
                "online": online_count,
                "offline": max(0, total_count - online_count),
            },
        }

    return await anyio.to_thread.run_sync(_load)


@router.get("/{endpoint_id}/timeline")
async def endpoint_timeline(
    endpoint_id: str,
    hours: int = Query(24, ge=1, le=24 * 30),
    limit: int = Query(100, ge=1, le=250),
    cursor: str | None = Query(None, max_length=1024),
    snapshot: str | None = Query(None, max_length=512),
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("endpoints:read")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    # Verify endpoint ownership in caller's tenant if agent registry exists
    if hasattr(storage, "get_agent"):
        agent = await anyio.to_thread.run_sync(lambda: storage.get_agent(endpoint_id))
        if agent is not None:
            raw_tid = agent.get("tenant_id")
            owner_tid = (
                normalize_tenant_id(str(raw_tid))
                if raw_tid
                else config.agent_tenants.get(str(agent.get("agent_id") or ""), DEFAULT_TENANT_ID)
            )
            if owner_tid != operator.tenant_id:
                raise NotFoundError(f"Endpoint '{endpoint_id}' not found", status_code=404)

    now = datetime.now(timezone.utc)
    req = EventSearchRequest(
        time_range={"start": now - timedelta(hours=hours), "end": now},
        filters={"endpoint_ids": [endpoint_id]},
        limit=limit,
        cursor=cursor,
        snapshot=snapshot,
    )
    service = EventQueryService(storage)
    res = await anyio.to_thread.run_sync(lambda: service.search_events(operator, req))
    return {"endpoint_id": endpoint_id, **res}


@router.get("/{endpoint_id}/sensor-health")
async def endpoint_sensor_health(
    endpoint_id: str,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("endpoints:read")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    if hasattr(storage, "get_agent"):
        agent = await anyio.to_thread.run_sync(lambda: storage.get_agent(endpoint_id))
        if agent is not None:
            raw_tid = agent.get("tenant_id")
            owner_tid = (
                normalize_tenant_id(str(raw_tid))
                if raw_tid
                else config.agent_tenants.get(str(agent.get("agent_id") or ""), DEFAULT_TENANT_ID)
            )
            if owner_tid != operator.tenant_id:
                raise NotFoundError(f"Endpoint '{endpoint_id}' not found", status_code=404)
    else:
        agent = None

    def _gather() -> dict[str, Any]:
        states = (
            list(storage.get_latest_collector_states(endpoint_id) or [])
            if hasattr(storage, "get_latest_collector_states")
            else []
        )
        sensor_metrics: dict[str, Any] = {}
        window_metrics: dict[str, Any] = {}
        collectors: list[dict[str, Any]] = []
        manifest_by_name: dict[str, dict[str, Any]] = {}

        for st in states:
            if not isinstance(st, dict):
                continue
            cname = str(st.get("collector") or "")
            payload = st.get("payload_json")
            if isinstance(payload, str):
                try:
                    import json as _json

                    payload = _json.loads(payload)
                except Exception:
                    payload = {}
            if not isinstance(payload, dict):
                payload = {}
            metrics = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else payload

            if cname == "sensor-health":
                sensor_metrics = dict(metrics)
                manifest_items = metrics.get("collector_capabilities") or metrics.get("collector_manifest") or []
                for m_item in manifest_items:
                    if isinstance(m_item, dict):
                        m_name = m_item.get("canonical_name") or m_item.get("collector")
                        if m_name:
                            manifest_by_name[str(m_name)] = m_item
            elif cname == "window-summary":
                window_metrics = dict(metrics)

        for st in states:
            if not isinstance(st, dict):
                continue
            cname = str(st.get("collector") or "")
            raw_status = str(st.get("status") or "unknown").lower()
            if raw_status == "unsupported":
                norm_status = "unavailable"
            elif raw_status in ("critical", "error", "failed"):
                norm_status = raw_status
            elif raw_status == "partial":
                norm_status = "partial"
            else:
                sq = st.get("source_quality") or {}
                norm_status = "partial" if isinstance(sq, dict) and sq.get("partial") else "healthy"

            m_decl = manifest_by_name.get(cname, {})
            collectors.append(
                {
                    "collector": cname,
                    "status": norm_status,
                    "raw_status": raw_status,
                    "last_observed_at": str(st.get("collector_collected_at") or ""),
                    "error_message": st.get("error_message"),
                    "capability": m_decl.get("capability"),
                    "input_mode": m_decl.get("input_mode"),
                }
            )

        return {
            "endpoint_id": endpoint_id,
            "hostname": str((agent or {}).get("hostname") or endpoint_id),
            "etw_active": bool(sensor_metrics.get("etw_active", False)),
            "dropped_events": int(sensor_metrics.get("total_dropped_events") or 0),
            "hub_lagged_events": int(sensor_metrics.get("hub_lagged_events") or 0),
            "ioa_lagged_events": int(sensor_metrics.get("ioa_lagged_events") or 0),
            "coverage_gap": bool(sensor_metrics.get("coverage_gap", False)),
            "last_gap_reason": sensor_metrics.get("last_gap_reason"),
            "last_etw_event_at": sensor_metrics.get("last_etw_event_at") or sensor_metrics.get("last_event_at"),
            "window_id": window_metrics.get("window_id"),
            "window_partial": bool(window_metrics.get("partial", False)),
            "window_gap_reasons": list(window_metrics.get("gap_reasons") or []),
            "collectors": collectors,
        }

    return await anyio.to_thread.run_sync(_gather)


def _ensure_case_audit_table(storage: Any) -> None:
    from contextlib import closing

    if not hasattr(storage, "connection"):
        return
    with storage.connection() as conn:
        with closing(conn.cursor()) as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS case_evidence_audit (
                    audit_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    operator_id TEXT NOT NULL,
                    evidence_type TEXT NOT NULL,
                    target_path TEXT,
                    task_id TEXT NOT NULL,
                    requested_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL
                )
                """
            )
            conn.commit()


@router.post("/{endpoint_id}/case-evidence")
async def request_case_evidence(
    endpoint_id: str,
    body: dict[str, Any],
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("endpoints:read")),
):
    from server.api.errors import ForbiddenError, ValidationError
    import json as _json
    import uuid as _uuid

    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    if not any(r in ("admin", "senior_analyst", "soc_analyst") for r in operator.roles):
        raise ForbiddenError("Insufficient role to initiate case-bound evidence retrieval", status_code=403)

    case_id = str(body.get("case_id") or "").strip()
    evidence_type = str(body.get("evidence_type") or "diagnostics").strip()
    target_path = body.get("target_path")
    ttl_minutes = int(body.get("ttl_minutes") or 60)
    if not case_id:
        raise ValidationError("case_id is required for case-bound retrieval", status_code=422)
    if ttl_minutes < 5 or ttl_minutes > 1440:
        raise ValidationError("ttl_minutes must be bounded between 5 and 1440", status_code=422)
    if evidence_type not in ("diagnostics", "file_metadata_hash", "process_tree"):
        raise ValidationError(f"Unsupported evidence_type '{evidence_type}'", status_code=422)
    if evidence_type == "file_metadata_hash" and not str(target_path or "").strip():
        raise ValidationError("target_path is required for file_metadata_hash retrieval", status_code=422)

    agent = None
    if hasattr(storage, "get_agent"):
        agent = await anyio.to_thread.run_sync(lambda: storage.get_agent(endpoint_id))
    elif hasattr(storage, "connection"):
        def _lookup_direct():
            from contextlib import closing
            with storage.connection() as conn, closing(conn.cursor()) as cur:
                cur.execute("SELECT agent_id, tenant_id FROM agents WHERE agent_id = %s", (endpoint_id,))
                row = cur.fetchone()
                if not row:
                    return None
                return {"agent_id": row[0], "tenant_id": row[1]}
        agent = await anyio.to_thread.run_sync(_lookup_direct)

    if agent is None:
        raise NotFoundError(f"Endpoint '{endpoint_id}' not found", status_code=404)

    raw_tid = agent.get("tenant_id")
    owner_tid = (
        normalize_tenant_id(str(raw_tid))
        if raw_tid
        else config.agent_tenants.get(str(agent.get("agent_id") or endpoint_id), DEFAULT_TENANT_ID)
    )
    if owner_tid != operator.tenant_id:
        raise NotFoundError(f"Endpoint '{endpoint_id}' not found", status_code=404)

    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(minutes=ttl_minutes)).isoformat()
    requested_at = now.isoformat()
    params = {
        "case_id": case_id,
        "operator_id": operator.actor,
        "evidence_type": evidence_type,
        "expires_at": expires_at,
    }
    if target_path:
        params["target_path"] = str(target_path)

    task_id = str(_uuid.uuid4())
    audit_id = str(_uuid.uuid4())
    actor_role = next(iter(operator.roles), "analyst")
    signature = None
    try:
        from shared.crypto_utils import sign_hmac_sha256

        secret_key = config.load_aes_key()
        payload = f"{task_id}:retrieve_case_evidence:{_json.dumps(params, separators=(',', ':'))}".encode("utf-8")
        signature = sign_hmac_sha256(secret_key, payload)
    except Exception:
        signature = None

    def _dispatch_atomic() -> dict[str, Any]:
        try:
            storage.create_case_evidence_request(
                audit_id=audit_id,
                task_id=task_id,
                tenant_id=operator.tenant_id,
                endpoint_id=endpoint_id,
                case_id=case_id,
                operator_id=operator.actor,
                actor_role=actor_role,
                evidence_type=evidence_type,
                target_path=str(target_path) if target_path else None,
                params=params,
                signature=signature,
                requested_at=requested_at,
                expires_at=expires_at,
            )
        except LookupError as exc:
            raise NotFoundError(str(exc), status_code=404) from exc
        return {
            "ok": True,
            "audit_id": audit_id,
            "endpoint_id": endpoint_id,
            "case_id": case_id,
            "operator_id": operator.actor,
            "evidence_type": evidence_type,
            "task_id": task_id,
            "requested_at": requested_at,
            "expires_at": expires_at,
            "status": "queued",
        }

    if not hasattr(storage, "create_case_evidence_request"):
        raise ServiceUnavailableError("Atomic case-evidence persistence unavailable on storage backend", status_code=503)

    return await anyio.to_thread.run_sync(_dispatch_atomic)


@router.get("/{endpoint_id}/case-evidence/audit")
async def list_case_evidence_audit(
    endpoint_id: str,
    storage=Depends(get_storage),
    operator: OperatorPrincipal = Depends(require_operator("endpoints:read")),
):
    if storage is None:
        raise ServiceUnavailableError("Storage is unavailable", status_code=503)

    agent = await anyio.to_thread.run_sync(lambda: storage.get_agent(endpoint_id)) if hasattr(storage, "get_agent") else None
    if agent is None:
        raise NotFoundError(f"Endpoint '{endpoint_id}' not found", status_code=404)
    raw_tid = agent.get("tenant_id")
    owner_tid = (
        normalize_tenant_id(str(raw_tid))
        if raw_tid
        else config.agent_tenants.get(str(agent.get("agent_id") or endpoint_id), DEFAULT_TENANT_ID)
    )
    if owner_tid != operator.tenant_id:
        raise NotFoundError(f"Endpoint '{endpoint_id}' not found", status_code=404)

    def _query() -> dict[str, Any]:
        from contextlib import closing

        if not hasattr(storage, "connection"):
            return {"endpoint_id": endpoint_id, "items": []}
        _ensure_case_audit_table(storage)
        with storage.connection() as conn:
            with closing(conn.cursor()) as cur:
                cur.execute(
                    """
                    SELECT audit_id, tenant_id, endpoint_id, case_id, operator_id,
                           evidence_type, target_path, task_id, requested_at, expires_at, status
                    FROM case_evidence_audit
                    WHERE endpoint_id = %s AND tenant_id = %s
                    ORDER BY requested_at DESC
                    LIMIT 100
                    """,
                    (endpoint_id, operator.tenant_id),
                )
                cols = [c[0] for c in cur.description or []]
                rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        return {"endpoint_id": endpoint_id, "items": rows}

    return await anyio.to_thread.run_sync(_query)
