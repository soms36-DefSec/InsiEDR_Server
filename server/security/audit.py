"""Structured security and data-access audit logging for SOC actions."""
from __future__ import annotations

import json
import logging
from contextlib import closing
from typing import Any, Iterable

logger = logging.getLogger("insiedr.security.audit")


def record_audit_event(
    storage: Any,
    *,
    tenant_id: str,
    actor: str,
    roles: Iterable[str] = (),
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    outcome: str = "allowed",
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Emit structured audit telemetry and persist to PostgreSQL when available."""
    role_list = sorted({str(r) for r in roles if r})
    payload = {
        "tenant_id": tenant_id,
        "actor": actor,
        "roles": role_list,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "ip_address": ip_address,
        "details": details or {},
    }
    log_level = logging.WARNING if outcome != "allowed" else logging.INFO
    logger.log(log_level, "SOC_AUDIT %s", json.dumps(payload, default=str, separators=(",", ":")))

    if storage is None or not callable(getattr(storage, "connection", None)):
        return

    pg = getattr(storage, "pg", storage)
    if not callable(getattr(pg, "connection", None)):
        return

    try:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                INSERT INTO soc_audit_log (
                    tenant_id, actor, roles_json, action, resource_type,
                    resource_id, outcome, ip_address, details_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant_id,
                    actor,
                    json.dumps(role_list),
                    action,
                    resource_type,
                    resource_id,
                    outcome,
                    ip_address,
                    json.dumps(details or {}, default=str),
                ),
            )
            conn.commit()
    except Exception:
        # Never crash primary operations or mocked tests if soc_audit_log isn't migrated.
        pass
