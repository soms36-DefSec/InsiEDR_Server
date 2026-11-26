"""Browser session endpoints for the operator dashboard."""
from __future__ import annotations

import hmac
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from server.api.deps import extract_client_ip, get_storage, resolve_operator_token
from server.api.operator_sessions import COOKIE_NAME, SESSION_SECONDS, issue_session, resolve_session
from server.config import config
from server.security.audit import record_audit_event
from server.security.rbac import expand_permissions
from server.security.tenant_scope import deterministic_analyst_id

router = APIRouter(prefix="/api/auth", tags=["Operator Authentication"])


class OperatorLoginRequest(BaseModel):
    operator_key: str = Field(min_length=1, max_length=4096)


def _valid_operator_key(token: str) -> bool:
    roles = config.operator_roles
    if token in roles:
        return True
    return bool(config.operator_api_key and hmac.compare_digest(
        token.encode("utf-8"), config.operator_api_key.encode("utf-8")
    ))


def _principal_payload(token: str | None) -> dict:
    principal = resolve_operator_token(token)
    if principal:
        return {
            "actor": principal.actor,
            "analyst_id": principal.analyst_id,
            "tenant_id": principal.tenant_id,
            "roles": sorted(principal.roles),
            "permissions": principal.permissions,
        }
    actor = "operator:dashboard"
    return {
        "actor": actor,
        "analyst_id": deterministic_analyst_id(actor),
        "tenant_id": config.default_tenant_id,
        "roles": ["admin"],
        "permissions": sorted(expand_permissions(["admin"])),
    }


@router.get("/session")
def get_operator_session(request: Request):
    if not config.operator_auth_enforced:
        return {
            "authenticated": True,
            "auth_required": False,
            **_principal_payload(None),
        }
    session = resolve_session(request.cookies.get(COOKIE_NAME))
    if not session:
        return {"authenticated": False, "auth_required": True}
    token, expires_at = session
    return {
        "authenticated": True,
        "auth_required": True,
        "expires_at": expires_at,
        **_principal_payload(token),
    }


@router.post("/session")
def create_operator_session(body: OperatorLoginRequest, request: Request, response: Response):
    if not _valid_operator_key(body.operator_key):
        record_audit_event(
            get_storage(request),
            tenant_id=config.default_tenant_id,
            actor="anonymous",
            action="auth.login",
            resource_type="operator_session",
            outcome="denied",
            ip_address=extract_client_ip(request),
        )
        raise HTTPException(status_code=401, detail="Invalid operator credentials")
    session, expires_at = issue_session(body.operator_key)
    response.set_cookie(
        COOKIE_NAME,
        session,
        max_age=SESSION_SECONDS,
        httponly=True,
        secure=config.is_production,
        samesite="strict",
        path="/",
    )
    info = _principal_payload(body.operator_key)
    record_audit_event(
        get_storage(request),
        tenant_id=info["tenant_id"],
        actor=info["actor"],
        roles=info["roles"],
        action="auth.login",
        resource_type="operator_session",
        outcome="allowed",
        ip_address=extract_client_ip(request),
    )
    return {
        "authenticated": True,
        "auth_required": config.operator_auth_enforced,
        "expires_at": expires_at,
        **info,
    }


@router.delete("/session")
def delete_operator_session(request: Request, response: Response):
    session = resolve_session(request.cookies.get(COOKIE_NAME))
    if session:
        info = _principal_payload(session[0])
        record_audit_event(
            get_storage(request),
            tenant_id=info["tenant_id"],
            actor=info["actor"],
            roles=info["roles"],
            action="auth.logout",
            resource_type="operator_session",
            outcome="allowed",
            ip_address=extract_client_ip(request),
        )
    response.delete_cookie(
        COOKIE_NAME,
        httponly=True,
        secure=config.is_production,
        samesite="strict",
        path="/",
    )
    return {"authenticated": not config.operator_auth_enforced, "auth_required": config.operator_auth_enforced}
