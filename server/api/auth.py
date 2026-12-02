"""Dashboard sign-in: GET / POST / DELETE /api/auth/session."""
from __future__ import annotations

import threading
import time

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from server.api.deps import (
    DashboardPrincipal,
    extract_client_ip,
    get_storage,
    is_https_request,
    operator_for_key,
    resolve_operator,
)
from server.api.operator_sessions import COOKIE_NAME, SESSION_SECONDS, issue_session, resolve_session
from server.config import config
from server.security.audit import record_audit_event

router = APIRouter(prefix="/api/auth", tags=["Operator Authentication"])

MAX_FAILURES = 5
FAILURE_WINDOW_SECONDS = 300
_failures: dict[str, list[float]] = {}
_failures_lock = threading.Lock()


class OperatorLoginRequest(BaseModel):
    operator_key: str = Field(min_length=1, max_length=4096)


def _recent_failures(ip: str, *, add: bool = False) -> int:
    now = time.monotonic()
    with _failures_lock:
        if len(_failures) > 1000:
            for known in [k for k, v in _failures.items() if now - v[-1] > FAILURE_WINDOW_SECONDS]:
                del _failures[known]
        recent = [t for t in _failures.get(ip, []) if now - t < FAILURE_WINDOW_SECONDS]
        if add:
            recent.append(now)
        if recent:
            _failures[ip] = recent
        else:
            _failures.pop(ip, None)
        return len(recent)


def _session_body(principal: DashboardPrincipal, expires_at: int | None = None) -> dict:
    body = {
        "authenticated": True,
        "auth_required": config.operator_auth_enforced,
        "actor": principal.actor,
        "roles": sorted(principal.roles),
        "permissions": principal.permissions,
    }
    if expires_at is not None:
        body["expires_at"] = expires_at
    return body


def _audit(request: Request, actor: str, action: str, outcome: str) -> None:
    record_audit_event(
        get_storage(request),
        tenant_id=config.default_tenant_id,
        actor=actor,
        action=action,
        resource_type="operator_session",
        outcome=outcome,
        ip_address=extract_client_ip(request),
    )


@router.get("/session")
def get_operator_session(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    principal = resolve_operator(request)
    if principal is None:
        return {"authenticated": False, "auth_required": True}
    session = resolve_session(request.cookies.get(COOKIE_NAME))
    return _session_body(principal, session[1] if session else None)


@router.post("/session")
def create_operator_session(body: OperatorLoginRequest, request: Request):
    ip = extract_client_ip(request) or "unknown"
    if _recent_failures(ip) >= MAX_FAILURES:
        return JSONResponse(
            {"detail": "Too many failed sign-ins. Try again in a few minutes."},
            status_code=429,
            headers={"Retry-After": str(FAILURE_WINDOW_SECONDS)},
        )
    principal = operator_for_key(body.operator_key, ip)
    if principal is None:
        _recent_failures(ip, add=True)
        _audit(request, "anonymous", "auth.login", "denied")
        return JSONResponse({"detail": "Invalid operator key"}, status_code=401)
    with _failures_lock:
        _failures.pop(ip, None)
    cookie, expires_at = issue_session(body.operator_key)
    _audit(request, principal.actor, "auth.login", "allowed")
    response = JSONResponse(_session_body(principal, expires_at), headers={"Cache-Control": "no-store"})
    response.set_cookie(
        COOKIE_NAME,
        cookie,
        max_age=SESSION_SECONDS,
        httponly=True,
        secure=is_https_request(request),
        samesite="strict",
        path="/",
    )
    return response


@router.delete("/session")
def delete_operator_session(request: Request):
    principal = resolve_operator(request)
    if principal is not None:
        _audit(request, principal.actor, "auth.logout", "allowed")
    response = JSONResponse({"authenticated": False, "auth_required": config.operator_auth_enforced})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response
