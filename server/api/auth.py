"""Dashboard sign-in (/api/auth/session) and accounts (/api/auth/users)."""
from __future__ import annotations

import threading
import time

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from server.api.deps import (
    DashboardPrincipal,
    dashboard_principal,
    extract_client_ip,
    get_storage,
    is_https_request,
    operator_for_account,
    operator_for_key,
    resolve_operator,
)
from server.api.operator_sessions import (
    COOKIE_NAME,
    SESSION_SECONDS,
    issue_session,
    issue_user_session,
    resolve_session,
    resolve_user_session,
)
from server.config import config
from server.security import accounts
from server.security.audit import record_audit_event

router = APIRouter(prefix="/api/auth", tags=["Operator Authentication"])

# Many people can share one address (NAT), so failures count per address AND username, with a higher cap per address.
MAX_FAILURES = 5
MAX_FAILURES_PER_IP = 50
FAILURE_WINDOW_SECONDS = 300
_failures: dict[str, list[float]] = {}
_failures_lock = threading.Lock()


class OperatorLoginRequest(BaseModel):
    operator_key: str = Field(min_length=1, max_length=1024)
    username: str | None = Field(default=None, max_length=64)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+$")
    role: str
    password: str = Field(min_length=1, max_length=1024)


def _recent_failures(bucket: str, *, add: bool = False) -> int:
    now = time.monotonic()
    with _failures_lock:
        if len(_failures) > 1000:
            for known in [k for k, v in _failures.items() if now - v[-1] > FAILURE_WINDOW_SECONDS]:
                del _failures[known]
        recent = [t for t in _failures.get(bucket, []) if now - t < FAILURE_WINDOW_SECONDS]
        if add:
            recent.append(now)
        if recent:
            _failures[bucket] = recent
        else:
            _failures.pop(bucket, None)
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


def _audit(request: Request, actor: str, action: str, outcome: str, resource: str = "operator_session") -> None:
    record_audit_event(
        get_storage(request),
        tenant_id=config.default_tenant_id,
        actor=actor,
        action=action,
        resource_type=resource,
        outcome=outcome,
        ip_address=extract_client_ip(request),
    )


@router.get("/session")
def get_operator_session(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    principal = resolve_operator(request)
    if principal is None:
        return {"authenticated": False, "auth_required": True}
    cookie = request.cookies.get(COOKIE_NAME)
    session = resolve_session(cookie) or resolve_user_session(
        cookie, lambda name: accounts.get_account(get_storage(request), name))
    return _session_body(principal, session[1] if session else None)


@router.post("/session")
def create_operator_session(body: OperatorLoginRequest, request: Request):
    ip = extract_client_ip(request) or "unknown"
    username = (body.username or "").strip().lower()
    user_bucket = f"{ip}|{username or 'admin'}"
    if _recent_failures(user_bucket) >= MAX_FAILURES or _recent_failures(ip) >= MAX_FAILURES_PER_IP:
        return JSONResponse(
            {"detail": "Too many failed sign-ins. Try again in a few minutes."},
            status_code=429,
            headers={"Retry-After": str(FAILURE_WINDOW_SECONDS)},
        )
    principal, cookie, expires_at = None, "", 0
    if not username or username in accounts.RESERVED_USERNAMES:
        principal = operator_for_key(body.operator_key, ip)
        if principal:
            cookie, expires_at = issue_session(body.operator_key)
    else:
        account = accounts.check_login(get_storage(request), username, body.operator_key)
        if account:
            principal = operator_for_account(account, ip)
            cookie, expires_at = issue_user_session(account)
    if principal is None:
        _recent_failures(user_bucket, add=True)
        _recent_failures(ip, add=True)
        _audit(request, "anonymous", "auth.login", "denied")
        return JSONResponse({"detail": "Invalid username or password"}, status_code=401)
    with _failures_lock:
        _failures.pop(user_bucket, None)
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


@router.get("/users")
def list_dashboard_users(request: Request, operator: DashboardPrincipal = Depends(dashboard_principal)):
    return {"items": accounts.list_accounts(get_storage(request))}


@router.post("/users", status_code=201)
def create_dashboard_user(
    body: CreateUserRequest, request: Request, operator: DashboardPrincipal = Depends(dashboard_principal)
):
    username = body.username.strip().lower()
    problem = accounts.password_problem(body.password)
    if not accounts.USERNAME_RE.match(username) or username in accounts.RESERVED_USERNAMES:
        problem = "Use 3-32 letters, digits, dots, dashes or underscores. 'admin' is reserved."
    elif body.role not in accounts.ACCOUNT_ROLES:
        problem = "Unknown role"
    if problem:
        return JSONResponse({"detail": problem}, status_code=422)
    if not accounts.create_account(get_storage(request), username, body.email.strip(), body.role, body.password):
        return JSONResponse({"detail": "That username already exists"}, status_code=409)
    _audit(request, operator.actor, "users.create", "allowed", f"dashboard_user:{username}")
    return {"username": username, "role": body.role}


@router.delete("/users/{username}")
def delete_dashboard_user(
    username: str, request: Request, operator: DashboardPrincipal = Depends(dashboard_principal)
):
    if operator.actor == username:
        return JSONResponse({"detail": "You cannot delete your own account"}, status_code=409)
    if not accounts.delete_account(get_storage(request), username):
        return JSONResponse({"detail": "No such account"}, status_code=404)
    _audit(request, operator.actor, "users.delete", "allowed", f"dashboard_user:{username}")
    return {"deleted": username}
