from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Any, Callable, Optional, Set
from fastapi import Header, Request
from starlette.requests import HTTPConnection

from server.config import config
from server.api.errors import AuthenticationError, ForbiddenError
from server.api.operator_sessions import COOKIE_NAME, resolve_session
from server.security.rbac import expand_permissions, has_permission as rbac_has_permission
from server.security.tenant_scope import DEFAULT_TENANT_ID, deterministic_analyst_id


@dataclass(frozen=True)
class OperatorPrincipal:
    """Authenticated operator or SOC analyst identity with assigned RBAC roles and tenant scope."""
    actor: str
    roles: Set[str]
    tenant_id: str = DEFAULT_TENANT_ID
    analyst_id: str = ""

    def __post_init__(self) -> None:
        if not self.analyst_id:
            object.__setattr__(self, "analyst_id", deterministic_analyst_id(self.actor))

    @property
    def permissions(self) -> list[str]:
        return sorted(expand_permissions(self.roles))

    def has_permission(self, permission: str | None) -> bool:
        return rbac_has_permission(self.roles, permission)


@dataclass(frozen=True)
class AgentPrincipal:
    """Authenticated endpoint agent identity bound to pre-shared or session credentials."""
    agent_id: str
    token_fingerprint: str
    is_authenticated: bool = True
    tenant_id: str = DEFAULT_TENANT_ID


def get_storage(request: HTTPConnection) -> Any:
    """Extract storage instance from FastAPI app.state or legacy extensions."""
    scope = getattr(request, "scope", None)
    if isinstance(scope, dict) and "app" not in scope:
        return None
    app = getattr(request, "app", None)
    if app is None:
        return None
    if hasattr(app, "state") and hasattr(app.state, "storage"):
        return app.state.storage
    if hasattr(app, "extensions"):
        return app.extensions.get("insiedr_storage")
    return None


def get_task_queue(request: Request) -> Any:
    """Extract task queue instance from FastAPI app.state or legacy extensions."""
    if hasattr(request.app.state, "task_queue"):
        return request.app.state.task_queue
    if hasattr(request.app, "extensions"):
        return request.app.extensions.get("task_queue")
    return None


def extract_client_ip(request: Request) -> str | None:
    """Extract client IP, inspecting X-Forwarded-For or X-Real-IP if present."""
    x_forwarded = request.headers.get("X-Forwarded-For")
    if x_forwarded:
        first = x_forwarded.split(",")[0].strip()
        if first:
            return first
    x_real = request.headers.get("X-Real-IP")
    if x_real and x_real.strip():
        return x_real.strip()
    return request.client.host if request.client else None


def _extract_token(request: HTTPConnection, specific_header: str | None = None) -> str | None:
    """Extract credential from custom header or standard Authorization Bearer header."""
    if specific_header:
        val = request.headers.get(specific_header)
        if val:
            return val.strip()

    auth = request.headers.get("Authorization")
    if auth and auth.startswith("Bearer "):
        return auth[7:].strip()

    api_key = request.headers.get("X-API-Key")
    if api_key:
        return api_key.strip()

    return None


def resolve_operator_token(token: str | None) -> OperatorPrincipal | None:
    if not token:
        return None
    roles = config.operator_roles.get(token)
    if roles is None:
        return None
    actor = f"operator:{hashlib.sha256(token.encode()).hexdigest()[:12]}"
    tenant_id = config.operator_tenants.get(token, config.default_tenant_id)
    return OperatorPrincipal(
        actor=actor,
        roles=roles,
        tenant_id=tenant_id,
        analyst_id=deterministic_analyst_id(actor),
    )


def require_operator(required_permission: str | None = None) -> Callable[[Request], OperatorPrincipal]:
    """Apply strict multi-tenant operator RBAC across SOC dashboard and API endpoints."""
    def _dependency(request: Request) -> OperatorPrincipal:
        token = _extract_token(request, specific_header="X-Operator-Key")
        if not token:
            session = resolve_session(request.cookies.get(COOKIE_NAME))
            if session:
                token = session[0]

        principal = resolve_operator_token(token)
        if principal:
            if required_permission and not principal.has_permission(required_permission):
                raise ForbiddenError(f"Insufficient permissions: required '{required_permission}'", status_code=403)
            return principal
        if config.operator_auth_enforced:
            raise AuthenticationError("Missing or invalid operator credentials", status_code=401)

        return OperatorPrincipal(
            actor="operator:dashboard",
            roles={"admin"},
            tenant_id=config.default_tenant_id,
            analyst_id=deterministic_analyst_id("operator:dashboard"),
        )

    return _dependency


def authenticate_agent_request(request: Request) -> AgentPrincipal:
    """
    Authenticate an incoming agent request and bind identity directly to credentials.
    Fails closed when auth is enforced:
    - Missing credentials -> 401
    - Server unconfigured -> 401
    - Unbound or invalid token -> 401
    - Identity mismatch (claimed vs bound) -> 403
    """
    ingress_host = os.environ.get("INSIEDR_AGENT_INGRESS_HOST")
    if ingress_host and request.url.hostname != ingress_host.lower():
        raise ForbiddenError("Use the designated agent ingress", status_code=403)

    token = _extract_token(request, specific_header="X-Agent-Token")
    header_agent_id = (
        request.headers.get("X-Agent-ID")
        or request.headers.get("X-AGENT-ID")
        or request.headers.get("X-InsiEDR-Agent-Id")
    )

    if config.agent_auth_enforced:
        if not token:
            raise AuthenticationError("Missing agent authentication credentials", status_code=401)

        storage = get_storage(request)
        cred_resolver = getattr(storage, "resolve_agent_credential", None)
        has_db_creds = callable(cred_resolver)

        if not config.agent_tokens_configured and not config.agent_bearer_token and not has_db_creds:
            raise AuthenticationError("Agent authentication is not configured on server", status_code=401)

        agent_tokens = config.agent_tokens
        bound_agent_id = agent_tokens.get(token) if agent_tokens else None

        if not bound_agent_id and not config.agent_tokens_configured and config.agent_bearer_token:
            if hmac.compare_digest(token.encode("utf-8"), config.agent_bearer_token.encode("utf-8")):
                bound_agent_id = header_agent_id

        if not bound_agent_id and has_db_creds:
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            try:
                bound_agent_id = cred_resolver(token_hash)
            except Exception:
                bound_agent_id = None

        if not bound_agent_id:
            raise AuthenticationError("Invalid agent authentication credentials", status_code=401)

        if header_agent_id and header_agent_id != bound_agent_id:
            raise ForbiddenError(
                f"Agent credential identity mismatch: token bound to '{bound_agent_id}' cannot act as '{header_agent_id}'",
                status_code=403,
            )

        token_fp = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        tenant_id = config.agent_tenants.get(bound_agent_id, config.default_tenant_id)
        return AgentPrincipal(
            agent_id=bound_agent_id,
            token_fingerprint=token_fp,
            is_authenticated=True,
            tenant_id=tenant_id,
        )

    # Permissive dev / test fallback when auth is unconfigured
    bound_agent_id = config.agent_tokens.get(token) if token else None
    effective_agent = bound_agent_id or header_agent_id or ""
    token_fp = hashlib.sha256((token or "dev").encode("utf-8")).hexdigest()[:16]
    tenant_id = config.agent_tenants.get(effective_agent, config.default_tenant_id)
    return AgentPrincipal(
        agent_id=effective_agent,
        token_fingerprint=token_fp,
        is_authenticated=bool(token),
        tenant_id=tenant_id,
    )


def require_agent(request: Request) -> AgentPrincipal:
    """FastAPI dependency enforcing agent authentication and binding agent credentials."""
    return authenticate_agent_request(request)


def verify_agent_identity(claimed_agent_id: str, principal: AgentPrincipal) -> None:
    """
    Ensure the caller cannot spoof another agent's ID when credentials are bound.
    A supplied header or body ID is never accepted as identity proof on its own.
    """
    if not config.agent_auth_enforced:
        return
    if not principal.is_authenticated:
        raise AuthenticationError("Agent authentication required", status_code=401)
    if not principal.agent_id:
        raise ForbiddenError(
            f"Agent credential is not bound to a specific agent identity; unbound credentials cannot act as '{claimed_agent_id}'",
            status_code=403,
        )
    if principal.agent_id != claimed_agent_id:
        raise ForbiddenError(
            f"Agent credential identity mismatch: token bound to '{principal.agent_id}' cannot act as '{claimed_agent_id}'",
            status_code=403,
        )

