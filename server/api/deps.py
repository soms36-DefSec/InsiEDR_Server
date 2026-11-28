from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
from dataclasses import dataclass
from functools import lru_cache
from typing import Any
from fastapi import Request
from starlette.requests import HTTPConnection

from server.config import config
from server.api.errors import AuthenticationError, ForbiddenError
from server.security.tenant_scope import DEFAULT_TENANT_ID, deterministic_analyst_id

logger = logging.getLogger("insiedr.api.deps")

DASHBOARD_ACTOR = "dashboard"


@dataclass(frozen=True)
class DashboardPrincipal:
    """The single shared dashboard identity (F6).

    The dashboard has no login and no roles: everyone who can reach it gets the same view and
    actions. Network-level protection (the nginx ``DASHBOARD_ALLOW_CIDRS`` allow-list) replaces the
    login, and ``client_ip`` records who acted, for the audit log.
    """
    actor: str = DASHBOARD_ACTOR
    tenant_id: str = DEFAULT_TENANT_ID
    analyst_id: str = ""
    client_ip: str | None = None

    def __post_init__(self) -> None:
        if not self.analyst_id:
            object.__setattr__(self, "analyst_id", deterministic_analyst_id(self.actor))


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


@lru_cache(maxsize=32)
def _parse_networks(cidrs: tuple[str, ...]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks = []
    for cidr in cidrs:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid INSIEDR_TRUSTED_PROXIES entry %r", cidr)
    return tuple(networks)


def is_trusted_proxy(host: str | None) -> bool:
    """True when ``host`` (the direct socket peer) is inside ``INSIEDR_TRUSTED_PROXIES``."""
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host.strip())
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return any(addr in net for net in _parse_networks(tuple(config.trusted_proxies)))


_LOCAL_PEERS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})


def is_https_request(request: Any) -> bool:
    """True when the request arrived over TLS, directly or via a trusted proxy's X-Forwarded-Proto (F7)."""
    is_secure = bool(getattr(request, "is_secure", False))
    if not is_secure and hasattr(request, "url"):
        is_secure = request.url.scheme in ("https", "wss")
    if is_secure or not hasattr(request, "headers"):
        return is_secure
    client_host = getattr(getattr(request, "client", None), "host", "") or ""
    if not client_host or client_host in _LOCAL_PEERS or is_trusted_proxy(client_host):
        return request.headers.get("x-forwarded-proto", "").lower() == "https"
    return False


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.strip()
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return candidate


def extract_client_ip(request: HTTPConnection) -> str | None:
    """Return the real client IP for auditing (F7).

    ``X-Real-IP`` / ``X-Forwarded-For`` are honoured only when the direct peer is a trusted proxy
    (``INSIEDR_TRUSTED_PROXIES``, the Docker networks by default). nginx sets both to
    ``$remote_addr``. From any other peer the headers are ignored and the socket peer is used, so a
    client cannot spoof its address in the audit log.
    """
    peer = request.client.host if getattr(request, "client", None) else None
    if is_trusted_proxy(peer):
        real_ip = _valid_ip(request.headers.get("X-Real-IP"))
        if real_ip:
            return real_ip
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            # The proxy appends the address it saw last; the right-most entry is the one it vouches for.
            last = _valid_ip(forwarded.split(",")[-1])
            if last:
                return last
    return peer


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


def dashboard_principal(request: HTTPConnection) -> DashboardPrincipal:
    """FastAPI dependency for every dashboard route (F6). It never denies a request."""
    return DashboardPrincipal(
        tenant_id=config.default_tenant_id,
        client_ip=extract_client_ip(request),
    )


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

