"""Cross-site request protection for the shared dashboard (F6).

The dashboard has no login, so a token can no longer stop a malicious web page, opened on an
allowed admin PC, from POSTing to ``/api/agents/{id}/isolate`` in the background. This middleware
rejects state-changing requests that a browser marks as cross-site. It is not authentication:
same-origin dashboard requests and non-browser clients (agents, scripts, curl), which send neither
``Origin`` nor ``Sec-Fetch-Site``, pass unchanged.
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from starlette.types import ASGIApp, Receive, Scope, Send

from server.config import config

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def _hostname(value: str | None) -> str | None:
    if not value:
        return None
    netloc = value if "//" in value else f"//{value}"
    try:
        host = urlsplit(netloc).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def is_cross_site(method: str, headers: dict[str, str]) -> bool:
    """True when a browser-issued, state-changing request comes from another site."""
    if method.upper() in SAFE_METHODS:
        return False
    fetch_site = headers.get("sec-fetch-site", "").lower()
    if fetch_site in ("same-origin", "none"):
        # Set by the browser itself; pages cannot forge it. Covers the Vite dev proxy too.
        return False
    if fetch_site in ("cross-site", "same-site"):
        return True
    origin = headers.get("origin")
    if not origin:
        return False
    if origin == "null":
        return True
    allowed = [o for o in config.cors_origins if o != "*"]
    if origin in allowed:
        return False
    return _hostname(origin) != _hostname(headers.get("host"))


class SameOriginMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        if not is_cross_site(scope.get("method", "GET"), headers):
            await self.app(scope, receive, send)
            return
        body = json.dumps({"ok": False, "error": "Cross-site request rejected"}).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": 403,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})
