"""Short-lived, signed browser sessions for the dashboard."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from server.config import config

COOKIE_NAME = "insiedr_operator_session"
SESSION_SECONDS = 8 * 60 * 60


def _fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _sign(payload: str, key: str) -> str:
    # Signed with the operator's own key plus the server secret: removing a key ends its sessions.
    secret = f"insiedr-operator-session-v2|{config.secret_key or ''}|{key}".encode("utf-8")
    return hmac.new(secret, payload.encode("ascii"), hashlib.sha256).hexdigest()


def issue_session(key: str) -> tuple[str, int]:
    expires_at = int(time.time()) + SESSION_SECONDS
    claims = json.dumps({"sub": _fingerprint(key), "exp": expires_at}).encode("utf-8")
    payload = base64.urlsafe_b64encode(claims).decode("ascii")
    return f"{payload}.{_sign(payload, key)}", expires_at


def resolve_session(value: str | None) -> tuple[str, int] | None:
    """Return (operator key, expiry) for a valid, unexpired session cookie."""
    if not value or not value.isascii() or "." not in value:
        return None
    payload, signature = value.rsplit(".", 1)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
        subject, expires_at = str(claims["sub"]), int(claims["exp"])
    except (ValueError, TypeError, KeyError):
        return None
    for key in config.operator_roles:
        if hmac.compare_digest(_fingerprint(key), subject):
            if hmac.compare_digest(_sign(payload, key), signature) and expires_at > time.time():
                return key, expires_at
            return None
    return None
