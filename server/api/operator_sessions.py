"""Short-lived, signed browser sessions for the dashboard."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Callable

from server.config import config

COOKIE_NAME = "insiedr_operator_session"
SESSION_SECONDS = 8 * 60 * 60
USER_PREFIX = "user:"


def _fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _sign(payload: str, credential: str) -> str:
    # Signed with the operator key or password hash: removing or changing it ends the session.
    secret = f"insiedr-operator-session-v2|{config.secret_key or ''}|{credential}".encode("utf-8")
    return hmac.new(secret, payload.encode("ascii"), hashlib.sha256).hexdigest()


def _issue(subject: str, credential: str) -> tuple[str, int]:
    expires_at = int(time.time()) + SESSION_SECONDS
    claims = json.dumps({"sub": subject, "exp": expires_at}).encode("utf-8")
    payload = base64.urlsafe_b64encode(claims).decode("ascii")
    return f"{payload}.{_sign(payload, credential)}", expires_at


def issue_session(key: str) -> tuple[str, int]:
    return _issue(_fingerprint(key), key)


def issue_user_session(account: dict[str, Any]) -> tuple[str, int]:
    return _issue(USER_PREFIX + account["username"], account["password_hash"])


def _parse(value: str | None) -> tuple[str, str, str, int] | None:
    if not value or not value.isascii() or "." not in value:
        return None
    payload, signature = value.rsplit(".", 1)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
        subject, expires_at = str(claims["sub"]), int(claims["exp"])
    except (ValueError, TypeError, KeyError):
        return None
    return (payload, signature, subject, expires_at) if expires_at > time.time() else None


def resolve_session(value: str | None) -> tuple[str, int] | None:
    """Return (operator key, expiry) for a valid, unexpired operator-key cookie."""
    parsed = _parse(value)
    if parsed is None:
        return None
    payload, signature, subject, expires_at = parsed
    for key in config.operator_roles:
        if hmac.compare_digest(_fingerprint(key), subject):
            return (key, expires_at) if hmac.compare_digest(_sign(payload, key), signature) else None
    return None


def resolve_user_session(
    value: str | None, lookup: Callable[[str], dict[str, Any] | None]
) -> tuple[dict[str, Any], int] | None:
    """Return (account, expiry) for a valid, unexpired account cookie."""
    parsed = _parse(value)
    if parsed is None or not parsed[2].startswith(USER_PREFIX):
        return None
    payload, signature, subject, expires_at = parsed
    account = lookup(subject[len(USER_PREFIX):])
    if account and hmac.compare_digest(_sign(payload, account["password_hash"]), signature):
        return account, expires_at
    return None
