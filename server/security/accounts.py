"""Dashboard accounts stored in PostgreSQL. Passwords are kept only as salted scrypt hashes."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from typing import Any

ACCOUNT_ROLES = ("soc_viewer", "soc_analyst", "senior_analyst", "auditor", "admin")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
# These names sign in with INSIEDR_OPERATOR_API_KEY / INSIEDR_OPERATOR_ROLES keys instead of an account.
RESERVED_USERNAMES = frozenset({"admin"})
CACHE_SECONDS = 10.0  # a deleted account loses access within this time

_cache: dict[str, tuple[float, dict[str, Any] | None]] = {}
_cache_lock = threading.Lock()
# Verified for unknown users too, so response time does not reveal which usernames exist.
_DUMMY_HASH = "scrypt$" + "00" * 16 + "$" + "00" * 32


def _pg(storage: Any) -> Any:
    pg = getattr(storage, "pg", storage)
    return pg if callable(getattr(pg, "connection", None)) else None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, _digest = stored.split("$")
        return hmac.compare_digest(hash_password(password, bytes.fromhex(salt)), stored)
    except ValueError:
        return False


def password_problem(password: str) -> str | None:
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if len(password) < 12 or classes < 3:
        return "Use at least 12 characters with three of: lowercase, uppercase, digit, symbol."
    return None


def get_account(storage: Any, username: str) -> dict[str, Any] | None:
    """Return the account (with its hash), cached briefly because every request checks it."""
    name = username.strip().lower()
    pg = _pg(storage)
    if pg is None or not USERNAME_RE.match(name):
        return None
    with _cache_lock:
        hit = _cache.get(name)
    if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]
    with pg.connection() as conn, closing(conn.cursor()) as cur:
        cur.execute("SELECT username, role, password_hash FROM dashboard_users WHERE username = %s", (name,))
        row = cur.fetchone()
    account = {"username": row[0], "role": row[1], "password_hash": row[2]} if row else None
    with _cache_lock:
        if len(_cache) > 1000:
            _cache.clear()
        _cache[name] = (time.monotonic(), account)
    return account


def forget(username: str | None = None) -> None:
    with _cache_lock:
        if username is None:
            _cache.clear()
        else:
            _cache.pop(username, None)


def check_login(storage: Any, username: str, password: str) -> dict[str, Any] | None:
    account = get_account(storage, username)
    valid = verify_password(password, account["password_hash"] if account else _DUMMY_HASH)
    if not account or not valid:
        return None
    with _pg(storage).connection() as conn, closing(conn.cursor()) as cur:
        cur.execute("UPDATE dashboard_users SET last_sign_in = %s WHERE username = %s", (_now(), account["username"]))
        conn.commit()
    return account


def list_accounts(storage: Any) -> list[dict[str, Any]]:
    with _pg(storage).connection() as conn, closing(conn.cursor()) as cur:
        cur.execute("SELECT username, email, role, created_at, last_sign_in FROM dashboard_users ORDER BY username")
        return [
            dict(zip(("username", "email", "role", "created_at", "last_sign_in"), row)) for row in cur.fetchall()
        ]


def create_account(storage: Any, username: str, email: str, role: str, password: str) -> bool:
    """Create the account. Returns False when the username is taken."""
    with _pg(storage).connection() as conn, closing(conn.cursor()) as cur:
        cur.execute("SELECT 1 FROM dashboard_users WHERE username = %s", (username,))
        if cur.fetchone():
            return False
        cur.execute(
            "INSERT INTO dashboard_users (username, email, role, password_hash, created_at) VALUES (%s, %s, %s, %s, %s)",
            (username, email, role, hash_password(password), _now()),
        )
        conn.commit()
    forget(username)
    return True


def delete_account(storage: Any, username: str) -> bool:
    with _pg(storage).connection() as conn, closing(conn.cursor()) as cur:
        cur.execute("DELETE FROM dashboard_users WHERE username = %s", (username,))
        deleted = cur.rowcount > 0
        conn.commit()
    forget(username)
    return deleted
