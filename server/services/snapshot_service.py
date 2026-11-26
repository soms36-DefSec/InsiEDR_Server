"""Opaque HMAC-signed snapshot tokens pinning investigation boundaries to ingest_seq."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

from server.api.errors import ForbiddenError, ValidationError
from server.security.tenant_scope import normalize_tenant_id

_FALLBACK_SECRET = hashlib.sha256(b"insiedr-dev-snapshot-secret").digest()


def _snapshot_secret() -> bytes:
    raw = (
        os.environ.get("INSIEDR_SNAPSHOT_SECRET")
        or os.environ.get("INSIEDR_SECRET_KEY")
        or os.environ.get("SECRET_KEY")
        or os.environ.get("INSIEDR_OPERATOR_API_KEY")
    )
    if raw:
        return hashlib.sha256(b"insiedr-snapshot-v1\0" + raw.encode("utf-8")).digest()
    return _FALLBACK_SECRET


def issue_snapshot_token(tenant_id: str, snapshot_seq: int) -> str:
    """Create an opaque signed snapshot token binding tenant_id and ingest_seq."""
    tid = normalize_tenant_id(tenant_id)
    seq = max(0, int(snapshot_seq))
    payload = json.dumps(
        {"v": 1, "t": tid, "s": seq, "iat": int(time.time())},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    sig = hmac.new(_snapshot_secret(), payload, hashlib.sha256).hexdigest()[:32]
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    return f"snap1.{b64}.{sig}"


def verify_snapshot_token(token: str, principal_tenant_id: str) -> int:
    """Verify snapshot token authenticity and tenant binding, returning snapshot_seq."""
    if not token or not isinstance(token, str) or len(token) > 512 or not token.startswith("snap1."):
        raise ValidationError("Invalid snapshot token", status_code=422)
    parts = token.split(".", 2)
    if len(parts) != 3:
        raise ValidationError("Invalid snapshot token", status_code=422)
    _, b64_part, supplied_sig = parts
    try:
        padded = b64_part + "=" * (-len(b64_part) % 4)
        raw_payload = base64.urlsafe_b64decode(padded.encode("ascii"))
        expected_sig = hmac.new(_snapshot_secret(), raw_payload, hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(supplied_sig, expected_sig):
            raise ValidationError("Invalid snapshot token signature", status_code=422)
        claims: dict[str, Any] = json.loads(raw_payload.decode("utf-8"))
        if claims.get("v") != 1:
            raise ValidationError("Unsupported snapshot token version", status_code=422)
        token_tenant = normalize_tenant_id(str(claims.get("t") or ""))
        expected_tenant = normalize_tenant_id(principal_tenant_id)
        if token_tenant != expected_tenant:
            raise ForbiddenError("Snapshot token does not belong to active tenant", status_code=403)
        seq = int(claims["s"])
        if seq < 0:
            raise ValidationError("Invalid snapshot sequence", status_code=422)
        return seq
    except (ForbiddenError, ValidationError):
        raise
    except Exception as exc:
        raise ValidationError("Invalid snapshot token", status_code=422) from exc
