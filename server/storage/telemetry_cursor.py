"""Opaque, HMAC-signed, filter-and-tenant-bound keyset pagination cursors."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime
from typing import Any
from uuid import UUID

_PROCESS_FALLBACK_KEY = hashlib.sha256(b"insiedr-dev-cursor-fallback-key").digest()


def _cursor_secret() -> bytes:
    raw = (
        os.environ.get("INSIEDR_SECRET_KEY")
        or os.environ.get("SECRET_KEY")
        or os.environ.get("INSIEDR_OPERATOR_API_KEY")
    )
    if raw:
        return hashlib.sha256(b"insiedr-cursor-v2\0" + raw.encode("utf-8")).digest()
    return _PROCESS_FALLBACK_KEY


def filter_key(**filters: Any) -> str:
    return hashlib.sha256(json.dumps(filters, sort_keys=True, default=str).encode()).hexdigest()[:24]


def encode_cursor(
    source: str,
    key: str,
    timestamp: datetime | str | None,
    row_id: Any,
    *,
    snapshot_seq: int | None = None,
    tenant_id: str | None = None,
) -> str:
    ts_str = timestamp.isoformat() if isinstance(timestamp, datetime) else timestamp
    payload_obj: list[Any] = [1, source, key, ts_str, str(row_id)]
    if snapshot_seq is not None or tenant_id is not None:
        payload_obj = [2, source, key, ts_str, str(row_id), snapshot_seq, tenant_id]
        raw_json = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(_cursor_secret(), raw_json, hashlib.sha256).hexdigest()[:24]
        envelope = base64.urlsafe_b64encode(raw_json).decode("ascii").rstrip("=")
        return f"v2.{envelope}.{sig}"
    return base64.urlsafe_b64encode(json.dumps(payload_obj).encode()).decode()


def peek_cursor_backend(token: str | None) -> str | None:
    """The backend a cursor was issued for (``postgres`` / ``clickhouse``), or None if it is not a valid cursor.

    The hot/cold router (audit L2) pins a paginated query to the backend of its first page; this reads that choice
    back. v2 cursors are signature-checked here; the full decode still validates the filter key and tenant.
    """
    if not token or len(token) > 1024:
        return None
    try:
        if token.startswith("v2."):
            parts = token.split(".", 2)
            if len(parts) != 3:
                return None
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            raw_json = base64.urlsafe_b64decode(padded.encode("ascii"))
            expected_sig = hmac.new(_cursor_secret(), raw_json, hashlib.sha256).hexdigest()[:24]
            if not hmac.compare_digest(parts[2], expected_sig):
                return None
            decoded = json.loads(raw_json.decode("utf-8"))
        else:
            decoded = json.loads(base64.b64decode(token, altchars=b"-_", validate=True))
        backend = decoded[1] if isinstance(decoded, list) and len(decoded) >= 2 else None
        return backend if backend in ("postgres", "clickhouse") else None
    except (ValueError, TypeError, AttributeError, UnicodeDecodeError):
        return None


def decode_cursor(
    token: str,
    source: str,
    key: str,
    *,
    expected_tenant_id: str | None = None,
) -> tuple[str | None, str | int]:
    timestamp, row_id, _snapshot_seq = decode_cursor_with_snapshot(
        token, source, key, expected_tenant_id=expected_tenant_id
    )
    return timestamp, row_id


def decode_cursor_with_snapshot(
    token: str,
    source: str,
    key: str,
    *,
    expected_tenant_id: str | None = None,
) -> tuple[str | None, str | int, int | None]:
    try:
        if len(token) > 1024:
            raise ValueError()
        if token.startswith("v2."):
            parts = token.split(".", 2)
            if len(parts) != 3:
                raise ValueError()
            _, b64_part, supplied_sig = parts
            padded = b64_part + "=" * (-len(b64_part) % 4)
            raw_json = base64.urlsafe_b64decode(padded.encode("ascii"))
            expected_sig = hmac.new(_cursor_secret(), raw_json, hashlib.sha256).hexdigest()[:24]
            if not hmac.compare_digest(supplied_sig, expected_sig):
                raise ValueError()
            decoded = json.loads(raw_json.decode("utf-8"))
            if not isinstance(decoded, list) or len(decoded) != 7:
                raise ValueError()
            version, backend, fingerprint, timestamp, row_id, snapshot_seq, cursor_tenant = decoded
            if version != 2 or backend != source or fingerprint != key:
                raise ValueError()
            if expected_tenant_id and cursor_tenant and str(cursor_tenant) != str(expected_tenant_id):
                raise ValueError()
            snap_val = int(snapshot_seq) if snapshot_seq is not None else None
        else:
            version, backend, fingerprint, timestamp, row_id = json.loads(
                base64.b64decode(token, altchars=b"-_", validate=True)
            )
            if version != 1 or backend != source or fingerprint != key:
                raise ValueError()
            snap_val = None

        if timestamp is not None:
            datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        if source == "postgres":
            int_id = int(row_id)
            if not 0 <= int_id <= 9223372036854775807:
                raise ValueError()
            return timestamp, int_id, snap_val
        uuid_str = str(UUID(str(row_id)))
        return timestamp, uuid_str, snap_val
    except (ValueError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError("Invalid telemetry cursor; restart from the first page") from exc
