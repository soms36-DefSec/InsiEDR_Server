"""Insert-time projection of collector_results rows for the join-free live telemetry path (audit Phase L1).

The Log Explorer table needs a handful of fields per row. They used to be derived on every read by joining
raw_payloads and parsing payload_json. They are now computed once, here, when the row is written, and stored in
the columns added by migration 023. The backfill script uses the same function for old rows.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from server.services.event_normalization import extract_soc_fields

PROJECTION_COLUMNS: tuple[str, ...] = (
    "event_time",
    "ingested_at",
    "username",
    "severity",
    "event_action",
    "process_name",
    "summary_preview",
    "file_path",
    "dest_ip",
    "file_hash",
    "process_guid",
    "usb_device_id",
)

# Column widths in migration 023; values are truncated to fit so rows stay small.
DETAIL_COLUMN_LIMITS: dict[str, int] = {
    "file_path": 1024,
    "dest_ip": 128,
    "file_hash": 128,
    "process_guid": 128,
    "usb_device_id": 256,
}

SUMMARY_PREVIEW_MAX = 240


def _first_time(*candidates: Any) -> Any:
    for value in candidates:
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        return value
    return None


def project_collector_row(
    collector_name: str | None,
    status: str | None,
    payload: Any,
    *,
    collector_collected_at: Any = None,
    payload_collected_at: Any = None,
    received_at: Any = None,
    username: Any = None,
    payload_id: str = "",
    ingested_at: Any = None,
) -> dict[str, Any]:
    """Return the projected column values for one collector_results row.

    ``event_time`` mirrors the old read-time ``COALESCE(collector_collected_at, received_at)`` and is never None:
    it falls back to the payload times and finally to the ingest time.
    """
    from server.storage.clickhouse_telemetry_queries import extract_summary_preview

    now = ingested_at or datetime.now(timezone.utc)
    fields = extract_soc_fields(collector_name, status, payload, payload_id=payload_id)
    event_time = _first_time(collector_collected_at, payload_collected_at, received_at) or now
    preview = extract_summary_preview(collector_name, payload) or ""
    return {
        "event_time": event_time,
        "ingested_at": now,
        "username": str(username or ""),
        "severity": max(0, min(100, int(fields["severity"]))),
        "event_action": str(fields["event_action"] or "observe")[:64],
        "process_name": str(fields["process_name"] or ""),
        "summary_preview": preview[:SUMMARY_PREVIEW_MAX],
        **{
            col: (str(fields.get(col) or "")[:limit] or None)
            for col, limit in DETAIL_COLUMN_LIMITS.items()
        },
    }


def projection_tuple(projection: dict[str, Any], *, as_text: bool = False) -> tuple[Any, ...]:
    """Order projected values like PROJECTION_COLUMNS; ``as_text`` renders datetimes as ISO strings (SQLite)."""
    values = []
    for col in PROJECTION_COLUMNS:
        val = projection[col]
        if as_text and isinstance(val, datetime):
            val = val.isoformat()
        values.append(val)
    return tuple(values)
