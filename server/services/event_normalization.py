"""Canonical SOC event normalization and field projection helpers."""
from __future__ import annotations

import json
from typing import Any


def unwrap_payload(raw: Any) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            return {}
    if not isinstance(raw, dict):
        return {}
    if isinstance(raw.get("payload"), dict) and ("status" in raw or "collector" in raw):
        return raw["payload"]
    return raw


def lift_event(payload: dict[str, Any]) -> dict[str, Any]:
    """The record completed with the fields of one of its events.

    Agents put the details in ``events`` and only counters beside it. The first suspicious event speaks for the
    record, else the first one: its values win, and its keys come first.
    """
    events = payload.get("events")
    events = [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []
    if not events:
        return payload
    chosen = next((e for e in events if e.get("suspicious") is True), events[0])
    event = {k: v for k, v in chosen.items() if v is not None}
    return {**event, **payload, **event}


def normalize_event_type(collector_name: str | None) -> str:
    col = (collector_name or "").strip().lower()
    if not col:
        return "telemetry"
    if "usb" in col or "device" in col:
        return "usb"
    if "file" in col or "usn" in col or "decoy" in col:
        return "file"
    if "process" in col or "lsass" in col or "memory" in col or "driver" in col or "wmi" in col:
        return "process"
    if "network" in col or "http" in col or "dns" in col:
        return "network"
    if "logon" in col or "auth" in col:
        return "auth"
    if "registry" in col or "persistence" in col:
        return "registry"
    if "clipboard" in col:
        return "clipboard"
    if "keystroke" in col:
        return "keystroke"
    return col


def derive_event_action(collector_name: str | None, status: str | None, payload: dict[str, Any]) -> str:
    explicit = payload.get("event_action") or payload.get("action") or payload.get("event_type") or payload.get("operation")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().lower()[:64]
    col = (collector_name or "").strip().lower()
    st = (status or "").strip().lower()
    if st in ("critical", "tampered"):
        return "alert"
    if st in ("failed", "error"):
        return "failed"
    if "usb" in col or "device" in col:
        return "connected" if payload.get("connected", True) else "disconnected"
    if "file" in col:
        return "access"
    if "process" in col:
        return "create"
    if "network" in col or "http" in col:
        return str(payload.get("method") or "connect").lower()[:32]
    if "logon" in col:
        return "logon"
    if "registry" in col:
        return "modify"
    return "observe"


def derive_severity(collector_name: str | None, status: str | None, payload: dict[str, Any]) -> int:
    raw_sev = payload.get("severity")
    if isinstance(raw_sev, (int, float)) and not isinstance(raw_sev, bool):
        return max(0, min(100, int(raw_sev)))
    st = (status or "").strip().lower()
    if st in ("critical", "tampered"):
        return 90
    if st in ("error", "failed"):
        return 70
    if st == "warning":
        return 45
    col = (collector_name or "").strip().lower()
    if any(k in col for k in ("lsass", "decoy", "memory", "tamper")):
        return 80
    if any(k in col for k in ("usb", "device", "file", "registry", "persistence")):
        action = derive_event_action(collector_name, status, payload)
        if action in ("copy", "write", "delete", "create", "modify", "exfil"):
            return 35
        return 25
    return 10


def extract_soc_fields(
    collector_name: str | None,
    status: str | None,
    raw_payload: Any,
    *,
    payload_id: str = "",
) -> dict[str, Any]:
    payload = lift_event(unwrap_payload(raw_payload))
    event_type = normalize_event_type(collector_name)
    event_action = derive_event_action(collector_name, status, payload)
    severity = derive_severity(collector_name, status, payload)

    process_name = str(
        payload.get("process_name")
        or payload.get("image")
        or payload.get("name")
        or payload.get("process")
        or ""
    )[:256]
    file_path = str(
        payload.get("file_path")
        or payload.get("path")
        or payload.get("target_path")
        or payload.get("target")
        or ""
    )[:512]
    dest_ip = str(
        payload.get("dest_ip")
        or payload.get("remote_ip")
        or payload.get("dst_ip")
        or payload.get("ip")
        or ""
    )[:128]
    file_hash = str(
        payload.get("file_hash")
        or payload.get("sha256")
        or payload.get("hash")
        or ""
    )[:128]
    process_guid = str(
        payload.get("process_guid")
        or payload.get("guid")
        or ""
    )[:128]
    usb_device_id = str(
        payload.get("usb_device_id")
        or payload.get("device_id")
        or payload.get("serial")
        or payload.get("device_name")
        or ""
    )[:256]
    correlation_id = str(
        payload.get("correlation_id")
        or payload_id
        or ""
    )[:128]

    return {
        "event_type": event_type,
        "event_action": event_action,
        "severity": severity,
        "process_name": process_name,
        "file_path": file_path,
        "dest_ip": dest_ip,
        "file_hash": file_hash,
        "process_guid": process_guid,
        "usb_device_id": usb_device_id,
        "correlation_id": correlation_id,
    }
