"""Normalized ClickHouse endpoint_events projection, bounded batcher, and keyset queries."""
from __future__ import annotations

import ipaddress
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from server.storage.clickhouse_batcher import ClickHouseBatcher
from server.storage.operational_repo import DEFAULT_TENANT_UUID, coerce_uuid
from server.storage.telemetry_cursor import decode_cursor, encode_cursor, filter_key

logger = logging.getLogger("insiedr.storage.endpoint_events")

ENDPOINT_EVENTS_TABLE = "endpoint_events"
EVENTS_HOURLY_TABLE = "events_hourly"
DEFAULT_QUERY_TIMEOUT_SECONDS = 5
DEFAULT_QUERY_THREADS = 2


def _utc_dt(value: Any, *, fallback: datetime | None = None) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            pass
    return fallback if fallback is not None else datetime.now(timezone.utc)


def _utc_iso(value: Any) -> str:
    if isinstance(value, datetime):
        dt = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value or "")


def normalize_ip(raw: Any) -> str:
    """Convert IPv4/IPv6 text (with optional :port) into a valid IPv6 literal for ClickHouse."""
    if not raw:
        return "::"
    text = str(raw).strip()
    if not text:
        return "::"
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "::"
    if isinstance(addr, ipaddress.IPv4Address):
        return f"::ffff:{addr}"
    return str(addr)


def canonical_event_type(collector_name: str | None) -> str:
    """Map InsiEDR collector names into concise normalized event types."""
    clean = str(collector_name or "unknown").strip().lower()
    base = clean
    for suffix in ("-monitor", "_monitor", "-collector", "_collector", "-watcher", "_watcher"):
        base = base.replace(suffix, "")
    mapping = {
        "process": "process",
        "file": "file",
        "file-integrity": "file",
        "file_integrity": "file",
        "usn": "file",
        "data-movement": "file",
        "data_movement": "file",
        "cloud-sync": "file",
        "removable-file": "file",
        "print": "print",
        "print-monitor": "print",
        "print_monitor": "print",
        "registry": "registry",
        "persistence": "registry",
        "devices": "usb",
        "device": "usb",
        "usb": "usb",
        "usb_devices": "usb",
        "window-summary": "window",
        "window_summary": "window",
        "network": "network",
        "http": "network",
        "browser": "network",
        "dns": "network",
        "logon": "logon",
        "tamper": "tamper",
        "lsass": "memory",
        "memory": "memory",
        "driver": "driver",
        "wmi": "wmi",
        "clipboard": "clipboard",
        "named-pipe": "ipc",
        "named_pipe": "ipc",
        "keystroke": "keystroke",
        "activity": "activity",
        "decoy": "decoy",
    }
    return mapping.get(base, base or "unknown")


def _clamp_uint(value: Any, maximum: int) -> int:
    try:
        ival = int(value or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, min(ival, maximum))


def _derive_severity(status: str, collector_name: str, item: Mapping[str, Any]) -> int:
    explicit = item.get("severity")
    if isinstance(explicit, (int, float)) and not isinstance(explicit, bool):
        return _clamp_uint(explicit, 100)
    low_status = (status or "").strip().lower()
    low_col = (collector_name or "").strip().lower()
    if low_status == "unsupported":
        return 10
    if low_col == "tamper" or low_status in ("critical", "tampered") or item.get("threat_triggered"):
        return 90
    if low_status in ("error", "failed", "alert"):
        return 70
    if item.get("unauthorized_usb_detected") or item.get("modifications_detected"):
        return 60
    return 10


def _bounded_json(obj: Any, max_bytes: int) -> str:
    try:
        encoded = json.dumps(obj, separators=(",", ":"), sort_keys=True, default=str)
    except Exception:
        encoded = "{}"
    raw = encoded.encode("utf-8")
    if len(raw) <= max_bytes:
        return encoded
    truncated = raw[: max(64, max_bytes - 64)].decode("utf-8", errors="ignore")
    return json.dumps({"_truncated": True, "preview": truncated}, separators=(",", ":"))


def _expand_collector_items(collector_result: Mapping[str, Any]) -> list[dict[str, Any]]:
    payload = collector_result.get("payload")
    if not isinstance(payload, Mapping):
        return [{}]
    for array_key in (
        "events",
        "transfers",
        "transitions",
        "integrity_events",
        "connections_sample",
        "persistence_entries",
        "usb_devices",
    ):
        items = payload.get(array_key)
        if isinstance(items, list) and items:
            expanded: list[dict[str, Any]] = []
            for item in items:
                if isinstance(item, Mapping):
                    merged = dict(item)
                    if "device_id" not in merged and payload.get("device_id"):
                        merged["device_id"] = payload.get("device_id")
                    if "correlation_id" not in merged and payload.get("correlation_id"):
                        merged["correlation_id"] = payload.get("correlation_id")
                    expanded.append(merged)
            if expanded:
                return expanded
    return [dict(payload)]


def normalize_collector_events(
    envelope: Mapping[str, Any],
    decrypted_payload: Mapping[str, Any],
    *,
    received_at: Any = None,
    store_plaintext: bool = False,
    max_payload_bytes: int = 16384,
) -> list[dict[str, Any]]:
    """Normalize an agent telemetry bundle into deterministic ClickHouse endpoint_events rows."""
    payload_id = str(decrypted_payload.get("payload_id") or envelope.get("payload_id") or "").strip()
    if not payload_id:
        raise ValueError("payload_id is required to generate deterministic event_id values")

    agent_id = str(decrypted_payload.get("agent_id") or "").strip()
    tenant_raw = decrypted_payload.get("tenant_id") or envelope.get("tenant_id")
    tenant_id = coerce_uuid("tenant", tenant_raw) if tenant_raw else DEFAULT_TENANT_UUID
    endpoint_id = coerce_uuid("endpoint", decrypted_payload.get("endpoint_id") or agent_id or "unknown")

    ingest_dt = _utc_dt(received_at)
    payload_collected_dt = _utc_dt(decrypted_payload.get("collected_at"), fallback=ingest_dt)
    user_name = str(decrypted_payload.get("username") or "")

    rows: list[dict[str, Any]] = []
    collector_ordinals: dict[str, int] = {}

    for col in decrypted_payload.get("collectors") or []:
        if not isinstance(col, Mapping):
            continue
        collector_name = str(col.get("collector") or "unknown")
        col_ord = collector_ordinals.get(collector_name, 0)
        collector_ordinals[collector_name] = col_ord + 1

        col_status = str(col.get("status") or "unknown")
        col_time = _utc_dt(col.get("collected_at"), fallback=payload_collected_dt)
        event_type = canonical_event_type(collector_name)

        for item_idx, item in enumerate(_expand_collector_items(col)):
            explicit_id = item.get("event_id") or (col.get("id") if item_idx == 0 else None)
            if explicit_id:
                try:
                    event_id = str(uuid.UUID(str(explicit_id)))
                except ValueError:
                    event_id = str(
                        uuid.uuid5(
                            uuid.NAMESPACE_OID,
                            f"{payload_id}:ee:{collector_name}:{col_ord}:{item_idx}",
                        )
                    )
            else:
                event_id = str(
                    uuid.uuid5(
                        uuid.NAMESPACE_OID,
                        f"{payload_id}:ee:{collector_name}:{col_ord}:{item_idx}",
                    )
                )

            item_time = _utc_dt(item.get("event_time") or item.get("timestamp"), fallback=col_time)
            action = str(
                item.get("event_action")
                or item.get("action")
                or item.get("operation")
                or col_status
                or "observed"
            ).lower()

            file_path = str(
                item.get("destination_path")
                or item.get("file_path")
                or item.get("path")
                or item.get("target")
                or ""
            )
            device_id = str(
                item.get("device_id")
                or item.get("physical_device_id")
                or item.get("serial_number")
                or item.get("usb_device_id")
                or ""
            )
            if not device_id and isinstance(item.get("usb_device_names"), list) and item["usb_device_names"]:
                device_id = str(item["usb_device_names"][0])

            safe_keys = (
                "transfer_id",
                "source_path",
                "source_sha256",
                "candidate_sources",
                "destination_path",
                "destination_volume",
                "destination_trust",
                "sensitivity_provenance",
                "observed_bytes",
                "bytes_delta_window",
                "operation_outcome",
                "unknown_transfers",
                "availability_status",
                "memory_status",
                "cpu_status",
                "relationship_basis",
                "mount_generation",
                "physical_device_id",
                "action",
                "volumes",
                "approved",
                "trust_state",
                "session_id",
                "session_type",
                "attribution_confidence",
                "window_id",
                "window_start_utc",
                "window_end_utc",
                "boot_generation",
                "config_version",
                "covered_duration_secs",
                "partial",
                "gap_reasons",
                "counters",
                "deltas",
                "latched_peaks",
                "latched_flags",
                "ending_gauges",
                "source_health",
                "means",
                "evidence_refs",
                "open_incident_ids",
                "source_quality",
                "feature_quality",
                "quality",
                "usb",
                "usb_connect_count",
                "usb_disconnect_count",
                "ending_connected",
                "ending_state_known",
                "transitions_count",
                "unauthorized_usb_detected",
                "etw_active",
                "total_dropped_events",
                "hub_lagged_events",
                "ioa_lagged_events",
                "coverage_gap",
                "last_gap_reason",
                "last_etw_event_at",
                "last_event_at",
                "collector_capabilities",
                "collector_manifest",
                "coverage_status",
                "reason",
                "availability_reason",
                "security_log_status",
                "security_log_gap_detected",
                "security_log_gap_reason",
                "print_jobs_status",
                "print_operational_log_enabled",
                "print_log_gap_detected",
                "gap_detected",
                "gap_reason",
                "outbound_monitoring_status",
                "browser_extension_status",
                "journal_gap_detected",
                "loss_intervals",
                "active_broker_sessions",
                "sampled_ipv4_tcp",
            )
            if store_plaintext:
                raw_body = item
            else:
                raw_body = {"_redacted": True, "collector": collector_name, "status": col_status}
                for key in safe_keys:
                    if key in item and item[key] is not None:
                        raw_body[key] = item[key]
            rows.append(
                {
                    "tenant_id": tenant_id,
                    "endpoint_id": endpoint_id,
                    "event_id": event_id,
                    "event_time": item_time,
                    "ingest_time": ingest_dt,
                    "event_type": event_type,
                    "event_action": action,
                    "severity": _derive_severity(col_status, collector_name, item),
                    "user_name": str(item.get("user_name") or item.get("username") or user_name),
                    "process_name": str(item.get("process_name") or item.get("name") or item.get("image") or ""),
                    "process_id": _clamp_uint(item.get("process_id") or item.get("pid"), 0xFFFFFFFF),
                    "parent_process_id": _clamp_uint(item.get("parent_process_id") or item.get("parent_pid") or item.get("ppid"), 0xFFFFFFFF),
                    "process_guid": str(item.get("process_guid") or ""),
                    "file_path": file_path,
                    "file_hash_sha256": str(item.get("file_hash_sha256") or item.get("sha256") or ""),
                    "src_ip": normalize_ip(item.get("src_ip") or item.get("local_ip")),
                    "dst_ip": normalize_ip(item.get("dst_ip") or item.get("dest_ip") or item.get("remote_ip")),
                    "dst_port": _clamp_uint(item.get("dst_port") or item.get("dest_port") or item.get("port"), 65535),
                    "device_id": device_id,
                    "correlation_id": str(item.get("correlation_id") or payload_id),
                    "schema_version": 1,
                    "payload_json": _bounded_json(raw_body, max_payload_bytes),
                }
            )

    return rows


class EndpointEventsBatchWriter:
    """Bounded ClickHouse batch writer targeting insiedr.endpoint_events (5k-20k rows / 1-5s)."""

    def __init__(
        self,
        insert_fn: Callable[[str, list[dict[str, Any]]], None],
        *,
        batch_size: int = 10000,
        flush_interval: float = 3.0,
        batch_bytes: int = 8 * 1024 * 1024,
        max_buffer_rows: int = 20000,
        max_buffer_bytes: int = 16 * 1024 * 1024,
        dlq_dir: str = "data/dlq",
        dlq_enabled: bool = True,
        store_plaintext: bool = False,
    ) -> None:
        if not 1 <= batch_size <= 20000:
            raise ValueError("batch_size must be between 1 and 20000")
        self.store_plaintext = store_plaintext
        self.batcher = ClickHouseBatcher(
            insert_fn=insert_fn,
            batch_size=batch_size,
            flush_interval=flush_interval,
            batch_bytes=batch_bytes,
            max_buffer_rows=max_buffer_rows,
            max_buffer_bytes=max_buffer_bytes,
            dlq_dir=dlq_dir,
            dlq_enabled=dlq_enabled,
        )

    def start(self) -> None:
        self.batcher.start()

    def stop(self) -> None:
        self.batcher.stop()

    def flush(self, *, raise_on_error: bool = True) -> None:
        self.batcher.flush_all(raise_on_error=raise_on_error)

    def enqueue_payload(
        self,
        envelope: Mapping[str, Any],
        decrypted_payload: Mapping[str, Any],
        *,
        received_at: Any = None,
    ) -> int:
        rows = normalize_collector_events(
            envelope,
            decrypted_payload,
            received_at=received_at,
            store_plaintext=self.store_plaintext,
        )
        if rows:
            self.batcher.add_many(ENDPOINT_EVENTS_TABLE, rows)
        return len(rows)

    def enqueue_rows(self, rows: list[dict[str, Any]]) -> int:
        if rows:
            self.batcher.add_many(ENDPOINT_EVENTS_TABLE, rows)
        return len(rows)


class EndpointEventsQueryService:
    """Tenant-scoped, keyset-paginated ClickHouse reader for endpoint_events & events_hourly."""

    def __init__(
        self,
        ch_storage: Any,
        *,
        max_execution_time: int = DEFAULT_QUERY_TIMEOUT_SECONDS,
        max_threads: int = DEFAULT_QUERY_THREADS,
    ) -> None:
        self.ch = ch_storage
        self.max_execution_time = int(max_execution_time)
        self.max_threads = int(max_threads)

    def _query(self, sql: str, params: dict[str, Any]) -> Any:
        settings = {
            "max_execution_time": self.max_execution_time,
            "max_threads": self.max_threads,
        }
        bounded_sql = (
            f"{sql} SETTINGS max_execution_time = {self.max_execution_time}, "
            f"max_threads = {self.max_threads}"
        )
        if hasattr(self.ch, "_query"):
            import inspect
            try:
                sig = inspect.signature(self.ch._query)
                if "settings" in sig.parameters:
                    return self.ch._query(bounded_sql, params, settings=settings)
            except (TypeError, ValueError):
                pass
            return self.ch._query(bounded_sql, params)
        client = getattr(self.ch, "_client", self.ch)
        return client.query(bounded_sql, parameters=params, settings=settings)

    def investigate_endpoint(
        self,
        *,
        tenant_id: str | uuid.UUID,
        endpoint_id: str | uuid.UUID,
        start_time: Any,
        end_time: Any,
        cursor: str | None = None,
        event_type: str | None = None,
        process_name: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Execute keyset-paginated endpoint investigation query (Section 6A)."""
        if not 1 <= int(limit) <= 100:
            raise ValueError("limit must be between 1 and 100")

        ten_uuid = coerce_uuid("tenant", tenant_id)
        ep_uuid = coerce_uuid("endpoint", endpoint_id)
        start_dt = _utc_dt(start_time)
        end_dt = _utc_dt(end_time)
        if start_dt >= end_dt:
            raise ValueError("start_time must precede end_time")

        fkey = filter_key(
            tenant_id=ten_uuid,
            endpoint_id=ep_uuid,
            start_time=start_dt.isoformat(),
            end_time=end_dt.isoformat(),
            event_type=event_type or "",
            process_name=process_name or "",
        )
        params: dict[str, Any] = {
            "tenant_id": ten_uuid,
            "endpoint_id": ep_uuid,
            "start": start_dt,
            "end": end_dt,
            "fetch_limit": int(limit) + 1,
        }
        clauses = [
            "tenant_id = toUUID(%(tenant_id)s)",
            "endpoint_id = toUUID(%(endpoint_id)s)",
            "event_time >= %(start)s",
            "event_time < %(end)s",
        ]
        if event_type:
            params["event_type"] = str(event_type).strip().lower()
            clauses.append("event_type = %(event_type)s")
        if process_name:
            params["process_name"] = str(process_name).strip()
            clauses.append("process_name = %(process_name)s")
        if cursor:
            cursor_time_str, cursor_id = decode_cursor(cursor, "endpoint_events", fkey)
            params["cursor_time"] = _utc_dt(cursor_time_str)
            params["cursor_id"] = cursor_id
            clauses.append(
                "(event_time < %(cursor_time)s OR (event_time = %(cursor_time)s AND event_id < toUUID(%(cursor_id)s)))"
            )

        sql = (
            "SELECT event_time, event_id, event_type, event_action, severity, "
            "process_name, process_id, file_path, device_id, correlation_id "
            f"FROM {ENDPOINT_EVENTS_TABLE} "
            "WHERE " + " AND ".join(clauses) + " "
            "ORDER BY event_time DESC, event_id DESC "
            "LIMIT %(fetch_limit)s"
        )
        res = self._query(sql, params)
        cols = list(getattr(res, "column_names", []) or [])
        rows = [dict(zip(cols, row)) for row in getattr(res, "result_rows", []) or []]

        has_more = len(rows) > limit
        page = rows[:limit]
        for row in page:
            row["event_id"] = str(row["event_id"])
            row["event_time"] = _utc_iso(row["event_time"])

        next_cursor = None
        if has_more and page:
            last = page[-1]
            next_cursor = encode_cursor("endpoint_events", fkey, last["event_time"], last["event_id"])

        return {
            "events": page,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "limit": limit,
            "window_end": _utc_iso(end_dt),
        }

    def get_event(
        self,
        *,
        tenant_id: str | uuid.UUID,
        endpoint_id: str | uuid.UUID,
        event_id: str | uuid.UUID,
        start_time: Any,
        end_time: Any,
        expand_window_seconds: int = 0,
    ) -> dict[str, Any] | None:
        """Fetch one event using tenant, endpoint, and bounded time window pruning (Section 6B)."""
        ten_uuid = coerce_uuid("tenant", tenant_id)
        ep_uuid = coerce_uuid("endpoint", endpoint_id)
        ev_uuid = str(uuid.UUID(str(event_id)))
        start_dt = _utc_dt(start_time) - timedelta(seconds=expand_window_seconds)
        end_dt = _utc_dt(end_time) + timedelta(seconds=max(expand_window_seconds, 0))
        if start_dt >= end_dt:
            end_dt = start_dt + timedelta(seconds=1)

        sql = (
            "SELECT tenant_id, endpoint_id, event_id, event_time, ingest_time, "
            "event_type, event_action, severity, user_name, process_name, process_id, "
            "parent_process_id, process_guid, file_path, file_hash_sha256, "
            "toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, dst_port, "
            "device_id, correlation_id, schema_version, payload_json "
            f"FROM {ENDPOINT_EVENTS_TABLE} "
            "WHERE tenant_id = toUUID(%(tenant_id)s) "
            "AND endpoint_id = toUUID(%(endpoint_id)s) "
            "AND event_time >= %(start)s "
            "AND event_time < %(end)s "
            "AND event_id = toUUID(%(event_id)s) "
            "LIMIT 1"
        )
        res = self._query(
            sql,
            {
                "tenant_id": ten_uuid,
                "endpoint_id": ep_uuid,
                "start": start_dt,
                "end": end_dt,
                "event_id": ev_uuid,
            },
        )
        rows = getattr(res, "result_rows", []) or []
        if not rows:
            return None
        record = dict(zip(res.column_names, rows[0]))
        for key in ("tenant_id", "endpoint_id", "event_id"):
            record[key] = str(record[key])
        for key in ("event_time", "ingest_time"):
            record[key] = _utc_iso(record[key])
        return record

    def investigate_usb_file_copy(
        self,
        *,
        tenant_id: str | uuid.UUID,
        endpoint_id: str | uuid.UUID,
        start_time: Any,
        end_time: Any,
        limit: int = 1000,
    ) -> dict[str, Any]:
        """Retrieve ordered USB + file events for removable-media copy correlation (Section 6C)."""
        if not 1 <= int(limit) <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        ten_uuid = coerce_uuid("tenant", tenant_id)
        ep_uuid = coerce_uuid("endpoint", endpoint_id)
        start_dt = _utc_dt(start_time)
        end_dt = _utc_dt(end_time)
        if start_dt >= end_dt:
            raise ValueError("start_time must precede end_time")

        sql = (
            "SELECT event_time, event_id, endpoint_id, user_name, event_type, event_action, "
            "process_name, file_path, device_id, correlation_id, payload_json "
            f"FROM {ENDPOINT_EVENTS_TABLE} "
            "WHERE tenant_id = toUUID(%(tenant_id)s) "
            "AND endpoint_id = toUUID(%(endpoint_id)s) "
            "AND event_time >= %(start)s "
            "AND event_time < %(end)s "
            "AND event_type IN ('usb', 'file') "
            "ORDER BY event_time ASC, event_id ASC "
            "LIMIT %(limit)s"
        )
        res = self._query(
            sql,
            {
                "tenant_id": ten_uuid,
                "endpoint_id": ep_uuid,
                "start": start_dt,
                "end": end_dt,
                "limit": int(limit),
            },
        )
        cols = list(getattr(res, "column_names", []) or [])
        events: list[dict[str, Any]] = []
        correlated: dict[str, dict[str, Any]] = {}
        transfers_by_id: dict[str, dict[str, Any]] = {}
        seen_arrivals: set[tuple[str, int]] = set()
        seen_removals: list[dict[str, Any]] = []
        distinct_usb_devices: set[str] = set()

        def _outcome_rank(outcome: str) -> int:
            low = (outcome or "").lower()
            if low in ("completed", "success", "canceled", "cancelled", "failed", "incomplete"):
                return 3
            if low in ("staged_for_sync", "unknown"):
                return 2
            if low in ("in_progress", "transfer_attempted"):
                return 1
            return 0

        for raw_row in getattr(res, "result_rows", []) or []:
            row = dict(zip(cols, raw_row))
            row["event_id"] = str(row["event_id"])
            row["endpoint_id"] = str(row["endpoint_id"])
            row["event_time"] = _utc_iso(row["event_time"])
            payload = {}
            if isinstance(row.get("payload_json"), str):
                try:
                    payload = json.loads(row["payload_json"])
                except ValueError:
                    payload = {}
            row["source_path"] = payload.get("source_path") or ""
            row["destination_path"] = payload.get("destination_path") or row.get("file_path") or ""
            row["operation_outcome"] = payload.get("operation_outcome") or payload.get("status") or row.get("event_action")
            row["transfer_id"] = payload.get("transfer_id") or ""
            row["observed_bytes"] = int(payload.get("observed_bytes") or 0)
            row["relationship_basis"] = payload.get("relationship_basis") or "unknown"
            row["destination_trust"] = payload.get("destination_trust") or payload.get("trust_state") or "unknown"
            row["sensitivity_provenance"] = payload.get("sensitivity_provenance") or "unclassified"
            events.append(row)

            dev_id = str(row.get("device_id") or payload.get("physical_device_id") or "").strip()
            if row["event_type"] == "usb" and dev_id and dev_id != "unknown":
                distinct_usb_devices.add(dev_id)
                act = str(payload.get("action") or row.get("event_action") or "").lower()
                mg = int(payload.get("mount_generation") or 0)
                if act == "arrival" or (act in ("connected", "mount") and mg >= 0):
                    seen_arrivals.add((dev_id, mg))
                elif act in ("removal", "removed", "disconnected"):
                    seen_removals.append({"device_id": dev_id, "mount_generation": mg, "event_time": row["event_time"]})

            if row["event_type"] == "file":
                tid = row["transfer_id"] or row["event_id"]
                existing = transfers_by_id.get(tid)
                cand = {
                    "transfer_id": tid,
                    "correlation_id": row.get("correlation_id") or "",
                    "user_name": row.get("user_name") or "",
                    "process_name": row.get("process_name") or "",
                    "device_id": dev_id or "unknown",
                    "source_path": row["source_path"],
                    "destination_path": row["destination_path"],
                    "observed_bytes": row["observed_bytes"],
                    "operation_outcome": str(row["operation_outcome"]).lower(),
                    "relationship_basis": row["relationship_basis"],
                    "destination_trust": row["destination_trust"],
                    "sensitivity_provenance": row["sensitivity_provenance"],
                    "last_event_time": row["event_time"],
                }
                if existing is None:
                    transfers_by_id[tid] = cand
                else:
                    if _outcome_rank(cand["operation_outcome"]) >= _outcome_rank(existing["operation_outcome"]):
                        existing["operation_outcome"] = cand["operation_outcome"]
                    existing["observed_bytes"] = max(existing["observed_bytes"], cand["observed_bytes"])
                    if cand["source_path"] and not existing["source_path"]:
                        existing["source_path"] = cand["source_path"]
                    if cand["destination_path"]:
                        existing["destination_path"] = cand["destination_path"]
                    existing["last_event_time"] = cand["last_event_time"]

            corr_id = str(row.get("correlation_id") or "")
            if corr_id:
                bucket = correlated.setdefault(
                    corr_id,
                    {"correlation_id": corr_id, "device_ids": set(), "event_types": set(), "files": []},
                )
                if dev_id:
                    bucket["device_ids"].add(dev_id)
                bucket["event_types"].add(row["event_type"])
                if row["destination_path"] and row["destination_path"] not in bucket["files"]:
                    bucket["files"].append(row["destination_path"])

        dedup_transfers = list(transfers_by_id.values())
        summaries = [
            {
                "correlation_id": c["correlation_id"],
                "device_ids": sorted(c["device_ids"]),
                "event_types": sorted(c["event_types"]),
                "files": c["files"],
                "has_usb_and_file": {"usb", "file"} <= c["event_types"],
            }
            for c in correlated.values()
        ]
        usb_summary = {
            "insertions": len(seen_arrivals),
            "removals": len(seen_removals),
            "distinct_devices": len(distinct_usb_devices),
            "completed_copies": sum(1 for t in dedup_transfers if t["operation_outcome"] in ("completed", "success")),
            "canceled_copies": sum(1 for t in dedup_transfers if t["operation_outcome"] in ("canceled", "cancelled", "incomplete")),
            "failed_copies": sum(1 for t in dedup_transfers if t["operation_outcome"] == "failed"),
            "unknown_copies": sum(1 for t in dedup_transfers if t["operation_outcome"] == "unknown"),
            "in_progress_copies": sum(1 for t in dedup_transfers if t["operation_outcome"] in ("in_progress", "transfer_attempted")),
        }
        return {
            "events": events,
            "correlations": summaries,
            "transfers": dedup_transfers,
            "usb_summary": usb_summary,
        }

    def hourly_summary(
        self,
        *,
        tenant_id: str | uuid.UUID,
        start_time: Any,
        end_time: Any,
        endpoint_id: str | uuid.UUID | None = None,
    ) -> list[dict[str, Any]]:
        """Query pre-aggregated SummingMergeTree events_hourly table (Section 5)."""
        ten_uuid = coerce_uuid("tenant", tenant_id)
        start_dt = _utc_dt(start_time)
        end_dt = _utc_dt(end_time)
        if start_dt >= end_dt:
            raise ValueError("start_time must precede end_time")

        params: dict[str, Any] = {
            "tenant_id": ten_uuid,
            "start": start_dt,
            "end": end_dt,
        }
        clauses = [
            "tenant_id = toUUID(%(tenant_id)s)",
            "hour >= %(start)s",
            "hour < %(end)s",
        ]
        if endpoint_id:
            params["endpoint_id"] = coerce_uuid("endpoint", endpoint_id)
            clauses.append("endpoint_id = toUUID(%(endpoint_id)s)")

        sql = (
            "SELECT hour, event_type, sum(event_count) AS total "
            f"FROM {EVENTS_HOURLY_TABLE} "
            "WHERE " + " AND ".join(clauses) + " "
            "GROUP BY hour, event_type "
            "ORDER BY hour DESC, event_type ASC"
        )
        res = self._query(sql, params)
        rows = getattr(res, "result_rows", []) or []
        return [
            {"hour": _utc_iso(r[0]), "event_type": str(r[1]), "total": int(r[2])}
            for r in rows
        ]
