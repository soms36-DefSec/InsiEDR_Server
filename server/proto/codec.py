"""Protobuf serialization/deserialization codecs and Ed25519 config verification."""
from __future__ import annotations

import json
import struct
import uuid
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from google.protobuf.message import DecodeError as ProtoDecodeError

from server.ingestion.models import (
    PiggybackedHeartbeat,
    PiggybackedHostMetrics,
    PiggybackedTaskResult,
    TelemetryBatch,
    TelemetryEvent,
)
from server.proto import alert_pb2, config_pb2, telemetry_pb2
from shared.crypto_utils import b64decode, b64encode


def _ns_to_datetime(ns: int) -> datetime:
    if not ns:
        return datetime.now(timezone.utc)
    secs, rem_ns = divmod(ns, 1_000_000_000)
    return datetime.fromtimestamp(secs, tz=timezone.utc).replace(microsecond=rem_ns // 1000)


def _datetime_to_ns(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1_000_000_000)


def _merge_extra_json(target: dict[str, Any], extra_bytes: bytes) -> None:
    if not extra_bytes:
        return
    try:
        parsed = json.loads(extra_bytes.decode("utf-8"))
        if isinstance(parsed, dict):
            target.update(parsed)
    except Exception:
        pass


def _put_non_empty(target: dict[str, Any], key: str, val: str) -> None:
    if val:
        target[key] = val


_NETWORK_COUNTERS = frozenset({
    "connections_opened", "connections_closed", "rx_bytes_delta", "tx_bytes_delta",
    "ending_active_connections", "listening_sockets_count",
})
_DNS_COUNTERS = frozenset({"tunneling_detected", "total_queries_captured"})
_REGISTRY_COUNTERS = frozenset({"entries_added", "entries_removed", "entries_modified", "modifications_detected"})


def _residual_extra_json(
    payload: dict[str, Any], consumed: set[str], counters: frozenset[str] = frozenset()
) -> bytes:
    # Retain explicit JSON nulls so proto3 default values (0 / 0.0 / false) never overwrite them on decode.
    # A missing counter gets a null for the same reason, as in the agent's proto.rs.
    residual = {k: v for k, v in payload.items() if k not in consumed or v is None}
    residual.update((k, None) for k in counters if k not in payload)
    if not residual:
        return b""
    return json.dumps(residual, separators=(",", ":"), default=str).encode("utf-8")


def _extract_event_payload(ev: telemetry_pb2.TelemetryEventProto) -> dict[str, Any]:
    which = ev.WhichOneof("payload")
    out: dict[str, Any] = {}

    if which == "process":
        p = ev.process
        _merge_extra_json(out, p.extra_json)
        if "processes" not in out:
            # Beside `events` the per-item fields are not sent, so a zero there is only the proto3 default.
            single = "events" not in out
            if p.pid or single:
                out.setdefault("pid", p.pid)
            if p.parent_pid or single:
                out.setdefault("parent_pid", p.parent_pid)
            if p.process_guid:
                out.setdefault("process_guid", p.process_guid)
            if p.name:
                out.setdefault("name", p.name)
            if p.image_path:
                out.setdefault("image_path", p.image_path)
            if p.command_line:
                out.setdefault("command_line", p.command_line)
            if p.cmd_redacted:
                out.setdefault("cmd_redacted", True)
            if p.user_sid:
                out.setdefault("user_sid", p.user_sid)
            if p.user_name:
                out.setdefault("user_name", p.user_name)
            if p.session_id:
                out.setdefault("session_id", p.session_id)
            if p.session_type:
                out.setdefault("session_type", p.session_type)
            if p.signature_status:
                out.setdefault("signature_status", p.signature_status)
            if p.source:
                out.setdefault("source", p.source)
            if p.action:
                out.setdefault("action", p.action)
            if p.exit_code:
                out.setdefault("exit_code", p.exit_code)
        if p.process_count:
            out.setdefault("process_count", p.process_count)
        return out

    if which == "network":
        n = ev.network
        _merge_extra_json(out, n.extra_json)
        if "flow_events" not in out and "connections_sample" not in out:
            if n.action:
                out.setdefault("action", n.action)
            if n.family:
                out.setdefault("family", n.family)
            if n.local_addr:
                out.setdefault("local_addr", n.local_addr)
            if n.remote_addr:
                out.setdefault("remote_addr", n.remote_addr)
            if n.pid:
                out.setdefault("pid", n.pid)
            if n.process_name:
                out.setdefault("process_name", n.process_name)
            if n.process_guid:
                out.setdefault("process_guid", n.process_guid)
            if n.user_name:
                out.setdefault("user_name", n.user_name)
            if n.session_id:
                out.setdefault("session_id", n.session_id)
        out.setdefault("connections_opened", n.connections_opened)
        out.setdefault("connections_closed", n.connections_closed)
        out.setdefault("rx_bytes_delta", n.rx_bytes_delta)
        out.setdefault("tx_bytes_delta", n.tx_bytes_delta)
        out.setdefault("ending_active_connections", n.ending_active_connections)
        out.setdefault("listening_sockets_count", n.listening_sockets_count)
        return out

    if which == "dns":
        d = ev.dns
        _merge_extra_json(out, d.extra_json)
        if "recent_queries" not in out:
            single = "events" not in out
            if d.query_name:
                out.setdefault("query_name", d.query_name)
            if d.query_type or single:
                out.setdefault("query_type", d.query_type)
            if d.query_results:
                out.setdefault("query_results", d.query_results)
            if d.status or single:
                out.setdefault("status", d.status)
            if d.failed or single:
                out.setdefault("failed", bool(d.failed))
            if d.pid:
                out.setdefault("pid", d.pid)
            if d.process_name:
                out.setdefault("process_name", d.process_name)
            if d.process_guid:
                out.setdefault("process_guid", d.process_guid)
            if d.user_name:
                out.setdefault("user_name", d.user_name)
            if d.session_id:
                out.setdefault("session_id", d.session_id)
            if d.suspicious or single:
                out.setdefault("suspicious", bool(d.suspicious))
        out.setdefault("tunneling_detected", bool(d.tunneling_detected))
        out.setdefault("total_queries_captured", d.total_queries_captured)
        return out

    if which == "file":
        f = ev.file
        _merge_extra_json(out, f.extra_json)
        if "integrity_events" not in out and "events" not in out:
            if f.op:
                out.setdefault("op", f.op)
            if f.path:
                out.setdefault("path", f.path)
            if f.new_path:
                out.setdefault("new_path", f.new_path)
            if f.sha256:
                out.setdefault("sha256", f.sha256)
            if f.old_sha256:
                out.setdefault("old_sha256", f.old_sha256)
            if f.target_type:
                out.setdefault("target_type", f.target_type)
            if f.pid:
                out.setdefault("pid", f.pid)
            if f.process_name:
                out.setdefault("process_name", f.process_name)
            if f.bytes_delta:
                out.setdefault("bytes_delta", f.bytes_delta)
            if f.total_bytes:
                out.setdefault("total_bytes", f.total_bytes)
            if f.channel:
                out.setdefault("channel", f.channel)
            if f.sensitivity_tag:
                out.setdefault("sensitivity_tag", f.sensitivity_tag)
        return out

    if which == "registry":
        r = ev.registry
        _merge_extra_json(out, r.extra_json)
        if "changes" not in out and "persistence_entries" not in out:
            if r.action:
                out.setdefault("action", r.action)
            if r.kind:
                out.setdefault("kind", r.kind)
            if r.key_path:
                out.setdefault("key_path", r.key_path)
            if r.value_name:
                out.setdefault("value_name", r.value_name)
            if r.value_data:
                out.setdefault("value_data", r.value_data)
            if r.old_value_data:
                out.setdefault("old_value_data", r.old_value_data)
        out.setdefault("entries_added", r.entries_added)
        out.setdefault("entries_removed", r.entries_removed)
        out.setdefault("entries_modified", r.entries_modified)
        out.setdefault("modifications_detected", bool(r.modifications_detected))
        return out

    if which == "keystroke":
        k = ev.keystroke
        _merge_extra_json(out, k.extra_json)
        if k.session_id:
            out.setdefault("session_id", k.session_id)
        if k.username:
            out.setdefault("username", k.username)
        out.setdefault("keystroke_timings", [[p.dwell_ms, p.flight_ms] for p in k.timings])
        out.setdefault("backspace_count", k.backspace_count)
        out.setdefault("total_keys_sampled", k.total_keys_sampled)
        out.setdefault("mean_dwell_time_ms", k.mean_dwell_time_ms)
        out.setdefault("std_dwell_time_ms", k.std_dwell_time_ms)
        out.setdefault("mean_flight_time_ms", k.mean_flight_time_ms)
        out.setdefault("std_flight_time_ms", k.std_flight_time_ms)
        out.setdefault("typing_speed_cpm", k.typing_speed_cpm)
        out.setdefault("backspace_ratio", k.backspace_ratio)
        return out

    if which == "alert":
        a = ev.alert
        if a.context_json:
            try:
                parsed = json.loads(a.context_json)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
        sev_name = alert_pb2.AlertSeverity.Name(a.severity).replace("ALERT_SEVERITY_", "").lower()
        return {
            "alert_id": a.alert_id,
            "host_id": a.host_id,
            "severity": sev_name,
            "mitre_technique": a.mitre_technique,
            "rule_id": a.rule_id,
            "rule_name": a.rule_name,
            "offending_pid": a.offending_pid,
            "process_name": a.process_name,
            "evidence": a.evidence,
            "action_taken": a.action_taken,
            "containment_success": bool(a.containment_success),
        }

    if which == "generic" and ev.generic.json_bytes:
        try:
            parsed = json.loads(ev.generic.json_bytes.decode("utf-8"))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

    return out


def wire_envelope_proto_to_dict(raw_bytes: bytes) -> tuple[dict[str, Any], str]:
    """Decode a serialized WireEnvelopeProto into the server's envelope dictionary."""
    pb = telemetry_pb2.WireEnvelopeProto()
    try:
        pb.ParseFromString(raw_bytes)
    except ProtoDecodeError as exc:
        raise ValueError(f"Invalid WireEnvelopeProto wire format: {exc}") from exc
    if not pb.payload_id or not pb.scheme:
        raise ValueError("Invalid WireEnvelopeProto: missing payload_id or scheme")

    env: dict[str, Any] = {
        "protocol_version": pb.protocol_version or "2.0",
        "scheme": pb.scheme,
        "key_id": pb.key_id,
        "payload_id": pb.payload_id,
        "created_at": pb.created_at,
        "nonce": b64encode(pb.nonce),
        "ciphertext": b64encode(pb.ciphertext),
    }
    if pb.encapped_key:
        env["encapped_key"] = b64encode(pb.encapped_key)
    if pb.compression:
        env["compression"] = pb.compression
    content_format = pb.content_format or "protobuf"
    return env, content_format


def dict_to_wire_envelope_proto_bytes(envelope: dict[str, Any], *, content_format: str = "protobuf") -> bytes:
    """Encode an envelope dictionary into WireEnvelopeProto binary bytes."""
    pb = telemetry_pb2.WireEnvelopeProto(
        protocol_version=str(envelope.get("protocol_version") or "2.0"),
        scheme=str(envelope.get("scheme") or ""),
        key_id=str(envelope.get("key_id") or ""),
        payload_id=str(envelope.get("payload_id") or ""),
        created_at=str(envelope.get("created_at") or ""),
        nonce=b64decode(str(envelope.get("nonce") or "")) if envelope.get("nonce") else b"",
        ciphertext=b64decode(str(envelope.get("ciphertext") or "")) if envelope.get("ciphertext") else b"",
        encapped_key=b64decode(str(envelope["encapped_key"])) if envelope.get("encapped_key") else b"",
        compression=str(envelope.get("compression") or ""),
        content_format=content_format,
    )
    return pb.SerializeToString()


def telemetry_batch_proto_to_model(raw_bytes: bytes) -> TelemetryBatch:
    """Decode a serialized TelemetryBatchProto into a validated Pydantic TelemetryBatch."""
    pb = telemetry_pb2.TelemetryBatchProto()
    try:
        pb.ParseFromString(raw_bytes)
    except ProtoDecodeError as exc:
        raise ValueError(f"Invalid TelemetryBatchProto wire format: {exc}") from exc

    if not pb.batch_id or not pb.endpoint_id:
        raise ValueError("Invalid TelemetryBatchProto: missing batch_id or endpoint_id")

    events: list[TelemetryEvent] = []
    for ev_pb in pb.events:
        hdr = ev_pb.header
        ev_uuid_str = hdr.event_uuid or str(uuid.uuid4())
        ev_uuid = uuid.UUID(ev_uuid_str)
        ev_time = _ns_to_datetime(hdr.timestamp_ns)
        priority = hdr.priority if hdr.priority in ("critical", "normal", "background") else "normal"
        status = hdr.status if hdr.status in ("success", "failed", "critical", "unsupported") else None

        quality = None
        if ev_pb.HasField("quality"):
            quality = {
                "exact": bool(ev_pb.quality.exact),
                "partial": bool(ev_pb.quality.partial),
                "elevated": bool(ev_pb.quality.elevated),
                "heuristic": bool(ev_pb.quality.heuristic),
            }
        feature_quality = dict(ev_pb.feature_quality) if ev_pb.feature_quality else None
        error = None
        if ev_pb.HasField("error") and (ev_pb.error.error_type or ev_pb.error.message):
            error = {"type": ev_pb.error.error_type, "message": ev_pb.error.message}

        payload_dict = _extract_event_payload(ev_pb)
        events.append(
            TelemetryEvent(
                event_id=ev_uuid,
                sequence=hdr.sequence,
                event_time=ev_time,
                event_type=hdr.event_type or "unknown",
                event_action=hdr.event_action or "collected",
                priority=priority,  # type: ignore[arg-type]
                status=status,  # type: ignore[arg-type]
                user_name=hdr.user_name or None,
                process_name=hdr.process_name or None,
                quality=quality,
                feature_quality=feature_quality,
                error=error,
                payload=payload_dict,
            )
        )

    heartbeat = None
    if pb.HasField("heartbeat"):
        hb_pb = pb.heartbeat
        metrics = None
        if hb_pb.HasField("metrics"):
            m_pb = hb_pb.metrics
            metrics = PiggybackedHostMetrics(
                cpu_percent=m_pb.cpu_percent if m_pb.has_cpu_percent else None,
                cpu_status=m_pb.cpu_status or "unavailable",
                memory_mb=m_pb.memory_mb if m_pb.has_memory_mb else None,
                memory_status=m_pb.memory_status or "unavailable",
                spool_queue_depth=m_pb.spool_queue_depth,
            )
        heartbeat = PiggybackedHeartbeat(
            hostname=hb_pb.hostname or None,
            ip_address=hb_pb.ip_address or None,
            agent_version=hb_pb.agent_version or None,
            status=hb_pb.status or "healthy",
            metrics=metrics,
            config_version=hb_pb.config_version or None,
        )

    task_results = None
    if pb.task_results:
        task_results = [
            PiggybackedTaskResult(
                agent_id=tr.agent_id or None,
                task_id=tr.task_id,
                status=tr.status or "unknown",
                exit_code=tr.exit_code,
                message=tr.message,
                timestamp=tr.timestamp or None,
            )
            for tr in pb.task_results
        ]

    batch_priority = pb.priority if pb.priority in ("critical", "normal", "background") else "normal"
    return TelemetryBatch(
        schema_version=1 if pb.schema_version in (0, 1) else pb.schema_version,  # type: ignore[arg-type]
        batch_id=uuid.UUID(pb.batch_id),
        endpoint_id=pb.endpoint_id,
        agent_epoch=pb.agent_epoch or "epoch-1",
        hostname=pb.hostname or None,
        username=pb.username or None,
        sequence_start=pb.sequence_start,
        sequence_end=pb.sequence_end,
        event_count=pb.event_count or len(events),
        priority=batch_priority,  # type: ignore[arg-type]
        events=events,
        heartbeat=heartbeat,
        task_results=task_results,
    )


def telemetry_batch_model_to_proto_bytes(batch: TelemetryBatch) -> bytes:
    """Encode a Pydantic TelemetryBatch into TelemetryBatchProto binary bytes."""
    host_id = batch.hostname or batch.endpoint_id
    pb_events: list[telemetry_pb2.TelemetryEventProto] = []
    for ev in batch.events:
        ts_ns = _datetime_to_ns(ev.event_time)
        hdr = telemetry_pb2.EventHeader(
            host_id=host_id,
            timestamp_ns=ts_ns,
            schema_version=1,
            event_uuid=str(ev.event_id),
            sequence=ev.sequence,
            event_type=ev.event_type,
            event_action=ev.event_action,
            priority=ev.priority,
            status=ev.status or "",
            user_name=ev.user_name or "",
            process_name=ev.process_name or "",
        )
        ev_kwargs: dict[str, Any] = {"header": hdr}
        if ev.quality:
            ev_kwargs["quality"] = telemetry_pb2.QualityFlagsProto(
                exact=bool(ev.quality.get("exact", False)),
                partial=bool(ev.quality.get("partial", False)),
                elevated=bool(ev.quality.get("elevated", False)),
                heuristic=bool(ev.quality.get("heuristic", False)),
            )
        if ev.feature_quality:
            ev_kwargs["feature_quality"] = ev.feature_quality
        if ev.error:
            ev_kwargs["error"] = telemetry_pb2.CollectorErrorProto(
                error_type=str(ev.error.get("type") or ""),
                message=str(ev.error.get("message") or ""),
            )

        norm = ev.event_type.strip().lower()
        p = ev.payload or {}
        if norm in ("process-watcher", "process"):
            ev_kwargs["process"] = telemetry_pb2.ProcessEvent(
                pid=int(p.get("pid") or 0),
                parent_pid=int(p.get("parent_pid") or p.get("ppid") or 0),
                process_guid=str(p.get("process_guid") or ""),
                name=str(p.get("name") or p.get("process_name") or ""),
                image_path=str(p.get("image_path") or ""),
                command_line=str(p.get("command_line") or p.get("cmd") or ""),
                cmd_redacted=bool(p.get("cmd_redacted", False)),
                user_sid=str(p.get("user_sid") or ""),
                user_name=str(p.get("user_name") or ""),
                session_id=int(p.get("session_id") or 0),
                session_type=str(p.get("session_type") or ""),
                signature_status=str(p.get("signature_status") or ""),
                source=str(p.get("source") or ""),
                action=str(p.get("action") or ""),
                exit_code=int(p.get("exit_code") or 0),
                process_count=int(p.get("process_count") or 0),
                extra_json=_residual_extra_json(
                    p,
                    {
                        "pid", "parent_pid", "ppid", "process_guid", "name", "process_name",
                        "image_path", "command_line", "cmd", "cmd_redacted", "user_sid",
                        "user_name", "session_id", "session_type", "signature_status",
                        "source", "action", "exit_code", "process_count",
                    },
                ),
            )
        elif norm in ("network", "network-monitor"):
            ev_kwargs["network"] = telemetry_pb2.NetworkEvent(
                action=str(p.get("action") or ""),
                family=str(p.get("family") or ""),
                local_addr=str(p.get("local_addr") or ""),
                remote_addr=str(p.get("remote_addr") or ""),
                pid=int(p.get("pid") or 0),
                process_name=str(p.get("process_name") or ""),
                process_guid=str(p.get("process_guid") or ""),
                user_name=str(p.get("user_name") or ""),
                session_id=int(p.get("session_id") or 0),
                connections_opened=int(p.get("connections_opened") or 0),
                connections_closed=int(p.get("connections_closed") or 0),
                rx_bytes_delta=int(p.get("rx_bytes_delta") or 0),
                tx_bytes_delta=int(p.get("tx_bytes_delta") or 0),
                ending_active_connections=int(p.get("ending_active_connections") or 0),
                listening_sockets_count=int(p.get("listening_sockets_count") or 0),
                extra_json=_residual_extra_json(
                    p,
                    {
                        "action", "family", "local_addr", "remote_addr", "pid", "process_name",
                        "process_guid", "user_name", "session_id", "connections_opened",
                        "connections_closed", "rx_bytes_delta", "tx_bytes_delta",
                        "ending_active_connections", "listening_sockets_count",
                    },
                    _NETWORK_COUNTERS,
                ),
            )
        elif norm in ("dns-monitor", "dns"):
            ev_kwargs["dns"] = telemetry_pb2.DnsEvent(
                query_name=str(p.get("query_name") or p.get("name") or ""),
                query_type=int(p.get("query_type") or p.get("type") or 0),
                query_results=str(p.get("query_results") or p.get("results") or ""),
                status=int(p.get("status") or 0),
                failed=bool(p.get("failed", False)),
                pid=int(p.get("pid") or 0),
                process_name=str(p.get("process_name") or ""),
                process_guid=str(p.get("process_guid") or ""),
                user_name=str(p.get("user_name") or ""),
                session_id=int(p.get("session_id") or 0),
                suspicious=bool(p.get("suspicious", False)),
                tunneling_detected=bool(p.get("tunneling_detected", False)),
                total_queries_captured=int(p.get("total_queries_captured") or 0),
                extra_json=_residual_extra_json(
                    p,
                    {
                        "query_name", "name", "query_type", "type", "query_results", "results",
                        "status", "failed", "pid", "process_name", "process_guid", "user_name",
                        "session_id", "suspicious", "tunneling_detected", "total_queries_captured",
                    },
                    _DNS_COUNTERS,
                ),
            )
        elif norm in ("file-integrity-monitor", "file", "usn-monitor", "data-movement"):
            ev_kwargs["file"] = telemetry_pb2.FileEvent(
                op=str(p.get("op") or ""),
                path=str(p.get("path") or ""),
                new_path=str(p.get("new_path") or ""),
                sha256=str(p.get("sha256") or ""),
                old_sha256=str(p.get("old_sha256") or ""),
                target_type=str(p.get("target_type") or ""),
                pid=int(p.get("pid") or 0),
                process_name=str(p.get("process_name") or ""),
                bytes_delta=int(p.get("bytes_delta") or 0),
                total_bytes=int(p.get("total_bytes") or 0),
                channel=str(p.get("channel") or ""),
                sensitivity_tag=str(p.get("sensitivity_tag") or ""),
                extra_json=_residual_extra_json(
                    p,
                    {
                        "op", "path", "new_path", "sha256", "old_sha256", "target_type",
                        "pid", "process_name", "bytes_delta", "total_bytes", "channel",
                        "sensitivity_tag",
                    },
                ),
            )
        elif norm in ("persistence-monitor", "registry"):
            ev_kwargs["registry"] = telemetry_pb2.RegistryEvent(
                action=str(p.get("action") or ""),
                kind=str(p.get("kind") or ""),
                key_path=str(p.get("key_path") or p.get("path") or p.get("target") or ""),
                value_name=str(p.get("value_name") or p.get("name") or ""),
                value_data=str(p.get("value_data") or p.get("value") or p.get("command") or ""),
                old_value_data=str(p.get("old_value_data") or p.get("old_value") or ""),
                entries_added=int(p.get("entries_added") or 0),
                entries_removed=int(p.get("entries_removed") or 0),
                entries_modified=int(p.get("entries_modified") or 0),
                modifications_detected=bool(p.get("modifications_detected", False)),
                extra_json=_residual_extra_json(
                    p,
                    {
                        "action", "kind", "key_path", "path", "target", "value_name", "name",
                        "value_data", "value", "command", "old_value_data", "old_value",
                        "entries_added", "entries_removed", "entries_modified",
                        "modifications_detected",
                    },
                    _REGISTRY_COUNTERS,
                ),
            )
        elif norm in ("keystroke-biometrics", "keystroke-collector", "keystroke"):
            timings = [
                telemetry_pb2.KeystrokePair(dwell_ms=float(pair[0]), flight_ms=float(pair[1]))
                for pair in (p.get("keystroke_timings") or [])
                if isinstance(pair, (list, tuple)) and len(pair) == 2
            ]
            ev_kwargs["keystroke"] = telemetry_pb2.KeystrokeDynamics(
                session_id=int(p.get("session_id") or 0),
                username=str(p.get("username") or ""),
                timings=timings,
                backspace_count=int(p.get("backspace_count") or 0),
                total_keys_sampled=int(p.get("total_keys_sampled") or 0),
                mean_dwell_time_ms=float(p.get("mean_dwell_time_ms") or 0.0),
                std_dwell_time_ms=float(p.get("std_dwell_time_ms") or 0.0),
                mean_flight_time_ms=float(p.get("mean_flight_time_ms") or 0.0),
                std_flight_time_ms=float(p.get("std_flight_time_ms") or 0.0),
                typing_speed_cpm=float(p.get("typing_speed_cpm") or 0.0),
                backspace_ratio=float(p.get("backspace_ratio") or 0.0),
                extra_json=_residual_extra_json(
                    p,
                    {
                        "session_id", "username", "keystroke_timings", "backspace_count",
                        "total_keys_sampled", "mean_dwell_time_ms", "std_dwell_time_ms",
                        "mean_flight_time_ms", "std_flight_time_ms", "typing_speed_cpm",
                        "backspace_ratio",
                    },
                ),
            )
        elif norm in ("ioa-alerts", "alert"):
            sev_map = {
                "info": alert_pb2.ALERT_SEVERITY_INFO,
                "low": alert_pb2.ALERT_SEVERITY_LOW,
                "medium": alert_pb2.ALERT_SEVERITY_MEDIUM,
                "high": alert_pb2.ALERT_SEVERITY_HIGH,
                "critical": alert_pb2.ALERT_SEVERITY_CRITICAL,
            }
            ev_kwargs["alert"] = alert_pb2.AlertPayload(
                alert_id=str(p.get("alert_id") or ev.event_id),
                host_id=host_id,
                timestamp_ns=ts_ns,
                severity=sev_map.get(str(p.get("severity") or "high").lower(), alert_pb2.ALERT_SEVERITY_HIGH),
                mitre_technique=str(p.get("mitre_technique") or ""),
                rule_id=str(p.get("rule_id") or ""),
                rule_name=str(p.get("rule_name") or ""),
                offending_pid=int(p.get("offending_pid") or p.get("pid") or 0),
                process_name=str(p.get("process_name") or ""),
                evidence=str(p.get("evidence") or ""),
                action_taken=str(p.get("action_taken") or ""),
                containment_success=bool(p.get("containment_success", False)),
                context_json=json.dumps(p, separators=(",", ":"), default=str),
            )
        else:
            ev_kwargs["generic"] = telemetry_pb2.GenericCollectorPayload(
                json_bytes=json.dumps(p, separators=(",", ":"), default=str).encode("utf-8")
            )

        pb_events.append(telemetry_pb2.TelemetryEventProto(**ev_kwargs))

    batch_kwargs: dict[str, Any] = {
        "schema_version": batch.schema_version,
        "batch_id": str(batch.batch_id),
        "endpoint_id": batch.endpoint_id,
        "agent_epoch": batch.agent_epoch,
        "hostname": batch.hostname or "",
        "username": batch.username or "",
        "sequence_start": batch.sequence_start,
        "sequence_end": batch.sequence_end,
        "event_count": batch.event_count,
        "priority": batch.priority,
        "events": pb_events,
        "created_at_ns": _datetime_to_ns(batch.events[0].event_time) if batch.events else 0,
    }
    if batch.heartbeat is not None:
        hb = batch.heartbeat
        m_pb = None
        if hb.metrics is not None:
            m_pb = telemetry_pb2.HostMetricsProto(
                has_cpu_percent=hb.metrics.cpu_percent is not None,
                cpu_percent=float(hb.metrics.cpu_percent or 0.0),
                cpu_status=hb.metrics.cpu_status,
                has_memory_mb=hb.metrics.memory_mb is not None,
                memory_mb=float(hb.metrics.memory_mb or 0.0),
                memory_status=hb.metrics.memory_status,
                spool_queue_depth=hb.metrics.spool_queue_depth,
            )
        batch_kwargs["heartbeat"] = telemetry_pb2.PiggybackedHeartbeatProto(
            hostname=hb.hostname or "",
            ip_address=hb.ip_address or "",
            agent_version=hb.agent_version or "",
            status=hb.status,
            metrics=m_pb,
            config_version=hb.config_version or "",
        )
    if batch.task_results:
        batch_kwargs["task_results"] = [
            telemetry_pb2.TaskResultProto(
                agent_id=tr.agent_id or "",
                task_id=tr.task_id,
                status=tr.status,
                exit_code=tr.exit_code,
                message=tr.message,
                timestamp=tr.timestamp or "",
            )
            for tr in batch.task_results
        ]
    return telemetry_pb2.TelemetryBatchProto(**batch_kwargs).SerializeToString()


CONFIG_SIGNATURE_DOMAIN = b"insiedr.config.envelope.v1\x00"


def _len_prefix(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def config_signing_transcript(envelope: config_pb2.ConfigEnvelope) -> bytes:
    """Build the domain-separated canonical signing transcript covering ConfigEnvelope headers and payload."""
    return b"".join(
        [
            CONFIG_SIGNATURE_DOMAIN,
            struct.pack(">Iiq", int(envelope.schema_version), int(envelope.direction), int(envelope.timestamp_ns)),
            _len_prefix(envelope.envelope_id.encode("utf-8")),
            _len_prefix(envelope.host_id.encode("utf-8")),
            _len_prefix(envelope.signer_key_id.encode("utf-8")),
            _len_prefix(bytes(envelope.payload_bytes)),
        ]
    )


def sign_config_envelope_ed25519(
    *,
    envelope_id: str,
    host_id: str,
    direction: int,
    signer_key_id: str,
    private_key: ed25519.Ed25519PrivateKey,
    config_payload: config_pb2.ConfigPayload | None = None,
    pull_request: config_pb2.ConfigPullRequest | None = None,
    timestamp_ns: int | None = None,
) -> config_pb2.ConfigEnvelope:
    """Create and sign a ConfigEnvelope binding metadata, direction, and payload_bytes."""
    if config_payload is not None and pull_request is not None:
        raise ValueError("Only one of config_payload or pull_request may be provided")
    if config_payload is not None:
        if direction != config_pb2.CONFIG_DIRECTION_PUSH:
            raise ValueError("config_payload requires CONFIG_DIRECTION_PUSH")
        payload_bytes = config_payload.SerializeToString(deterministic=True)
        body_kwargs: dict[str, Any] = {"config_payload": config_payload}
    elif pull_request is not None:
        if direction != config_pb2.CONFIG_DIRECTION_PULL:
            raise ValueError("pull_request requires CONFIG_DIRECTION_PULL")
        payload_bytes = pull_request.SerializeToString(deterministic=True)
        body_kwargs = {"pull_request": pull_request}
    else:
        raise ValueError("Either config_payload or pull_request must be provided")

    ts_ns = max(1, int(timestamp_ns if timestamp_ns is not None else datetime.now(timezone.utc).timestamp() * 1_000_000_000))
    envelope = config_pb2.ConfigEnvelope(
        schema_version=1,
        envelope_id=envelope_id,
        host_id=host_id,
        direction=direction,
        timestamp_ns=ts_ns,
        signer_key_id=signer_key_id,
        payload_bytes=payload_bytes,
        ed25519_signature=b"",
        **body_kwargs,
    )
    envelope.ed25519_signature = private_key.sign(config_signing_transcript(envelope))
    return envelope


def verify_config_envelope_ed25519(
    envelope: config_pb2.ConfigEnvelope,
    public_key: ed25519.Ed25519PublicKey | bytes,
) -> bool:
    """Verify Ed25519 signature over full ConfigEnvelope metadata and require a matching typed body."""
    pub = (
        ed25519.Ed25519PublicKey.from_public_bytes(public_key)
        if isinstance(public_key, (bytes, bytearray))
        else public_key
    )
    if envelope.schema_version != 1:
        return False
    if not envelope.envelope_id or not envelope.host_id or not envelope.signer_key_id:
        return False
    if envelope.timestamp_ns <= 0 or not envelope.payload_bytes:
        return False
    if len(envelope.ed25519_signature) != 64:
        return False

    body_which = envelope.WhichOneof("body")
    if body_which is None:
        return False

    if envelope.direction == config_pb2.CONFIG_DIRECTION_PUSH:
        if body_which != "config_payload":
            return False
        expected_bytes = envelope.config_payload.SerializeToString(deterministic=True)
    elif envelope.direction == config_pb2.CONFIG_DIRECTION_PULL:
        if body_which != "pull_request":
            return False
        if envelope.pull_request.host_id and envelope.pull_request.host_id != envelope.host_id:
            return False
        expected_bytes = envelope.pull_request.SerializeToString(deterministic=True)
    else:
        return False

    if expected_bytes != bytes(envelope.payload_bytes):
        return False

    try:
        pub.verify(bytes(envelope.ed25519_signature), config_signing_transcript(envelope))
    except InvalidSignature:
        return False
    return True
