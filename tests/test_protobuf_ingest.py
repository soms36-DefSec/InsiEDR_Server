"""Protobuf serialization, Content-Type negotiation, WebSocket binary ingest, Ed25519 config & TLS 1.3 tests."""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from server.app import create_app
from server.crypto.aesgcm_plugin import AES_GCM_AAD
from server.ingestion.models import TelemetryBatch
from server.proto import alert_pb2, config_pb2, telemetry_pb2
from server.proto.codec import (
    sign_config_envelope_ed25519,
    telemetry_batch_model_to_proto_bytes,
    telemetry_batch_proto_to_model,
    verify_config_envelope_ed25519,
)
from server.tls import (
    TLS13_CIPHERS_STRING,
    TLS13_CIPHER_SUITES,
    build_tls13_ssl_context,
    get_active_tls13_ciphersuites,
    uvicorn_tls13_kwargs,
    verify_tls13_ciphersuites_enforced,
    write_openssl_tls13_cnf,
)
from shared.crypto_utils import b64encode
from shared.protocol import INGEST_CONTENT_TYPE, INGEST_PROTOBUF_CONTENT_TYPE
from tests.test_batch_ingestion import _zstd_compress, batch_app  # noqa: F401
from tests.test_fastapi_server import MockStorage


def _make_all_events_batch_dict(
    *,
    endpoint_id: str = "ep-proto-win-01",
    batch_id: str | None = None,
    seq_start: int = 1,
) -> dict:
    bid = batch_id or str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    events = [
        {
            "event_id": str(uuid.uuid4()),
            "sequence": seq_start,
            "event_time": now_iso,
            "event_type": "process-watcher",
            "event_action": "process_created",
            "priority": "normal",
            "status": "success",
            "user_name": "alice",
            "process_name": "powershell.exe",
            "quality": {"exact": True, "partial": False, "elevated": False, "heuristic": False},
            "payload": {
                "pid": 4242,
                "parent_pid": 1024,
                "process_guid": "guid-proc-4242",
                "name": "powershell.exe",
                "image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "command_line": "powershell.exe -NoProfile -Command Get-Date",
                "user_sid": "S-1-5-21-1001",
                "user_name": "alice",
                "session_id": 1,
                "session_type": "console",
                "signature_status": "SignedVerified",
                "source": "etw",
                "action": "start",
                "process_count": 48,
                "custom_residual": "preserved",
            },
        },
        {
            "event_id": str(uuid.uuid4()),
            "sequence": seq_start + 1,
            "event_time": now_iso,
            "event_type": "network",
            "event_action": "flow_recorded",
            "priority": "normal",
            "status": "success",
            "user_name": "alice",
            "process_name": "powershell.exe",
            "payload": {
                "action": "connect",
                "family": "ipv4",
                "local_addr": "10.0.0.15:51422",
                "remote_addr": "198.51.100.44:443",
                "pid": 4242,
                "process_name": "powershell.exe",
                "connections_opened": 5,
                "connections_closed": 2,
                "rx_bytes_delta": 16384,
                "tx_bytes_delta": 4096,
                "ending_active_connections": 3,
                "listening_sockets_count": 7,
            },
        },
        {
            "event_id": str(uuid.uuid4()),
            "sequence": seq_start + 2,
            "event_time": now_iso,
            "event_type": "dns-monitor",
            "event_action": "dns_query",
            "priority": "normal",
            "status": "success",
            "user_name": "alice",
            "process_name": "powershell.exe",
            "payload": {
                "query_name": "c2.example-telemetry.invalid",
                "query_type": 16,
                "query_results": "198.51.100.44",
                "status": 0,
                "failed": False,
                "pid": 4242,
                "process_name": "powershell.exe",
                "suspicious": True,
                "tunneling_detected": False,
                "total_queries_captured": 19,
            },
        },
        {
            "event_id": str(uuid.uuid4()),
            "sequence": seq_start + 3,
            "event_time": now_iso,
            "event_type": "file-integrity-monitor",
            "event_action": "file_modified",
            "priority": "normal",
            "status": "success",
            "user_name": "alice",
            "process_name": "powershell.exe",
            "payload": {
                "op": "rename",
                "path": "C:\\Users\\alice\\Documents\\quarterly.docx",
                "new_path": "E:\\Backup\\quarterly.docx",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "old_sha256": "a" * 64,
                "target_type": "removable_usb",
                "pid": 4242,
                "process_name": "powershell.exe",
                "bytes_delta": 1048576,
                "total_bytes": 2097152,
                "channel": "usb",
                "sensitivity_tag": "Confidential",
            },
        },
        {
            "event_id": str(uuid.uuid4()),
            "sequence": seq_start + 4,
            "event_time": now_iso,
            "event_type": "persistence-monitor",
            "event_action": "registry_set",
            "priority": "critical",
            "status": "critical",
            "user_name": "alice",
            "process_name": "reg.exe",
            "payload": {
                "action": "modified",
                "kind": "registry_run_key",
                "key_path": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "value_name": "UpdaterHelper",
                "value_data": "C:\\Users\\alice\\updater.exe",
                "old_value_data": "",
                "entries_added": 1,
                "entries_removed": 0,
                "entries_modified": 0,
                "modifications_detected": True,
            },
        },
        {
            "event_id": str(uuid.uuid4()),
            "sequence": seq_start + 5,
            "event_time": now_iso,
            "event_type": "keystroke-collector",
            "event_action": "keystroke_window",
            "priority": "background",
            "status": "success",
            "user_name": "alice",
            "payload": {
                "session_id": 1,
                "username": "alice",
                "keystroke_timings": [[92.5, 134.0], [88.0, 121.5]],
                "backspace_count": 2,
                "total_keys_sampled": 120,
                "mean_dwell_time_ms": 90.25,
                "std_dwell_time_ms": 2.25,
                "mean_flight_time_ms": 127.75,
                "std_flight_time_ms": 6.25,
                "typing_speed_cpm": 310.5,
                "backspace_ratio": 0.0166,
            },
        },
        {
            "event_id": str(uuid.uuid4()),
            "sequence": seq_start + 6,
            "event_time": now_iso,
            "event_type": "ioa-alerts",
            "event_action": "rule_matched",
            "priority": "critical",
            "status": "critical",
            "user_name": "alice",
            "process_name": "powershell.exe",
            "payload": {
                "alert_id": "alert-ioa-001",
                "severity": "critical",
                "mitre_technique": "T1059.001",
                "rule_id": "IOA-PS-ENC-001",
                "rule_name": "Encoded PowerShell Execution",
                "offending_pid": 4242,
                "process_name": "powershell.exe",
                "evidence": "Detected base64 command staging",
                "action_taken": "terminated",
                "containment_success": True,
            },
        },
    ]
    return {
        "schema_version": 1,
        "batch_id": bid,
        "endpoint_id": endpoint_id,
        "agent_epoch": "epoch-proto-1",
        "hostname": "WIN11-PROTO-01",
        "username": "alice",
        "sequence_start": seq_start,
        "sequence_end": seq_start + len(events) - 1,
        "event_count": len(events),
        "priority": "critical",
        "events": events,
        "heartbeat": {
            "hostname": "WIN11-PROTO-01",
            "ip_address": "10.0.0.15",
            "agent_version": "2.0.0",
            "status": "healthy",
            "metrics": {
                "cpu_percent": 14.5,
                "cpu_status": "ok",
                "memory_mb": 128.25,
                "memory_status": "ok",
                "spool_queue_depth": 0,
            },
            "config_version": "cfg-v2",
        },
        "task_results": [
            {
                "agent_id": endpoint_id,
                "task_id": "task-proto-1",
                "status": "completed",
                "exit_code": 0,
                "message": "ok",
                "timestamp": now_iso,
            }
        ],
    }


def _encrypt_wire_proto(
    inner_bytes: bytes,
    aes_key: bytes,
    payload_id: str,
    *,
    compression: str = "zstd",
    content_format: str = "protobuf",
) -> bytes:
    plaintext = _zstd_compress(inner_bytes) if compression == "zstd" else inner_bytes
    nonce = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(nonce, plaintext, AES_GCM_AAD)
    pb = telemetry_pb2.WireEnvelopeProto(
        protocol_version="2.0",
        scheme="aes-256-gcm",
        key_id="v1",
        payload_id=payload_id,
        created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        nonce=nonce,
        ciphertext=ct,
        compression=compression,
        content_format=content_format,
    )
    return pb.SerializeToString()


def test_protobuf_codec_roundtrip_all_event_types_and_size_reduction():
    batch_dict = _make_all_events_batch_dict()
    model = TelemetryBatch(**batch_dict)
    pb_bytes = telemetry_batch_model_to_proto_bytes(model)
    json_bytes = json.dumps(batch_dict, separators=(",", ":")).encode("utf-8")

    assert len(pb_bytes) < len(json_bytes), f"expected protobuf {len(pb_bytes)} < json {len(json_bytes)}"

    pb = telemetry_pb2.TelemetryBatchProto()
    pb.ParseFromString(pb_bytes)
    assert len(pb.events) == 7
    assert [ev.WhichOneof("payload") for ev in pb.events] == [
        "process",
        "network",
        "dns",
        "file",
        "registry",
        "keystroke",
        "alert",
    ]
    assert pb.events[0].header.host_id == "WIN11-PROTO-01"
    assert pb.events[0].header.schema_version == 1
    assert pb.events[0].header.timestamp_ns > 0

    decoded = telemetry_batch_proto_to_model(pb_bytes)
    assert str(decoded.batch_id) == batch_dict["batch_id"]
    assert decoded.endpoint_id == "ep-proto-win-01"
    assert decoded.events[0].payload["pid"] == 4242
    assert decoded.events[0].payload["custom_residual"] == "preserved"
    assert decoded.events[1].payload["rx_bytes_delta"] == 16384
    assert decoded.events[2].payload["query_name"] == "c2.example-telemetry.invalid"
    assert decoded.events[3].payload["sensitivity_tag"] == "Confidential"
    assert decoded.events[4].payload["key_path"] == "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    assert decoded.events[5].payload["typing_speed_cpm"] == 310.5
    assert decoded.events[6].payload["mitre_technique"] == "T1059.001"
    assert decoded.heartbeat is not None and decoded.heartbeat.metrics is not None
    assert decoded.heartbeat.metrics.cpu_percent == 14.5
    assert decoded.task_results and decoded.task_results[0].task_id == "task-proto-1"


def test_decoder_invents_no_item_fields_for_records_that_list_their_events():
    batch = _make_all_events_batch_dict()
    items = [{"pid": 7, "query_name": "example.com"}]
    batch["events"][0]["payload"] = {"process_count": 180, "events": items}
    batch["events"][1]["payload"] = {"events": items}
    batch["events"][2]["payload"] = {"total_queries_captured": 1, "tunneling_detected": None, "status": 5, "events": items}
    events = telemetry_batch_proto_to_model(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**batch))).events
    assert events[0].payload == {"process_count": 180, "events": items}
    # Counters travel once per collection: a record without them holds no zeros.
    assert events[1].payload.pop("events") == items
    assert events[1].payload and not any(value is not None for value in events[1].payload.values())
    # A value the agent did send is kept; so is an explicit null.
    assert events[2].payload == batch["events"][2]["payload"]


def test_ingest_batch_protobuf_encrypted_and_raw_plus_json_compat(batch_app, monkeypatch):
    from server.services.notification_service import notification_service

    notices = []
    monkeypatch.setattr(notification_service, "notify_telemetry_committed", lambda **kw: notices.append(kw))
    client, aes_key, ram = batch_app

    reg = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": "ep-proto-win-01", "hostname": "WIN11-PROTO-01", "agent_epoch": "epoch-proto-1"},
        headers={"X-Enrollment-Token": "enroll-secret-123"},
    )
    assert reg.status_code == 200
    token = reg.json()["agent_token"]

    # 1. Encrypted AES-GCM WireEnvelopeProto wrapping Protobuf TelemetryBatchProto
    b1 = _make_all_events_batch_dict(endpoint_id="ep-proto-win-01", seq_start=1)
    inner_pb = telemetry_batch_model_to_proto_bytes(TelemetryBatch(**b1))
    wire_pb_bytes = _encrypt_wire_proto(inner_pb, aes_key, b1["batch_id"], compression="zstd")

    r1 = client.post(
        "/api/v1/ingest/batch",
        content=wire_pb_bytes,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE,
            "X-Crypto-Scheme": "aes-256-gcm",
        },
    )
    assert r1.status_code == 202, r1.text
    assert r1.json()["status"] == "durably_accepted"
    assert r1.json()["accepted_events"] == 7
    assert r1.json()["duplicate"] is False

    # Replay is idempotent
    r1_dup = client.post(
        "/api/v1/ingest/batch",
        content=wire_pb_bytes,
        headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
    )
    assert r1_dup.status_code == 202
    assert r1_dup.json()["duplicate"] is True

    # 2. Raw zstd-compressed TelemetryBatchProto (without WireEnvelope wrapper)
    b2 = _make_all_events_batch_dict(endpoint_id="ep-proto-win-01", seq_start=8)
    raw_pb_zstd = _zstd_compress(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**b2)))
    r2 = client.post(
        "/api/v1/ingest/batch",
        content=raw_pb_zstd,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE,
            "Content-Encoding": "zstd",
        },
    )
    assert r2.status_code == 202, r2.text
    assert r2.json()["accepted_events"] == 7

    # 3. Backward compatibility: Content-Type: application/json
    b3 = _make_all_events_batch_dict(endpoint_id="ep-proto-win-01", seq_start=15)
    r3 = client.post(
        "/api/v1/ingest/batch",
        content=json.dumps(b3),
        headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_CONTENT_TYPE},
    )
    assert r3.status_code == 202, r3.text
    assert r3.json()["accepted_events"] == 7

    ram.replay_once()
    assert sum(n["committed_events"] for n in notices) == 21
    for bid in (b1["batch_id"], b2["batch_id"], b3["batch_id"]):
        st = client.get(f"/api/v1/ingest/status/{bid}", headers={"Authorization": f"Bearer {token}"})
        assert st.status_code == 200 and st.json()["status"] == "committed"


def test_logs_endpoint_content_type_negotiation_protobuf_and_json(monkeypatch):
    aes_key = os.urandom(32)
    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", "logs-proto-op-key")
    monkeypatch.setenv("INSIEDR_AES_KEY", aes_key.hex())

    mock_storage = MockStorage()
    stored_payloads: list[dict] = []
    mock_storage.store_raw_payload = lambda env, payload: stored_payloads.append(payload)

    app = create_app(storage=mock_storage, apply_migrations=False)
    with TestClient(app, headers={"Authorization": "Bearer logs-proto-op-key"}) as client:
        for ep in ("/api/logs", "/api/v1/logs"):
            batch_dict = _make_all_events_batch_dict(endpoint_id="test-agent-01")
            pb_bytes = telemetry_batch_model_to_proto_bytes(TelemetryBatch(**batch_dict))
            wire_pb_bytes = _encrypt_wire_proto(pb_bytes, aes_key, batch_dict["batch_id"], compression="zstd")
            resp = client.post(
                ep,
                content=wire_pb_bytes,
                headers={
                    "X-Crypto-Scheme": "aes-256-gcm",
                    "X-Protocol-Version": "2.0",
                    "X-Agent-ID": "test-agent-01",
                    "X-Payload-ID": batch_dict["batch_id"],
                    "X-Key-ID": "v1",
                    "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE,
                },
            )
            assert resp.status_code == 202, resp.text
            assert resp.json()["payload_id"] == batch_dict["batch_id"]

        assert len(stored_payloads) == 2
        collectors = stored_payloads[0]["collectors"]
        by_type = {c["collector"]: c["payload"] for c in collectors}
        assert by_type["process-watcher"]["pid"] == 4242
        assert by_type["network"]["rx_bytes_delta"] == 16384
        assert by_type["dns-monitor"]["query_name"] == "c2.example-telemetry.invalid"
        assert by_type["file-integrity-monitor"]["sensitivity_tag"] == "Confidential"
        assert by_type["persistence-monitor"]["entries_added"] == 1
        assert by_type["keystroke-collector"]["typing_speed_cpm"] == 310.5
        assert by_type["ioa-alerts"]["mitre_technique"] == "T1059.001"

        # Invalid content-type rejected with 415
        bad_ct = client.post(
            "/api/v1/logs",
            content=b"plain-text",
            headers={
                "X-Crypto-Scheme": "aes-256-gcm",
                "X-Protocol-Version": "2.0",
                "X-Agent-ID": "test-agent-01",
                "X-Payload-ID": str(uuid.uuid4()),
                "X-Key-ID": "v1",
                "Content-Type": "text/plain",
            },
        )
        assert bad_ct.status_code == 415


def test_websocket_ingest_binary_protobuf_and_json_frames(batch_app):
    client, aes_key, ram = batch_app
    reg = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": "ep-ws-proto-01", "hostname": "WIN11-WS-01", "agent_epoch": "epoch-ws-1"},
        headers={"X-Enrollment-Token": "enroll-secret-123"},
    )
    assert reg.status_code == 200
    token = reg.json()["agent_token"]

    ws_batches: list[str] = []
    for ws_path, seq_base in (("/api/v1/ingest/ws", 1), ("/ws/ingest", 100)):
        with client.websocket_connect(
            ws_path,
            headers={"Authorization": f"Bearer {token}", "X-Agent-ID": "ep-ws-proto-01"},
        ) as ws:
            # Binary WireEnvelopeProto frame
            b_pb = _make_all_events_batch_dict(endpoint_id="ep-ws-proto-01", seq_start=seq_base)
            pb_bytes = telemetry_batch_model_to_proto_bytes(TelemetryBatch(**b_pb))
            wire_pb = _encrypt_wire_proto(pb_bytes, aes_key, b_pb["batch_id"], compression="zstd")
            ws.send_bytes(wire_pb)
            ack1 = json.loads(ws.receive_text())
            assert ack1["ok"] is True
            assert ack1["status"] == "durably_accepted"
            assert ack1["batch_id"] == b_pb["batch_id"]
            assert ack1["accepted_events"] == 7
            ws_batches.append(b_pb["batch_id"])

            # Binary raw zstd TelemetryBatchProto frame
            b_raw = _make_all_events_batch_dict(endpoint_id="ep-ws-proto-01", seq_start=seq_base + 10)
            ws.send_bytes(_zstd_compress(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**b_raw))))
            ack2 = json.loads(ws.receive_text())
            assert ack2["ok"] is True and ack2["accepted_events"] == 7
            ws_batches.append(b_raw["batch_id"])

            # Text JSON backward-compatible frame
            b_json = _make_all_events_batch_dict(endpoint_id="ep-ws-proto-01", seq_start=seq_base + 20)
            ws.send_text(json.dumps(b_json))
            ack3 = json.loads(ws.receive_text())
            assert ack3["ok"] is True and ack3["status_code"] == 202 and ack3["accepted_events"] == 7
            ws_batches.append(b_json["batch_id"])

            # Spoofed endpoint_id inside frame must preserve 403 status_code in WS reply
            b_spoof = _make_all_events_batch_dict(endpoint_id="ep-victim-99", seq_start=seq_base + 30)
            ws.send_bytes(_zstd_compress(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**b_spoof))))
            err_403 = json.loads(ws.receive_text())
            assert err_403["ok"] is False
            assert err_403["status_code"] == 403

            # Malformed binary frame must return 422 status_code
            ws.send_bytes(b"not-valid-protobuf-at-all")
            err_422 = json.loads(ws.receive_text())
            assert err_422["ok"] is False
            assert err_422["status_code"] == 422

    ram.replay_once()
    for bid in ws_batches:
        st = client.get(f"/api/v1/ingest/status/{bid}", headers={"Authorization": f"Bearer {token}"})
        assert st.status_code == 200 and st.json()["status"] == "committed"


def test_config_envelope_ed25519_push_pull_verify_endpoint(batch_app, monkeypatch):
    client, _aes_key, _ram = batch_app
    reg = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": "ep-cfg-01", "hostname": "WIN-CFG-01", "agent_epoch": "e1"},
        headers={"X-Enrollment-Token": "enroll-secret-123"},
    )
    assert reg.status_code == 200
    token = reg.json()["agent_token"]

    priv = ed25519.Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    push_env = sign_config_envelope_ed25519(
        envelope_id="env-push-1",
        host_id="ep-cfg-01",
        direction=config_pb2.CONFIG_DIRECTION_PUSH,
        signer_key_id="cfg-key-1",
        private_key=priv,
        config_payload=config_pb2.ConfigPayload(
            config_version="v2.1.0",
            heartbeat_interval_seconds=15,
            batch_max_events=100,
            compression_algorithm="zstd",
            compression_level=3,
            serialization_format="protobuf",
        ),
    )

    # Without server-configured INSIEDR_ED25519_PUBKEY_HEX, endpoint MUST fail closed
    # and MUST NOT trust caller-supplied X-Config-Pubkey-Hex header.
    monkeypatch.delenv("INSIEDR_ED25519_PUBKEY_HEX", raising=False)
    no_trust_key_resp = client.post(
        "/api/v1/agent/config/verify",
        content=push_env.SerializeToString(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE,
            "X-Config-Pubkey-Hex": pub_bytes.hex(),
        },
    )
    assert no_trust_key_resp.status_code == 503
    assert no_trust_key_resp.json()["verified"] is False

    monkeypatch.setenv("INSIEDR_ED25519_PUBKEY_HEX", pub_bytes.hex())

    # Unsupported Content-Type -> 415
    wrong_ct = client.post(
        "/api/v1/agent/config/verify",
        content=push_env.SerializeToString(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_CONTENT_TYPE},
    )
    assert wrong_ct.status_code == 415

    resp_push = client.post(
        "/api/v1/agent/config/verify",
        content=push_env.SerializeToString(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
    )
    assert resp_push.status_code == 200, resp_push.text
    assert resp_push.json()["verified"] is True
    assert resp_push.json()["direction"] == "CONFIG_DIRECTION_PUSH"

    pull_env = sign_config_envelope_ed25519(
        envelope_id="env-pull-1",
        host_id="ep-cfg-01",
        direction=config_pb2.CONFIG_DIRECTION_PULL,
        signer_key_id="cfg-key-1",
        private_key=priv,
        pull_request=config_pb2.ConfigPullRequest(
            host_id="ep-cfg-01",
            current_config_version="v2.1.0",
            nonce="pull-nonce-99",
        ),
    )
    resp_pull = client.post(
        "/api/v1/agent/config/verify",
        content=pull_env.SerializeToString(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
    )
    assert resp_pull.status_code == 200
    assert resp_pull.json()["direction"] == "CONFIG_DIRECTION_PULL"

    # Missing body MUST be rejected even if payload_bytes signature matches
    missing_body = config_pb2.ConfigEnvelope()
    missing_body.CopyFrom(push_env)
    missing_body.ClearField("config_payload")
    assert not verify_config_envelope_ed25519(missing_body, pub_bytes)
    assert (
        client.post(
            "/api/v1/agent/config/verify",
            content=missing_body.SerializeToString(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
        ).status_code
        == 403
    )

    # Tampering envelope metadata fields MUST fail verification
    for attr, val in (
        ("envelope_id", "env-push-tampered"),
        ("timestamp_ns", push_env.timestamp_ns + 1),
        ("signer_key_id", "attacker-key"),
        ("schema_version", 2),
        ("direction", config_pb2.CONFIG_DIRECTION_PULL),
    ):
        mutated = config_pb2.ConfigEnvelope()
        mutated.CopyFrom(push_env)
        setattr(mutated, attr, val)
        assert not verify_config_envelope_ed25519(mutated, pub_bytes), f"mutation of {attr} must fail"
        assert (
            client.post(
                "/api/v1/agent/config/verify",
                content=mutated.SerializeToString(),
                headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
            ).status_code
            == 403
        )

    # Changing host_id on envelope fails identity check (403)
    other_host = sign_config_envelope_ed25519(
        envelope_id="env-push-other",
        host_id="ep-other-host",
        direction=config_pb2.CONFIG_DIRECTION_PUSH,
        signer_key_id="cfg-key-1",
        private_key=priv,
        config_payload=config_pb2.ConfigPayload(config_version="v2.1.0"),
    )
    assert (
        client.post(
            "/api/v1/agent/config/verify",
            content=other_host.SerializeToString(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
        ).status_code
        == 403
    )

    # Empty host_id rejected (422)
    empty_host = config_pb2.ConfigEnvelope()
    empty_host.CopyFrom(push_env)
    empty_host.host_id = ""
    assert (
        client.post(
            "/api/v1/agent/config/verify",
            content=empty_host.SerializeToString(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
        ).status_code
        == 422
    )

    # Tampered signature must fail with 403
    tampered = config_pb2.ConfigEnvelope()
    tampered.CopyFrom(push_env)
    tampered.ed25519_signature = bytes([tampered.ed25519_signature[0] ^ 0xFF]) + tampered.ed25519_signature[1:]
    assert not verify_config_envelope_ed25519(tampered, pub_bytes)
    bad_resp = client.post(
        "/api/v1/agent/config/verify",
        content=tampered.SerializeToString(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE},
    )
    assert bad_resp.status_code == 403


def _generate_self_signed_pair(tmp_dir: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_dir / "server.crt"
    key_path = tmp_dir / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_tls13_cipher_suite_enforcement_and_nginx_config(tmp_path, monkeypatch):
    cert_path, key_path = _generate_self_signed_pair(tmp_path)
    ctx_non_strict = build_tls13_ssl_context(cert_path, key_path, strict_ciphersuites=False)
    import ssl

    assert ctx_non_strict.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx_non_strict.maximum_version == ssl.TLSVersion.TLSv1_3
    if "TLS_AES_128_GCM_SHA256" in get_active_tls13_ciphersuites(ctx_non_strict):
        with pytest.raises(RuntimeError):
            build_tls13_ssl_context(cert_path, key_path, strict_ciphersuites=True)

    monkeypatch.setenv("INSIEDR_SSL_CERTFILE", str(cert_path))
    monkeypatch.setenv("INSIEDR_SSL_KEYFILE", str(key_path))
    uk = uvicorn_tls13_kwargs()
    assert uk["ssl_certfile"] == str(cert_path)
    assert callable(uk["ssl_context_factory"])

    cnf_path = write_openssl_tls13_cnf(tmp_path / "openssl_tls13.cnf")
    aes128_cnf = tmp_path / "openssl_aes128_only.cnf"
    aes128_cnf.write_text(
        (
            "openssl_conf = openssl_init\n\n"
            "[openssl_init]\n"
            "ssl_conf = ssl_sect\n\n"
            "[ssl_sect]\n"
            "system_default = system_default_sect\n\n"
            "[system_default_sect]\n"
            "MinProtocol = TLSv1.3\n"
            "MaxProtocol = TLSv1.3\n"
            "Ciphersuites = TLS_AES_128_GCM_SHA256\n"
        ),
        encoding="ascii",
    )

    server_script = f"""
import socket, ssl, sys
from server.tls import build_tls13_ssl_context, get_active_tls13_ciphersuites
ctx = build_tls13_ssl_context({str(cert_path)!r}, {str(key_path)!r}, strict_ciphersuites=True)
ciphers = get_active_tls13_ciphersuites(ctx)
assert set(ciphers) == set(("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"))

# Outbound TLS 1.2 client context still permitted when min_protocol_tls13=False
outbound = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
outbound.maximum_version = ssl.TLSVersion.TLSv1_2

srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(4)
srv.settimeout(10.0)
print(f"PORT:{{srv.getsockname()[1]}}", flush=True)

outcomes = []
for _ in range(3):
    conn, _ = srv.accept()
    conn.settimeout(5.0)
    try:
        with ctx.wrap_socket(conn, server_side=True) as s:
            outcomes.append(s.cipher()[0])
    except (ssl.SSLError, OSError):
        outcomes.append("rejected")
    finally:
        conn.close()
srv.close()
print("OUTCOMES:" + ",".join(outcomes), flush=True)
"""
    srv_env = dict(os.environ, OPENSSL_CONF=str(cnf_path))
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", server_script],
        env=srv_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    port_line = proc.stdout.readline().strip()
    assert port_line.startswith("PORT:"), f"Unexpected server startup output: {port_line!r}"
    port = int(port_line.split(":", 1)[1])

    import socket

    # 1. Valid TLS 1.3 client negotiates approved cipher suite
    c1 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c1.minimum_version = ssl.TLSVersion.TLSv1_3
    c1.load_verify_locations(str(cert_path))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw1:
        with c1.wrap_socket(raw1, server_hostname="localhost") as s1:
            assert s1.version() == "TLSv1.3"
            assert s1.cipher()[0] in TLS13_CIPHER_SUITES

    # 2. Disallowed TLS 1.2-only client rejected
    c2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c2.maximum_version = ssl.TLSVersion.TLSv1_2
    c2.load_verify_locations(str(cert_path))
    with pytest.raises(ssl.SSLError):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw2:
            with c2.wrap_socket(raw2, server_hostname="localhost"):
                pass

    # 3. Disallowed TLS 1.3 TLS_AES_128_GCM_SHA256-only client rejected
    client_128_script = f"""
import socket, ssl
c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
c.minimum_version = ssl.TLSVersion.TLSv1_3
c.load_verify_locations({str(cert_path)!r})
try:
    with socket.create_connection(("127.0.0.1", {port}), timeout=5) as raw:
        with c.wrap_socket(raw, server_hostname="localhost"):
            raise SystemExit(2)
except ssl.SSLError:
    raise SystemExit(0)
"""
    c3_res = subprocess.run(
        [sys.executable, "-c", client_128_script],
        env=dict(os.environ, OPENSSL_CONF=str(aes128_cnf)),
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert c3_res.returncode == 0, f"AES-128-GCM client must fail: {c3_res.stderr}"

    stdout_rest, stderr_rest = proc.communicate(timeout=10)
    assert proc.returncode == 0, f"TLS server failed: {stdout_rest}\n{stderr_rest}"
    assert "rejected,rejected" in stdout_rest

    repo_root = Path(__file__).resolve().parents[1]
    nginx_conf = repo_root / "nginx" / "nginx.conf"
    nginx_text = nginx_conf.read_text(encoding="utf-8")
    assert "ssl_protocols TLSv1.3;" in nginx_text
    assert f"ssl_conf_command Ciphersuites {TLS13_CIPHERS_STRING};" in nginx_text
    # Ensure TLS 1.3 suites are NOT misplaced in OpenSSL <=1.2 ssl_ciphers directive
    assert f"ssl_ciphers {TLS13_CIPHERS_STRING};" not in nginx_text
    assert all(cs in nginx_text for cs in TLS13_CIPHER_SUITES)
    assert "location = /api/v1/ingest/ws" in nginx_text
    assert "location = /ws/ingest" in nginx_text

    # Uvicorn --ws-max-size must support full multi-event compressed batches (>4KiB)
    for rel in ("Dockerfile", "Dockerfile.backend", "deploy/kubernetes/base/apps.yaml"):
        txt = (repo_root / rel).read_text(encoding="utf-8")
        assert '"2097152"' in txt and '"4096"' not in txt, f"{rel} still limits --ws-max-size to 4096"


def test_e2e_real_rust_agent_over_uvicorn_tls13_with_durable_storage_and_retry(tmp_path):
    """End-to-end live TLS 1.3 Uvicorn + durable storage test driven by compiled Rust agent client."""
    agent_repo = Path(os.environ.get("INSIEDR_AGENT_TEST_REPO") or r"D:\Projects\AISH\InsiEDR-agent")
    if not (agent_repo / "Cargo.toml").is_file():
        pytest.skip(f"Sibling Rust agent repo not found at {agent_repo}")

    cert_path, key_path = _generate_self_signed_pair(tmp_path)
    aes_key = os.urandom(32)
    ed_seed = os.urandom(32)
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)
    ed_pub_hex = (
        ed_priv.public_key()
        .public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        .hex()
    )

    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    runner_path = tmp_path / "e2e_uvicorn_runner.py"
    summary_path = tmp_path / "e2e_summary.json"
    repo_root = Path(__file__).resolve().parents[1]
    runner_path.write_text(
        f"""
import sys
sys.path.insert(0, {str(repo_root)!r})
from server.tls_uvicorn import _ensure_openssl_conf
_ensure_openssl_conf()

import os, json, socket, sqlite3, threading
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import Mock

from server.app import create_app
from server.tls import uvicorn_tls13_kwargs, get_active_tls13_ciphersuites, build_tls13_ssl_context
from server.storage.ingest_journal import IngestJournal
from server.storage.postgres_storage import PostgresStorage
from server.storage.ram_telemetry import RAMTelemetryStorage
from server.storage.repositories.fleet_repo import FleetRepository
from server.storage.telemetry_archive import PostgresArchive
from tests.test_ram_telemetry import PG, Source

tmp_dir = {str(tmp_path)!r}
db_path = os.path.join(tmp_dir, "e2e_pg.sqlite3")
pg = PostgresStorage(connection_factory=lambda: sqlite3.connect(db_path, check_same_thread=False))
with pg.connection() as conn:
    with closing(conn.cursor()) as cur:
        cur.execute("CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, hostname TEXT, username_last_seen TEXT, os_system TEXT, os_release TEXT, os_version TEXT, os_machine TEXT, first_seen_at TIMESTAMP, last_seen_at TIMESTAMP, last_payload_id TEXT, status TEXT, agent_version TEXT)")
        cur.execute("CREATE TABLE IF NOT EXISTS raw_payloads (id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id TEXT NOT NULL, agent_id TEXT NOT NULL, received_at TIMESTAMP NOT NULL, envelope_created_at TIMESTAMP, payload_collected_at TIMESTAMP, hostname TEXT, username TEXT, crypto_scheme TEXT, key_id TEXT, ciphertext_hash TEXT, decrypted_payload_hash TEXT, encrypted_envelope_json TEXT, validation_status TEXT, UNIQUE (payload_id, received_at))")
        cur.execute("CREATE TABLE IF NOT EXISTS command_audit_log (audit_id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, agent_id TEXT NOT NULL, command TEXT NOT NULL, params_json TEXT NOT NULL DEFAULT '{{}}', actor_id TEXT NOT NULL, actor_role TEXT, ip_address TEXT, status TEXT NOT NULL DEFAULT 'queued', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
        cur.execute("CREATE TABLE IF NOT EXISTS agent_credentials (agent_id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, previous_token_hash TEXT, previous_token_expires_at TIMESTAMP, hostname TEXT, agent_epoch TEXT, policy_group TEXT NOT NULL DEFAULT 'default', revoked BOOLEAN NOT NULL DEFAULT FALSE, enrolled_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, rotated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    conn.commit()
ch_mock = Mock()
if not hasattr(pg, "fleet"):
    pg.fleet = FleetRepository(pg, ch_mock)
archive_pg = PG(os.path.join(tmp_dir, "e2e_archive.sqlite3"))
archive = PostgresArchive(archive_pg, chunk_rows=16, chunk_bytes=65536)
archive.ensure_schema()
journal = IngestJournal(os.path.join(tmp_dir, "e2e_journal"), os.urandom(32), reserve_bytes=0, group_seconds=0.002)
ch_source = Source()
legacy = SimpleNamespace(pg=pg, ch=ch_mock, fleet=pg.fleet, get_payload=lambda pid: None, close=Mock(), register_agent_credential=pg.register_agent_credential, resolve_agent_credential=pg.resolve_agent_credential, upsert_heartbeat=Mock(), get_pending_tasks=Mock(return_value=[]), list_agents=Mock(return_value=[]))
ram = RAMTelemetryStorage(legacy, journal, ch_source, archive, start=False)
app = create_app(storage=ram, apply_migrations=False)

@app.post("/__test/flush")
def _test_flush():
    from server.monitoring.ingestion_metrics import ingestion_metrics
    ram.replay_once()
    return {{
        "committed_rows": len(ch_source.rows),
        "distinct_ids": len({{r["id"] for r in ch_source.rows}}),
        "metrics": ingestion_metrics.snapshot()["counters"],
    }}

@app.post("/__test/shutdown")
def _test_shutdown():
    with open({str(summary_path)!r}, "w", encoding="utf-8") as fh:
        json.dump({{
            "committed_rows": len(ch_source.rows),
            "distinct_ids": len({{r["id"] for r in ch_source.rows}}),
            "batch_ids": sorted({{str(r.get("payload_id", "")) for r in ch_source.rows}}),
        }}, fh)
    server.should_exit = True
    return {{"ok": True}}

import uvicorn
tls_kw = uvicorn_tls13_kwargs(strict_ciphersuites=True)
ctx_check = build_tls13_ssl_context({str(cert_path)!r}, {str(key_path)!r}, strict_ciphersuites=True)
config = uvicorn.Config(
    app,
    host="127.0.0.1",
    port={port},
    workers=1,
    ws="websockets",
    ws_max_size=2 * 1024 * 1024,
    ws_max_queue=16,
    log_level="warning",
    **tls_kw,
)
server = uvicorn.Server(config)
print("ACTIVE_CIPHERS:" + ",".join(get_active_tls13_ciphersuites(ctx_check)), flush=True)
server.run()
archive_pg.db.close()
""",
        encoding="utf-8",
    )

    srv_env = dict(os.environ)
    srv_env.update(
        {
            "INSIEDR_AES_KEY": aes_key.hex(),
            "INSIEDR_REQUIRE_HTTPS": "true",
            "INSIEDR_AUTH_ENFORCED": "false",
            "INSIEDR_AGENT_AUTH_ENFORCED": "true",
            "INSIEDR_ENROLLMENT_TOKEN": "e2e-enroll-secret",
            "INSIEDR_OPERATOR_API_KEY": "e2e-op-secret",
            "INSIEDR_ED25519_PUBKEY_HEX": ed_pub_hex,
            "INSIEDR_SSL_CERTFILE": str(cert_path),
            "INSIEDR_SSL_KEYFILE": str(key_path),
        }
    )
    srv_proc = subprocess.Popen(
        [sys.executable, "-u", str(runner_path)],
        cwd=str(repo_root),
        env=srv_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    import ssl
    import httpx

    try:
        # Wait for live TLS 1.3 Uvicorn server to accept approved TLS 1.3 handshake
        deadline = time.monotonic() + 15.0
        connected = False
        c_ok = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c_ok.minimum_version = ssl.TLSVersion.TLSv1_3
        c_ok.load_verify_locations(str(cert_path))
        while time.monotonic() < deadline:
            if srv_proc.poll() is not None:
                out, err = srv_proc.communicate(timeout=2)
                raise AssertionError(f"Uvicorn E2E server exited prematurely: {out}\n{err}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as raw_sock:
                    with c_ok.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
                        assert tls_sock.version() == "TLSv1.3"
                        assert tls_sock.cipher()[0] in TLS13_CIPHER_SUITES
                        connected = True
                        break
            except (OSError, ssl.SSLError):
                time.sleep(0.15)
        assert connected, "Timed out waiting for live TLS 1.3 Uvicorn listener"

        # Verify live Uvicorn listener rejects TLS 1.2 & TLS_AES_128_GCM_SHA256
        c_tls12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c_tls12.maximum_version = ssl.TLSVersion.TLSv1_2
        c_tls12.load_verify_locations(str(cert_path))
        with pytest.raises(ssl.SSLError):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as r12:
                with c_tls12.wrap_socket(r12, server_hostname="localhost"):
                    pass

        aes128_cnf = tmp_path / "e2e_aes128.cnf"
        aes128_cnf.write_text(
            "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n"
            "[ssl_sect]\nsystem_default = system_default_sect\n"
            "[system_default_sect]\nMinProtocol = TLSv1.3\nMaxProtocol = TLSv1.3\nCiphersuites = TLS_AES_128_GCM_SHA256\n",
            encoding="ascii",
        )
        probe_128 = subprocess.run(
            [
                sys.executable,
                "-c",
                f"import socket, ssl; c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.minimum_version=ssl.TLSVersion.TLSv1_3; c.load_verify_locations({str(cert_path)!r});\ntry:\n with socket.create_connection(('127.0.0.1', {port}), timeout=5) as s:\n  with c.wrap_socket(s, server_hostname='localhost'): raise SystemExit(2)\nexcept ssl.SSLError:\n raise SystemExit(0)",
            ],
            env=dict(os.environ, OPENSSL_CONF=str(aes128_cnf)),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert probe_128.returncode == 0, f"Live Uvicorn must reject AES-128-GCM: {probe_128.stderr}"

        # Run real compiled Rust client test against live TLS 1.3 Uvicorn server
        rust_env = dict(os.environ)
        rust_env.update(
            {
                "INSIEDR_E2E_TLS_URL": f"https://localhost:{port}",
                "INSIEDR_E2E_CA_PEM": str(cert_path),
                "INSIEDR_E2E_ENROLL_TOKEN": "e2e-enroll-secret",
                "INSIEDR_E2E_AES_HEX": aes_key.hex(),
                "INSIEDR_E2E_ED25519_SEED_HEX": ed_seed.hex(),
            }
        )
        rust_res = subprocess.run(
            [
                "cargo",
                "test",
                "--locked",
                "--test",
                "protobuf_serialization_test",
                "e2e_rust_agent_tls13_durable_ingest_and_retry",
                "--",
                "--exact",
                "--nocapture",
            ],
            cwd=str(agent_repo),
            env=rust_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert rust_res.returncode == 0, f"Rust E2E failed:\nSTDOUT:\n{rust_res.stdout}\nSTDERR:\n{rust_res.stderr}"

        # Flush RAMTelemetryStorage journal into durable archive and inspect status & metrics
        with httpx.Client(verify=c_ok, timeout=5.0) as hcli:
            flush_r = hcli.post(f"https://localhost:{port}/__test/flush")
            assert flush_r.status_code == 200
            flush_data = flush_r.json()
            assert flush_data["committed_rows"] == 40, f"expected 40 unique rows across 2 batches (zero retry dupes): {flush_data}"
            assert flush_data["distinct_ids"] == 40
            assert flush_data["metrics"]["ingest_accepted_events_total"] == 40
            assert flush_data["metrics"]["ingest_committed_events_total"] == 40

            for bid in ("88888888-8888-4888-8888-888888888881", "88888888-8888-4888-8888-888888888882"):
                st = hcli.get(
                    f"https://localhost:{port}/api/v1/ingest/status/{bid}",
                    headers={"Authorization": "Bearer e2e-op-secret"},
                )
                assert st.status_code == 200
                assert st.json()["status"] == "committed"

            hcli.post(f"https://localhost:{port}/__test/shutdown")

        srv_out, srv_err = srv_proc.communicate(timeout=10)
        assert srv_proc.returncode == 0, f"Uvicorn server exit error: {srv_out}\n{srv_err}"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        assert summary["committed_rows"] == 40
        assert summary["distinct_ids"] == 40
    finally:
        if srv_proc.poll() is None:
            srv_proc.terminate()
            try:
                srv_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv_proc.kill()


def test_benchmark_protobuf_vs_json_serialization():
    base = _make_all_events_batch_dict(endpoint_id="ep-bench-01", seq_start=1)
    events = []
    for r in range(8):
        for idx, ev in enumerate(base["events"]):
            clone = dict(ev)
            clone["event_id"] = str(uuid.uuid4())
            clone["sequence"] = r * len(base["events"]) + idx + 1
            events.append(clone)
    batch_dict = dict(base)
    batch_dict["events"] = events
    batch_dict["event_count"] = len(events)
    batch_dict["sequence_end"] = len(events)
    model = TelemetryBatch(**batch_dict)
    aes_key = os.urandom(32)

    iters = 100
    t0 = time.perf_counter_ns()
    json_raw_len = 0
    json_wire_len = 0
    for _ in range(iters):
        j = json.dumps(batch_dict, separators=(",", ":")).encode("utf-8")
        json_raw_len = len(j)
        TelemetryBatch(**json.loads(j.decode("utf-8")))
        z = _zstd_compress(j)
        nonce = b"1" * 12
        ct = AESGCM(aes_key).encrypt(nonce, z, AES_GCM_AAD)
        wire = json.dumps(
            {
                "protocol_version": "2.0",
                "scheme": "aes-256-gcm",
                "key_id": "v1",
                "payload_id": batch_dict["batch_id"],
                "compression": "zstd",
                "nonce": b64encode(nonce),
                "ciphertext": b64encode(ct),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        json_wire_len = len(wire)
    json_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    t1 = time.perf_counter_ns()
    pb_raw_len = 0
    pb_wire_len = 0
    for _ in range(iters):
        p = telemetry_batch_model_to_proto_bytes(model)
        pb_raw_len = len(p)
        telemetry_batch_proto_to_model(p)
        w = _encrypt_wire_proto(p, aes_key, batch_dict["batch_id"], compression="zstd")
        pb_wire_len = len(w)
    pb_ms = (time.perf_counter_ns() - t1) / 1_000_000.0

    raw_red = (1.0 - pb_raw_len / json_raw_len) * 100.0
    wire_red = (1.0 - pb_wire_len / json_wire_len) * 100.0
    print(
        f"[PYTHON BENCHMARK {len(events)}-event batch x {iters}] "
        f"JSON raw={json_raw_len}B wire={json_wire_len}B time={json_ms:.2f}ms | "
        f"Protobuf raw={pb_raw_len}B wire={pb_wire_len}B time={pb_ms:.2f}ms | "
        f"Raw reduction={raw_red:.1f}% Wire reduction={wire_red:.1f}%"
    )
    assert pb_raw_len < json_raw_len
    assert pb_wire_len < json_wire_len


def test_postgres_payload_registry_retry_idempotent_across_time(tmp_path):
    """Retrying an identical TelemetryBatch over time must produce the same payload_registry hash."""
    import sqlite3
    from server.ingestion.models import batch_to_internal_payload
    from server.storage.postgres_storage import PostgresStorage

    db_path = tmp_path / "registry_retry.sqlite3"
    init_conn = sqlite3.connect(str(db_path))
    init_conn.executescript(
        """
        CREATE TABLE agents (
            agent_id TEXT PRIMARY KEY,
            hostname TEXT,
            username_last_seen TEXT,
            os_system TEXT,
            os_release TEXT,
            os_version TEXT,
            os_machine TEXT,
            first_seen_at TIMESTAMP,
            last_seen_at TIMESTAMP,
            last_payload_id TEXT,
            status TEXT
        );
        CREATE TABLE payload_registry (
            payload_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ciphertext_hash TEXT,
            decrypted_hash TEXT
        );
        CREATE TABLE raw_payloads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            received_at TIMESTAMP NOT NULL,
            envelope_created_at TIMESTAMP,
            payload_collected_at TIMESTAMP,
            hostname TEXT,
            username TEXT,
            crypto_scheme TEXT,
            key_id TEXT,
            nonce_hash TEXT,
            ciphertext_hash TEXT,
            decrypted_payload_hash TEXT,
            encrypted_envelope_json TEXT,
            validation_status TEXT,
            UNIQUE (payload_id, received_at)
        );
        CREATE TABLE collector_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT NOT NULL,
            agent_id TEXT,
            collector TEXT,
            collector_collected_at TIMESTAMP,
            hostname TEXT,
            status TEXT,
            payload_json TEXT,
            error_type TEXT,
            error_message TEXT,
            source_quality TEXT
        );
        CREATE TABLE risk_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT,
            agent_id TEXT,
            username TEXT,
            risk_score REAL,
            risk_level TEXT,
            correlated_signals_json TEXT,
            summary TEXT,
            created_at TIMESTAMP
        );
        CREATE TABLE normalized_features (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT,
            agent_id TEXT,
            username TEXT,
            hostname TEXT,
            collector TEXT,
            entity_user TEXT,
            feature_name TEXT,
            feature_value_numeric REAL,
            feature_value_text TEXT,
            feature_value_json TEXT,
            feature_timestamp TEXT,
            source_quality TEXT,
            quality_notes TEXT,
            created_at TIMESTAMP
        );
        CREATE TABLE clickhouse_outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_table TEXT NOT NULL,
            record_json TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            attempts INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    init_conn.close()

    storage = PostgresStorage(connection_factory=lambda: sqlite3.connect(str(db_path)))
    batch_dict = _make_all_events_batch_dict(endpoint_id="ep-pg-retry-01", seq_start=1)
    model = TelemetryBatch(**batch_dict)
    pb_bytes = telemetry_batch_model_to_proto_bytes(model)
    aes_key = os.urandom(32)
    wire = _encrypt_wire_proto(pb_bytes, aes_key, batch_dict["batch_id"], compression="zstd")
    envelope, _ = __import__("server.proto.codec", fromlist=["wire_envelope_proto_to_dict"]).wire_envelope_proto_to_dict(wire)
    decoded_model = telemetry_batch_proto_to_model(pb_bytes)

    first_internal = batch_to_internal_payload(decoded_model)
    time.sleep(0.015)
    retry_internal = batch_to_internal_payload(telemetry_batch_proto_to_model(pb_bytes))
    assert first_internal == retry_internal

    assert storage.store_raw_payload(envelope, first_internal) is True
    assert storage.store_raw_payload(envelope, retry_internal) is False

    tampered_dict = _make_all_events_batch_dict(endpoint_id="ep-pg-retry-01", seq_start=99)
    tampered_dict["batch_id"] = batch_dict["batch_id"]
    tampered_internal = batch_to_internal_payload(TelemetryBatch(**tampered_dict))
    with pytest.raises(ValueError, match="duplicate payload_id"):
        storage.store_raw_payload(envelope, tampered_internal)

    verify_conn = sqlite3.connect(str(db_path))
    assert verify_conn.execute("SELECT COUNT(*) FROM raw_payloads").fetchone()[0] == 1
    assert verify_conn.execute("SELECT COUNT(*) FROM collector_results").fetchone()[0] == model.event_count
    outbox_rows = verify_conn.execute("SELECT record_json FROM clickhouse_outbox").fetchall()
    assert len(outbox_rows) == 1
    outbox_obj = json.loads(outbox_rows[0][0])
    outbox_ids = [c.get("id") for c in outbox_obj["payload"]["collectors"]]
    assert outbox_ids == [str(ev.event_id) for ev in model.events]
    verify_conn.close()
