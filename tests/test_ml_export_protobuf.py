"""ML exports must be readable for the current agent: AES-GCM envelope > zstd > protobuf batch."""
import base64
import json
import os
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.api import export
from server.crypto import aesgcm_plugin
from server.ingestion.models import TelemetryBatch
from server.plugin_registry import registry
from server.proto import codec

try:
    from compression import zstd
except ImportError:  # Python < 3.14
    from backports import zstd


def _row(monkeypatch, plaintext, compression):
    key = os.urandom(32)
    nonce = os.urandom(12)
    plugin = aesgcm_plugin.AESGCMPlugin(key)
    monkeypatch.setattr(registry, "schemes", lambda: ["aes-256-gcm"])
    monkeypatch.setattr(registry, "get", lambda scheme: plugin)
    envelope = {
        "scheme": "aes-256-gcm", "key_id": "default", "compression": compression,
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(AESGCM(key).encrypt(nonce, plaintext, aesgcm_plugin.AES_GCM_AAD)).decode(),
    }
    return {"encrypted_envelope_json": json.dumps(envelope)}


def _batch():
    return TelemetryBatch.model_validate({
        "schema_version": 1, "batch_id": str(uuid.uuid4()), "endpoint_id": "PC-1", "agent_epoch": "e1",
        "hostname": "PC-1", "username": "alice", "sequence_start": 1, "sequence_end": 1, "event_count": 1,
        "events": [{
            "event_id": str(uuid.uuid4()), "sequence": 1, "event_time": "2026-12-02T00:00:00Z",
            "event_type": "window-summary", "event_action": "sealed", "status": "success",
            "payload": {"window_id": "w1", "latched_flags": {"usb_active": True}},
        }],
    })


def test_compressed_protobuf_batch_is_exported_readable(monkeypatch):
    raw = codec.telemetry_batch_model_to_proto_bytes(_batch())
    resolved = export._resolve_decrypted_payload(_row(monkeypatch, zstd.compress(raw), "zstd"))
    assert resolved["agent_id"] == "PC-1"
    assert resolved["collectors"][0]["collector"] == "window-summary"
    assert resolved["collectors"][0]["payload"]["latched_flags"] == {"usb_active": True}


def test_plain_json_payload_still_works(monkeypatch):
    body = json.dumps({"agent_id": "PC-1", "collectors": []}).encode()
    assert export._resolve_decrypted_payload(_row(monkeypatch, body, None))["agent_id"] == "PC-1"
