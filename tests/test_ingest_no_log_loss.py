"""The server must never answer 4xx for logs that are fine, because the agent then discards them for good.

Bug 1: a batch the server cannot decrypt (wrong, missing or expired key) gets 503 + Retry-After, so the agent
keeps it and it arrives once the key is fixed. Bug 2: events from a PC whose clock runs ahead are stored and
flagged instead of refused.
"""
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.crypto.aesgcm_plugin import AES_GCM_AAD
from server.ingestion.ingest_warnings import CLOCK_AHEAD, UNDECRYPTABLE, ingest_warnings
from server.ingestion.models import TelemetryBatch, screen_event_times
from server.monitoring.ingestion_metrics import ingestion_metrics
from shared.crypto_utils import b64encode
from tests.test_batch_ingestion import _make_batch_dict, batch_app  # noqa: F401  (batch_app is a fixture)


@pytest.fixture(autouse=True)
def _fresh_warnings():
    ingest_warnings.reset()
    yield
    ingest_warnings.reset()


def _enroll(client, endpoint_id="ep-keep-01"):
    reg = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": endpoint_id, "hostname": "LAB-PC", "agent_epoch": "epoch-001"},
        headers={"X-Enrollment-Token": "enroll-secret-123"},
    )
    assert reg.status_code == 200, reg.text
    return {"Authorization": f"Bearer {reg.json()['agent_token']}", "X-Agent-ID": endpoint_id}


def _sealed(batch: dict, key: bytes, key_id: str = "default") -> dict:
    nonce = os.urandom(12)
    plaintext = json.dumps(batch).encode("utf-8")
    return {
        "protocol_version": "2.0", "scheme": "aes-256-gcm", "key_id": key_id, "payload_id": batch["batch_id"],
        "nonce": b64encode(nonce), "ciphertext": b64encode(AESGCM(key).encrypt(nonce, plaintext, AES_GCM_AAD)),
    }


def _shift(batch: dict, delta: timedelta) -> dict:
    when = (datetime.now(timezone.utc) + delta).isoformat(timespec="milliseconds")
    for event in batch["events"]:
        event["event_time"] = when
    return batch


def test_wrong_key_is_a_retry_and_the_batch_arrives_after_the_key_is_fixed(batch_app):
    client, aes_key, _ram = batch_app
    headers = _enroll(client)
    batch = _make_batch_dict(endpoint_id="ep-keep-01", count=2)
    before = ingestion_metrics.snapshot()["counters"].get("ingest_undecryptable_batches_total", 0)

    refused = client.post("/api/v1/ingest/batch", json=_sealed(batch, os.urandom(32)), headers=headers)

    # 503 is "busy, try later" for the agent (it keeps the batch); 4xx would make it discard the logs.
    assert refused.status_code == 503, refused.text
    assert refused.headers["Retry-After"] == "60"
    assert refused.json()["error"] == "undecryptable_batch"
    assert refused.json()["retry_after_ms"] == 60_000
    assert ingestion_metrics.snapshot()["counters"]["ingest_undecryptable_batches_total"] == before + 1
    assert ingest_warnings.endpoints(UNDECRYPTABLE) == ["ep-keep-01"]
    assert UNDECRYPTABLE in ingest_warnings.alerts()

    # The same logs, once the PC and the server agree on the key again, are stored normally.
    accepted = client.post("/api/v1/ingest/batch", json=_sealed(batch, aes_key), headers=headers)
    assert accepted.status_code == 202, accepted.text
    assert accepted.json()["accepted_events"] == 2


def test_malformed_envelopes_are_still_refused(batch_app):
    client, aes_key, _ram = batch_app
    headers = _enroll(client)
    envelope = _sealed(_make_batch_dict(endpoint_id="ep-keep-01"), aes_key)
    del envelope["nonce"]
    assert client.post("/api/v1/ingest/batch", json=envelope, headers=headers).status_code == 422
    assert ingest_warnings.alerts() == []


def test_websocket_ingest_also_answers_retry_for_an_undecryptable_batch(batch_app):
    client, _aes_key, _ram = batch_app
    headers = _enroll(client)
    envelope = _sealed(_make_batch_dict(endpoint_id="ep-keep-01"), os.urandom(32))
    with client.websocket_connect("/api/v1/ingest/ws", headers=headers) as ws:
        ws.send_text(json.dumps(envelope))
        reply = json.loads(ws.receive_text())
    assert reply["status_code"] == 503 and reply["error"] == "undecryptable_batch"
    assert reply["retry_after_ms"] == 60_000


def test_events_from_a_fast_clock_are_stored_flagged_and_resends_stay_idempotent(batch_app):
    client, aes_key, _ram = batch_app
    headers = _enroll(client)
    batch = _shift(_make_batch_dict(endpoint_id="ep-keep-01", count=3), timedelta(minutes=10))
    envelope = _sealed(batch, aes_key)

    stored = client.post("/api/v1/ingest/batch", json=envelope, headers=headers)
    assert stored.status_code == 202, stored.text
    assert stored.json()["accepted_events"] == 3
    assert stored.json()["rejected_events"] == 0
    assert ingest_warnings.endpoints(CLOCK_AHEAD) == ["ep-keep-01"]

    # The agent resends the same bytes when an ACK is lost; nothing about the stored batch may depend on "now".
    again = client.post("/api/v1/ingest/batch", json=envelope, headers=headers)
    assert again.status_code == 202, again.text
    assert again.json()["duplicate"] is True


def test_a_clock_days_ahead_is_still_refused(batch_app, monkeypatch):
    client, aes_key, _ram = batch_app
    headers = _enroll(client)
    batch = _shift(_make_batch_dict(endpoint_id="ep-keep-01"), timedelta(days=3))
    refused = client.post("/api/v1/ingest/batch", json=_sealed(batch, aes_key), headers=headers)
    assert refused.status_code == 422
    assert "now + 48h" in refused.json()["error"]

    monkeypatch.setenv("INSIEDR_MAX_FUTURE_SKEW_HOURS", "100")
    allowed = client.post("/api/v1/ingest/batch", json=_sealed(batch, aes_key), headers=headers)
    assert allowed.status_code == 202, allowed.text


def test_screening_counts_flagged_and_dropped_events_separately():
    now = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    batch = _make_batch_dict(count=4)
    offsets = [timedelta(0), timedelta(minutes=4), timedelta(minutes=30), timedelta(days=5)]
    for event, offset in zip(batch["events"], offsets):
        event["event_time"] = (now + offset).isoformat()
    kept, counts = screen_event_times(TelemetryBatch(**batch), replay_window_hours=24, now=now)
    assert kept.event_count == 3
    assert counts == {"too_old": 0, "too_new": 1, "ahead": 1, "max_ahead_seconds": 1800}
