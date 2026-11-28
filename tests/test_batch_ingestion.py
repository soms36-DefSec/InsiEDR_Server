"""Unit and integration tests for the 500+ endpoint batch ingestion pipeline."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import time
import uuid
import zlib
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

try:
    from compression import zstd as _zstd_mod
except ImportError:
    from backports import zstd as _zstd_mod

from server.app import create_app
from server.crypto.aesgcm_plugin import AES_GCM_AAD
from server.ingestion.admission import AdmissionController, evaluate_pressure
from server.ingestion.decompression import (
    DecompressionError,
    PayloadTooLargeError,
    UnsupportedEncodingError,
    decompress_bytes_bounded,
)
from server.ingestion.fair_scheduler import DeficitRoundRobin, FairQueueRef, PriorityFairScheduler
from server.ingestion.models import TelemetryBatch, batch_to_internal_payload
from server.ingestion.rate_limiter import EndpointTokenBucketLimiter
from server.ingestion.sequence_tracker import EndpointSequenceTracker
from server.monitoring.ingestion_metrics import ingestion_metrics
from server.storage.ingest_journal import IngestJournal, CorruptJournalRecordError
from server.storage.postgres_storage import PostgresStorage
from server.storage.ram_telemetry import RAMTelemetryStorage
from server.storage.repositories.fleet_repo import FleetRepository
from server.storage.telemetry_archive import PostgresArchive
from tests.test_ram_telemetry import PG, Source


# SQLite stand-ins for migrations 018 + 025 (agent_credentials) and 012 (command_audit_log). The server no longer
# creates these at request time (audit F20), so fixtures must.
AGENT_CREDENTIALS_DDL = """
    CREATE TABLE IF NOT EXISTS agent_credentials (
        agent_id TEXT PRIMARY KEY,
        token_hash TEXT UNIQUE NOT NULL,
        previous_token_hash TEXT,
        previous_token_expires_at TIMESTAMP,
        hostname TEXT,
        agent_epoch TEXT,
        policy_group TEXT NOT NULL DEFAULT 'default',
        revoked BOOLEAN NOT NULL DEFAULT FALSE,
        enrolled_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        rotated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
"""
COMMAND_AUDIT_DDL = """
    CREATE TABLE IF NOT EXISTS command_audit_log (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        command TEXT NOT NULL,
        params_json TEXT NOT NULL DEFAULT '{}',
        actor_id TEXT NOT NULL,
        actor_role TEXT,
        ip_address TEXT,
        status TEXT NOT NULL DEFAULT 'queued',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
"""


def _zstd_compress(data: bytes) -> bytes:
    comp = _zstd_mod.ZstdCompressor(level=3)
    return comp.compress(data) + comp.flush()


def _make_batch_dict(
    *,
    batch_id: str | None = None,
    endpoint_id: str = "ep-001",
    agent_epoch: str = "epoch-001",
    priority: str = "normal",
    seq_start: int = 1,
    count: int = 3,
    event_ids: list[str] | None = None,
) -> dict:
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    events = []
    for i in range(count):
        ev_id = event_ids[i] if event_ids else str(uuid.uuid4())
        events.append({
            "event_id": ev_id,
            "sequence": seq_start + i,
            "event_time": now,
            "event_type": "process" if i % 2 == 0 else "file",
            "event_action": "spawn" if i % 2 == 0 else "write",
            "priority": priority,
            "user_name": "alice",
            "process_name": "explorer.exe",
            "payload": {"idx": i, "path": f"C:\\Temp\\file_{i}.txt"},
        })
    return {
        "schema_version": 1,
        "batch_id": batch_id or str(uuid.uuid4()),
        "endpoint_id": endpoint_id,
        "agent_epoch": agent_epoch,
        "hostname": f"host-{endpoint_id}",
        "username": "alice",
        "sequence_start": seq_start,
        "sequence_end": seq_start + count - 1,
        "event_count": count,
        "priority": priority,
        "events": events,
    }


def test_bounded_decompression_roundtrips_and_bomb_protection():
    payload = b'{"hello":"world"}' * 50
    zstd_bytes = _zstd_compress(payload)
    gzip_bytes = zlib.compress(payload, wbits=16 + zlib.MAX_WBITS) if False else None
    comp = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
    gzip_bytes = comp.compress(payload) + comp.flush()

    assert decompress_bytes_bounded(zstd_bytes, "zstd", max_decoded_bytes=4096) == payload
    assert decompress_bytes_bounded(gzip_bytes, "gzip", max_decoded_bytes=4096) == payload
    assert decompress_bytes_bounded(payload, "identity", max_decoded_bytes=4096) == payload

    bomb_raw = b"A" * (256 * 1024)
    with pytest.raises(PayloadTooLargeError):
        decompress_bytes_bounded(_zstd_compress(bomb_raw), "zstd", max_decoded_bytes=32 * 1024)
    bomb_gz = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
    with pytest.raises(PayloadTooLargeError):
        decompress_bytes_bounded(bomb_gz.compress(bomb_raw) + bomb_gz.flush(), "gzip", max_decoded_bytes=32 * 1024)

    with pytest.raises(UnsupportedEncodingError):
        decompress_bytes_bounded(payload, "br", max_decoded_bytes=4096)
    with pytest.raises(DecompressionError):
        decompress_bytes_bounded(b"\xff\x00not-zstd", "zstd", max_decoded_bytes=4096)


def test_batch_model_validation_and_nesting_depth():
    nested = {"leaf": 1}
    for _ in range(14):
        nested = {"wrap": nested}
    bad = _make_batch_dict(count=1)
    bad["events"][0]["payload"] = nested
    with pytest.raises(ValueError, match="nesting depth"):
        TelemetryBatch.model_validate(bad)

    mismatch = _make_batch_dict(count=2)
    mismatch["event_count"] = 5
    with pytest.raises(ValueError, match="event_count"):
        TelemetryBatch.model_validate(mismatch)

    good = TelemetryBatch.model_validate(_make_batch_dict(count=2))
    internal = batch_to_internal_payload(good)
    assert len(internal["collectors"]) == 2
    assert internal["collectors"][0]["id"] == str(good.events[0].event_id)

    # Preserves unsupported status and feature_quality without coercing to success zero
    raw_unsup = _make_batch_dict(count=1)
    raw_unsup["events"][0]["event_type"] = "lsass-monitor"
    raw_unsup["events"][0]["event_action"] = "unsupported"
    raw_unsup["events"][0]["status"] = "unsupported"
    raw_unsup["events"][0]["feature_quality"] = {"event_count": "unavailable"}
    unsup_batch = TelemetryBatch.model_validate(raw_unsup)
    unsup_internal = batch_to_internal_payload(unsup_batch)
    assert unsup_internal["collectors"][0]["status"] == "unsupported"
    assert unsup_internal["collectors"][0]["feature_quality"] == {"event_count": "unavailable"}
    assert unsup_internal["summary"] == {"collector_count": 1, "success_count": 0, "failed_count": 0}


def test_admission_hysteresis_and_token_bucket_lru():
    state = {"spool": 0.2, "disk": 0.2, "age": 1.0}
    ctrl = AdmissionController(
        limiter=EndpointTokenBucketLimiter(rate_eps=5.0, burst_events=10.0, max_endpoints=64),
        metrics_provider=lambda: (state["spool"], state["disk"], state["age"]),
    )
    assert ctrl.current_pressure()[3] == "normal"

    # Cross 75% -> elevated; stay elevated at 68%; clear below 60%
    state["spool"] = 0.78
    assert ctrl.current_pressure()[3] == "elevated"
    assert ctrl.check(endpoint_id="ep-1", event_count=1, payload_bytes=200, priority="background").status_code == 429
    assert ctrl.check(endpoint_id="ep-1", event_count=1, payload_bytes=200, priority="normal").allowed

    state["spool"] = 0.68
    assert ctrl.current_pressure()[3] == "elevated"
    state["spool"] = 0.55
    assert ctrl.current_pressure()[3] == "normal"

    # High (>= 90%) reserves space for critical only; critical (>= 98%) rejects all
    assert evaluate_pressure(0.92, 0.2, 1.0, "normal").status_code == 429
    assert evaluate_pressure(0.92, 0.2, 1.0, "critical").allowed
    assert evaluate_pressure(0.99, 0.2, 1.0, "critical").status_code == 429
    assert evaluate_pressure(0.2, 0.91, 1.0, "critical").status_code == 503

    # Priority capping against oversized critical claims
    assert ctrl.validate_priority("critical", events=[object()] * 300) == "normal"
    assert ctrl.validate_priority("critical", events=[object()] * 5) == "critical"

    # Token bucket enforces per-endpoint burst + LRU capacity
    limiter = EndpointTokenBucketLimiter(rate_eps=1.0, burst_events=5.0, max_endpoints=64)
    assert limiter.allow("ep-noisy", event_count=5, payload_bytes=500)[0] is True
    allowed, retry_ms = limiter.allow("ep-noisy", event_count=5, payload_bytes=500)
    assert allowed is False and retry_ms >= 100
    for i in range(100):
        limiter.allow(f"ep-lru-{i}", event_count=1, payload_bytes=10)
    assert len(limiter._buckets) == 64


def test_sequence_tracker_priority_interleaving_and_confirmed_gaps():
    tracker = EndpointSequenceTracker(window_size=64)
    # Critical (10..12) arrives before normal (1..9) -> no gap within window
    assert tracker.observe("ep-a", "e1", 10, 12) == 0
    assert tracker.observe("ep-a", "e1", 1, 9) == 0
    # Jump far beyond window -> expired unseen sequences trigger gap detection
    gaps = tracker.observe("ep-a", "e1", 200, 205)
    assert gaps > 0
    # New epoch resets baseline cleanly
    assert tracker.observe("ep-a", "e2", 1, 5) == 0
    assert tracker.snapshot("ep-a")["agent_epoch"] == "e2"


def test_fair_scheduler_prevents_starvation_and_giant_batch_spin():
    drr = DeficitRoundRobin(quantum=1024)
    for i in range(10):
        drr.add(FairQueueRef(seq=100 + i, endpoint_id="noisy", size_bytes=1024))
    drr.add(FairQueueRef(seq=201, endpoint_id="quiet-1", size_bytes=256))
    drr.add(FairQueueRef(seq=202, endpoint_id="quiet-2", size_bytes=256))

    order = []
    for _ in range(5):
        ref = drr.next_record()
        assert ref is not None
        order.append(ref.endpoint_id)
    assert "quiet-1" in order and "quiet-2" in order

    # Giant batch exceeding quantum finishes without spinning
    big = DeficitRoundRobin(quantum=4096)
    big.add(FairQueueRef(seq=1, endpoint_id="ep-big", size_bytes=5_000_000))
    t0 = time.monotonic()
    popped = big.next_record()
    assert popped is not None and popped.seq == 1
    assert time.monotonic() - t0 < 0.2

    # Work-conserving priority scheduler serves critical before normal/background while sharing
    sched = PriorityFairScheduler(quantum=4096)
    for i in range(3):
        sched.add(seq=i + 1, endpoint_id="ep-n", size_bytes=100, priority="normal")
    sched.add(seq=99, endpoint_id="ep-c", size_bytes=100, priority="critical")
    batch = sched.next_batch(max_records=10, max_bytes=1_000_000)
    assert any(r.seq == 99 for r in batch)
    assert len(batch) == 4


def test_journal_savepoint_isolation_and_quarantine_recovery(tmp_path):
    journal = IngestJournal(tmp_path / "journal", b"s" * 32, reserve_bytes=0, group_seconds=0.05, queue_size=32)
    try:
        p1 = {"payload_id": str(uuid.uuid4()), "agent_id": "ep-1", "collectors": []}
        p2 = {"payload_id": str(uuid.uuid4()), "agent_id": "ep-2", "collectors": []}
        # Conflicting second submission sharing p1's payload_id with a different agent
        p1_conflict = {"payload_id": p1["payload_id"], "agent_id": "ep-other", "collectors": []}

        results: list[tuple[str, object]] = []
        import threading

        def submit(tag, pl):
            try:
                res = journal.append({"payload_id": pl["payload_id"], "scheme": "tls-batch-v1"}, pl, priority="critical")
                results.append((tag, res))
            except Exception as exc:
                results.append((tag, exc))

        t1 = threading.Thread(target=submit, args=("ok1", p1))
        t2 = threading.Thread(target=submit, args=("bad", p1_conflict))
        t3 = threading.Thread(target=submit, args=("ok2", p2))
        t1.start(); t2.start(); t3.start()
        t1.join(5); t2.join(5); t3.join(5)

        res_map = dict(results)
        assert isinstance(res_map["ok1"], int) and res_map["ok1"] >= 1
        assert isinstance(res_map["ok2"], int) and res_map["ok2"] >= 1
        assert isinstance(res_map["bad"], ValueError)

        st = journal.status(p1["payload_id"])
        assert st is not None and st["status"] == "durably_accepted"

        meta = journal.pending_meta()
        assert len(meta) == 2 and all(m["priority"] == "critical" for m in meta)

        # Corrupt one row's ciphertext directly and confirm CorruptJournalRecordError + quarantine()
        seq_bad = res_map["ok1"]
        with journal._lock:
            journal._db.execute("UPDATE receipts SET data = ? WHERE seq = ?", (b"corrupted-blob", seq_bad))
            journal._db.commit()

        with pytest.raises(CorruptJournalRecordError):
            journal.fetch_by_seqs([seq_bad, res_map["ok2"]])

        journal.quarantine([seq_bad], reason="corrupted_test")
        assert journal.status(p1["payload_id"])["status"] == "quarantined"
        healthy = journal.fetch_by_seqs([m["seq"] for m in journal.pending_meta()])
        assert len(healthy) == 1 and healthy[0]["payload_id"] == p2["payload_id"]
    finally:
        journal.close()


@pytest.fixture
def batch_app(tmp_path, monkeypatch):
    aes_key = os.urandom(32)
    monkeypatch.setenv("INSIEDR_AES_KEY", base64.b64encode(aes_key).decode())
    monkeypatch.setenv("INSIEDR_REQUIRE_HTTPS", "false")
    monkeypatch.setenv("INSIEDR_AUTH_ENFORCED", "false")
    monkeypatch.setenv("INSIEDR_AGENT_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_ENROLLMENT_TOKEN", "enroll-secret-123")
    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", "op-secret-123")
    monkeypatch.delenv("INSIEDR_AGENT_TOKENS", raising=False)
    monkeypatch.delenv("INSIEDR_AGENT_BEARER_TOKEN", raising=False)

    db_path = str(tmp_path / "pg.sqlite3")
    factory = lambda: sqlite3.connect(db_path, check_same_thread=False)
    pg = PostgresStorage(connection_factory=factory)
    with pg.connection() as conn:
        with closing(conn.cursor()) as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS agents (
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
                    status TEXT,
                    agent_version TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS raw_payloads (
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
                    ciphertext_hash TEXT,
                    decrypted_payload_hash TEXT,
                    encrypted_envelope_json TEXT,
                    validation_status TEXT,
                    UNIQUE (payload_id, received_at)
                )
                """
            )
            cur.execute(AGENT_CREDENTIALS_DDL)
            cur.execute(COMMAND_AUDIT_DDL)
        conn.commit()
    ch_mock = Mock()
    if not hasattr(pg, "fleet"):
        pg.fleet = FleetRepository(pg, ch_mock)
    archive_pg = PG(str(tmp_path / "archive.sqlite3"))
    archive = PostgresArchive(archive_pg, chunk_rows=16, chunk_bytes=65536)
    archive.ensure_schema()
    journal = IngestJournal(tmp_path / "journal", os.urandom(32), reserve_bytes=0, group_seconds=0.002)
    ch_source = Source()
    legacy = SimpleNamespace(
        pg=pg,
        ch=ch_mock,
        fleet=pg.fleet,
        get_payload=lambda pid: None,
        close=Mock(),
        register_agent_credential=pg.register_agent_credential,
        resolve_agent_credential=pg.resolve_agent_credential,
        upsert_heartbeat=Mock(),
        get_pending_tasks=Mock(return_value=[]),
        list_agents=Mock(return_value=[]),
    )
    ram = RAMTelemetryStorage(
        legacy,
        journal,
        ch_source,
        archive,
        start=False,
    )
    app = create_app(storage=ram, apply_migrations=False)
    # Use a fresh admission controller per test fixture so token buckets don't bleed across tests
    from server.api import ingestion as ingestion_mod

    fresh_ctrl = AdmissionController()
    app.state.admission_controller = fresh_ctrl
    monkeypatch.setattr(ingestion_mod, "admission_controller", fresh_ctrl)
    try:
        with TestClient(app) as client:
            yield client, aes_key, ram
    finally:
        ram.close()
        journal.close()
        archive_pg.db.close()


def test_agent_enrollment_batch_ingest_zstd_aesgcm_idempotency_and_status(batch_app, monkeypatch):
    from server.services.notification_service import notification_service

    notices = []
    monkeypatch.setattr(notification_service, "notify_telemetry_committed", lambda **kw: notices.append(kw))
    client, aes_key, ram = batch_app

    # Unauthenticated batch request fails closed (401)
    b1 = _make_batch_dict(endpoint_id="ep-win-01", count=2)
    assert client.post("/api/v1/ingest/batch", json=b1).status_code == 401

    # Enroll ep-win-01 with enrollment token
    reg = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": "ep-win-01", "hostname": "WIN11-01", "agent_epoch": "epoch-001"},
        headers={"X-Enrollment-Token": "enroll-secret-123"},
    )
    assert reg.status_code == 200, reg.text
    token = reg.json()["agent_token"]
    assert reg.json()["token_issued"] is True and token

    # Fetch adaptive policy with issued token
    pol = client.get("/api/v1/agent/policy", headers={"Authorization": f"Bearer {token}", "X-Agent-ID": "ep-win-01"})
    assert pol.status_code == 200
    assert pol.json()["compression"]["algorithm"] == "zstd"

    # Spoofed endpoint_id using ep-win-01's token -> 403
    spoof = _make_batch_dict(endpoint_id="ep-victim-99", count=1)
    assert client.post("/api/v1/ingest/batch", json=spoof, headers={"Authorization": f"Bearer {token}"}).status_code == 403

    # 1. Zstd-compressed JSON batch -> 202 durably_accepted
    compressed_body = _zstd_compress(json.dumps(b1).encode("utf-8"))
    r1 = client.post(
        "/api/v1/ingest/batch",
        content=compressed_body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Encoding": "zstd",
            "Content-Type": "application/json",
        },
    )
    assert r1.status_code == 202, r1.text
    body1 = r1.json()
    assert body1["status"] == "durably_accepted"
    assert body1["accepted_events"] == 2
    assert body1["duplicate"] is False

    # Replay same batch -> 202 duplicate=True
    r1_dup = client.post(
        "/api/v1/ingest/batch",
        content=compressed_body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Encoding": "zstd",
            "Content-Type": "application/json",
        },
    )
    assert r1_dup.status_code == 202
    assert r1_dup.json()["duplicate"] is True

    # Conflicting batch_id with mutated payload -> 409 Conflict
    b1_conflict = _make_batch_dict(batch_id=b1["batch_id"], endpoint_id="ep-win-01", count=3, seq_start=10)
    r1_conflict = client.post(
        "/api/v1/ingest/batch",
        json=b1_conflict,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r1_conflict.status_code == 409

    # 2. AES-256-GCM WireEnvelope wrapping zstd-compressed TelemetryBatch
    b2 = _make_batch_dict(endpoint_id="ep-win-01", count=2, seq_start=4)
    inner_zstd = _zstd_compress(json.dumps(b2).encode("utf-8"))
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, inner_zstd, AES_GCM_AAD)
    wire = {
        "protocol_version": "2.0",
        "scheme": "aes-256-gcm",
        "key_id": "v1",
        "payload_id": b2["batch_id"],
        "compression": "zstd",
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }
    r2 = client.post("/api/v1/ingest/batch", json=wire, headers={"Authorization": f"Bearer {token}"})
    assert r2.status_code == 202, r2.text
    assert r2.json()["duplicate"] is False

    # Unsupported encoding -> 415
    assert (
        client.post(
            "/api/v1/ingest/batch",
            content=b"{}",
            headers={"Authorization": f"Bearer {token}", "Content-Encoding": "br"},
        ).status_code
        == 415
    )

    # Flush replay and verify batch status + Prometheus metrics
    assert not notices
    ram.replay_once()
    assert sum(n["committed_events"] for n in notices) == 4
    assert all(n["tenant_id"] for n in notices)
    st = client.get(
        f"/api/v1/ingest/status/{b1['batch_id']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert st.status_code == 200
    assert st.json()["status"] == "committed"

    st_missing = client.get(
        f"/api/v1/ingest/status/{uuid.uuid4()}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert st_missing.status_code == 200 and st_missing.json()["status"] == "not_found"

    metrics_text = client.get("/internal/metrics").text
    assert "ingest_received_events_total" in metrics_text
    assert "ingest_accepted_events_total" in metrics_text
    assert "ingest_duplicate_events_total" in metrics_text
    assert "ingest_ack_latency_seconds_count" in metrics_text


def test_batch_ingest_429_rate_limit_and_413_payload_limit(batch_app):
    client, _aes_key, _ram = batch_app
    reg = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": "ep-noisy", "hostname": "WIN-NOISY", "agent_epoch": "e1"},
        headers={"X-Enrollment-Token": "enroll-secret-123"},
    )
    assert reg.status_code == 200
    token = reg.json()["agent_token"]

    # Configure tight rate limiter on app.state.admission_controller
    from server.api import ingestion as ingestion_mod

    tight_ctrl = AdmissionController(
        limiter=EndpointTokenBucketLimiter(rate_eps=1.0, burst_events=3.0),
    )
    client.app.state.admission_controller = tight_ctrl
    ingestion_mod.admission_controller = tight_ctrl

    b_ok = _make_batch_dict(endpoint_id="ep-noisy", count=3, seq_start=1)
    assert client.post("/api/v1/ingest/batch", json=b_ok, headers={"Authorization": f"Bearer {token}"}).status_code == 202

    b_throttled = _make_batch_dict(endpoint_id="ep-noisy", count=3, seq_start=4)
    throttled = client.post("/api/v1/ingest/batch", json=b_throttled, headers={"Authorization": f"Bearer {token}"})
    assert throttled.status_code == 429
    assert int(throttled.headers["Retry-After"]) >= 1
    assert throttled.json()["retry_after_ms"] >= 100

    # Compressed payload > 2 MiB fails with 413 Payload Too Large
    oversized = b"{" + (b"x" * (2 * 1024 * 1024 + 32))
    r_413 = client.post(
        "/api/v1/ingest/batch",
        content=oversized,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    assert r_413.status_code == 413


def test_stage5_print_normalization_and_endpoint_sensor_health():
    from server.storage.endpoint_events import canonical_event_type

    assert canonical_event_type("print-monitor") == "print"
    assert canonical_event_type("cloud-sync") == "file"


def test_stage6_key_and_token_rotation_across_resend_horizon_and_signed_policy(batch_app, tmp_path):
    import hashlib
    from datetime import datetime, timedelta, timezone
    from server.crypto.aesgcm_plugin import AESGCMPlugin, AES_GCM_AAD
    from shared.crypto_utils import b64encode
    from tests.test_ram_telemetry import PG

    # 1. AES-GCM Keyring retains historical key_v1 so delayed offline batches decrypt after rotating to key_v2
    old_key = b"A" * 32
    new_key = b"B" * 32
    plugin = AESGCMPlugin(
        new_key,
        previous_keys={
            "key-v1": {
                "key": old_key,
                "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            }
        },
    )
    nonce = b"N" * 12
    ct = AESGCM(old_key).encrypt(nonce, b'{"delayed":true}', AES_GCM_AAD)
    envelope = {
        "scheme": "aes-256-gcm",
        "key_id": "key-v1",
        "nonce": b64encode(nonce),
        "ciphertext": b64encode(ct),
    }
    assert plugin.decrypt(envelope) == b'{"delayed":true}'

    # 2. FleetRepository credential rotation keeps old token valid across grace horizon & rejects once expired
    pg = PG(str(tmp_path / "rot_test.sqlite3"))
    pg.db.execute("CREATE TABLE agents (agent_id TEXT PRIMARY KEY, hostname TEXT, first_seen_at TEXT, last_seen_at TEXT, status TEXT)")
    pg.db.execute(AGENT_CREDENTIALS_DDL)
    pg.db.commit()
    repo = FleetRepository(pg)

    tok1 = "tok-initial-horizon"
    tok2 = "tok-rotated-horizon"
    h1 = hashlib.sha256(tok1.encode()).hexdigest()
    h2 = hashlib.sha256(tok2.encode()).hexdigest()
    assert repo.register_agent_credential("ep-rot", h1, hostname="WIN-ROT", grace_hours=24) == "issued"
    assert repo.resolve_agent_credential(h1) == "ep-rot"

    # F5: rotation needs the current token; a bare re-registration is refused.
    assert repo.register_agent_credential("ep-rot", h2, hostname="WIN-ROT", grace_hours=24) == "exists"
    assert repo.register_agent_credential(
        "ep-rot", h2, hostname="WIN-ROT", grace_hours=24, current_token_hash=h1,
    ) == "rotated"
    assert repo.resolve_agent_credential(h2) == "ep-rot"
    assert repo.resolve_agent_credential(h1) == "ep-rot"  # Retained during resend horizon

    # Expire the previous token grace timestamp -> old token must now fail resolution
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    pg.db.execute("UPDATE agent_credentials SET previous_token_expires_at = ? WHERE agent_id = ?", (past_iso, "ep-rot"))
    pg.db.commit()
    assert repo.resolve_agent_credential(h1) is None
    assert repo.resolve_agent_credential(h2) == "ep-rot"
    pg.db.close()

    # 3. Signed policy endpoint returns policy_matrix + HMAC signature
    client, _aes_key, _ram = batch_app
    reg = client.post(
        "/api/v1/agent/register",
        json={"endpoint_id": "ep-pol-s6", "hostname": "WIN-POL", "agent_epoch": "e1"},
        headers={"X-Enrollment-Token": "enroll-secret-123"},
    )
    assert reg.status_code == 200
    tok = reg.json()["agent_token"]
    pol_res = client.get("/api/v1/agent/policy", headers={"Authorization": f"Bearer {tok}"})
    assert pol_res.status_code == 200
    pol_body = pol_res.json()
    assert pol_body["policy_matrix"]["audit_only_mode"] is True
    assert isinstance(pol_body["signature_hmac"], str) and len(pol_body["signature_hmac"]) == 64
