"""Encrypted-only storage (the production default): every export returns the event it names, with its fields filled."""
from __future__ import annotations

import csv
import io
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.api.export import _iter_chunked_rows
from server.crypto.aesgcm_plugin import AES_GCM_AAD, AESGCMPlugin
from server.ingestion.models import TelemetryBatch, batch_to_internal_payload
from server.plugin_registry import registry
from server.proto.codec import telemetry_batch_model_to_proto_bytes, telemetry_batch_proto_to_model
from server.security.tenant_scope import normalize_tenant_id
from server.services import export_engine as engine
from server.services import telemetry_router as router
from shared.crypto_utils import b64encode
from tests.test_batch_ingestion import _zstd_compress
from tests.test_live_telemetry_l1 import ALPHA, l1_env  # noqa: F401
from tests.test_smooth_export_x1 import RoutedStorage, _wait_job

STAMP = {"record_schema_version": 2, "agent_version": "2.1.0"}


@pytest.fixture
def stored(l1_env, monkeypatch):  # noqa: F811
    """One agent batch, stored as production stores it: several events of one collector share a timestamp."""
    client, storage, conn = l1_env
    key = os.urandom(32)
    monkeypatch.setitem(registry._plugins, "aes-256-gcm", AESGCMPlugin(key))
    monkeypatch.setenv("INSIEDR_STORE_PLAINTEXT_PAYLOADS", "false")
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    def send(endpoint: str, events: list[tuple[str, dict]]) -> dict:
        batch = {
            "schema_version": 1, "batch_id": str(uuid.uuid4()), "endpoint_id": endpoint, "agent_epoch": "e1",
            "hostname": "WIN-1", "username": "alice", "sequence_start": 1, "sequence_end": len(events),
            "event_count": len(events), "priority": "normal",
            "events": [{"event_id": str(uuid.uuid4()), "sequence": i, "event_time": now, "event_type": name,
                        "event_action": "collected", "status": "success", "payload": {**payload, **STAMP}}
                       for i, (name, payload) in enumerate(events, 1)],
        }
        wire = telemetry_batch_model_to_proto_bytes(TelemetryBatch(**batch))
        nonce = os.urandom(12)
        envelope = {
            "protocol_version": "2.0", "scheme": "aes-256-gcm", "key_id": "v1", "payload_id": batch["batch_id"],
            "created_at": now, "compression": "zstd", "content_format": "protobuf", "nonce": b64encode(nonce),
            "ciphertext": b64encode(AESGCM(key).encrypt(nonce, _zstd_compress(wire), AES_GCM_AAD)),
        }
        payload = batch_to_internal_payload(telemetry_batch_proto_to_model(wire))
        assert storage.store_raw_payload(envelope, {**payload, "tenant_id": ALPHA})
        return batch

    events = [("network", {"dest_ip": f"10.0.0.{n}", "connections_opened": n}) for n in (1, 2, 3)]
    events += [("keystroke-biometrics", {"mean_dwell_time_ms": 60.5 + n, "total_keys_sampled": 40 + n,
                                         "keystroke_timings": [[60.5 + n, 120.25]]}) for n in (1, 2)]
    # As the agent sends it: counters, and the details of each event in `events`.
    events += [("process-watcher", {"process_count": 180, "events": [{"process_name": "secret.exe", "pid": 7}]})]
    batch = send("ep-1", events)
    assert conn.execute("SELECT COUNT(*) FROM collector_results WHERE payload_json IS NOT NULL").fetchone()[0] == 0
    return SimpleNamespace(client=client, storage=storage, conn=conn, batch=batch, now=now, send=send,
                           ids=[e["event_id"] for e in batch["events"]])


def _csv(client, url: str) -> list[dict]:
    res = client.get(url)
    assert res.status_code == 200, res.text
    return list(csv.DictReader(io.StringIO(res.text)))


def test_collector_and_keystroke_exports_return_each_event_once(stored):
    rows = _csv(stored.client, "/api/v1/export/collector-dataset.csv?collector=network")
    assert sorted((r["dest_ip"], r["connections_opened"]) for r in rows) == [
        ("10.0.0.1", "1"), ("10.0.0.2", "2"), ("10.0.0.3", "3")]
    assert {(r["record_schema_version"], r["agent_version"]) for r in rows} == {("2", "2.1.0")}

    keys = _csv(stored.client, "/api/v1/export/keystrokes.csv?agent_id=ep-1")
    assert sorted((r["mean_dwell_time_ms"], r["keystroke_timings"]) for r in keys) == [
        ("61.5", "[[61.5, 120.25]]"), ("62.5", "[[62.5, 120.25]]")]
    past = _csv(stored.client, "/api/v1/export/keystrokes.csv?end=2026-01-01")
    assert past == []


def test_keystroke_export_keeps_agents_that_only_send_window_summaries(stored):
    summary = [("window-summary", {"counters": {"keystroke_samples": 5}, "ending_gauges": {"mean_dwell_time_ms": 99.5}})]
    stored.send("ep-1", summary)  # the same typing as its own records, as averages
    stored.send("ep-old", summary)
    rows = _csv(stored.client, "/api/v1/export/keystrokes.csv")
    assert sorted((r["agent_id"], r["mean_dwell_time_ms"]) for r in rows) == [
        ("ep-1", "61.5"), ("ep-1", "62.5"), ("ep-old", "99.5")]
    assert len(_csv(stored.client, "/api/v1/export/keystrokes.csv?limit=2")) == 2


def test_job_export_without_payload_fills_the_columns_read_from_it(stored):
    res = stored.client.post("/api/v1/exports", json={"format": "csv", "max_rows": 100})
    job = _wait_job(stored.client, res.json()["export_id"])
    rows = _csv(stored.client, job["download_url"])
    assert "payload_json" not in rows[0]
    assert {r["canonical_event_id"] for r in rows} == set(stored.ids)
    assert {(r["record_schema_version"], r["agent_version"]) for r in rows} == {("2", "2.1.0")}
    by_type = {r["event_type"]: r for r in rows}
    assert by_type["process-watcher"]["process_name"] == "secret.exe"
    assert sorted(r["dest_ip"] for r in rows if r["event_type"] == "network") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_event_detail_shows_the_opened_event(stored):
    rows = stored.conn.execute(
        "SELECT id, canonical_event_id FROM collector_results WHERE collector = 'network'").fetchall()
    shown = {cid: stored.client.get(f"/api/v1/events/{row_id}").json()["payload"]["dest_ip"] for row_id, cid in rows}
    assert shown == dict(zip(stored.ids, ("10.0.0.1", "10.0.0.2", "10.0.0.3")))


def test_clickhouse_rows_hold_no_plaintext_and_are_decrypted(stored):
    # Older than the hot window: ClickHouse serves the row, and it stored "{}" as the payload.
    ch = SimpleNamespace(is_connected=lambda: True, _query=lambda sql, params=None, *a, **k: SimpleNamespace(
        result_rows=[(i, "{}") for i in params["ids"]] if "raw_payload_json" in sql else []))
    items = [{"event_id": i, "payload_id": stored.batch["batch_id"], "event_type": "network", "status": "success",
              "event_time": stored.now, "process_name": "", "dest_ip": None} for i in stored.ids[:3]]
    engine.attach_payloads(RoutedStorage(stored.storage, ch), router.CH, normalize_tenant_id(ALPHA), items)
    assert [json.loads(it["payload_json"])["dest_ip"] for it in items] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert [it["dest_ip"] for it in items] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_plaintext_past_postgres_retention_is_looked_up_by_event(stored):
    old = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
    ch = SimpleNamespace(is_connected=lambda: True, _query=lambda sql, params=None, *a, **k: SimpleNamespace(
        result_rows=[(i, json.dumps({"id": i})) for i in params["ids"]]))
    items = [{"event_id": str(900 + n), "canonical_event_id": i, "payload_id": "gone", "event_type": "network",
              "event_time": old} for n, i in enumerate(stored.ids[:3])]
    engine.attach_payloads(RoutedStorage(stored.storage, ch), router.PG, normalize_tenant_id(ALPHA), items)
    assert [json.loads(it["payload_json"])["id"] for it in items] == stored.ids[:3]


def test_rows_arriving_during_an_export_repeat_nothing(monkeypatch):
    monkeypatch.setattr("server.api.export.CHUNK_BATCH_SIZE", 2)
    table = [{"id": n} for n in range(6, 0, -1)]

    def page(limit, offset):
        rows = table[offset:offset + limit]
        table.insert(0, {"id": len(table) + 1})  # newest first: everything already read moves down
        return rows

    ids = [r["id"] for rows in _iter_chunked_rows(None, page, 100) for r in rows]
    assert ids == [6, 5, 4, 3, 2, 1]
