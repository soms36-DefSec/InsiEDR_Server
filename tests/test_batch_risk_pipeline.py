"""F1/F16: batch ingest produces risk events via the queued risk_eval job and live SOC updates."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from server.app import create_app
from server.risk import dispatch
from tests.test_audit_regressions import _make_regression_storage

TOKEN = "tok-risk-batch"


@pytest.fixture(autouse=True)
def detection_on(monkeypatch):
    # The module default is off (audit F4); these tests exercise the enabled path.
    import server.config as config_module

    monkeypatch.setattr(config_module, "ENABLE_DETECTION_PIPELINE", True)
    monkeypatch.setenv("INSIEDR_ENABLE_DETECTION_PIPELINE", "true")
AGENT = "AGENT-RISK-1"


class FakeQueue:
    def __init__(self, accept: bool = True):
        self.jobs: list[tuple[str, dict, int]] = []
        self.accept = accept

    def enqueue(self, task_type, payload, max_attempts=3):
        self.jobs.append((task_type, payload, max_attempts))
        return len(self.jobs) if self.accept else None


def _lsass_batch(seq: int = 1, batch_id: str | None = None) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": 1,
        "batch_id": batch_id or str(uuid.uuid4()),
        "endpoint_id": AGENT,
        "agent_epoch": "epoch-1",
        "hostname": "RISK-PC",
        "username": "mallory",
        "sequence_start": seq,
        "sequence_end": seq,
        "priority": "normal",
        "event_count": 1,
        "events": [{
            "event_id": str(uuid.uuid4()),
            "sequence": seq,
            "event_time": now,
            "event_type": "lsass-monitor",
            "event_action": "handle_request",
            "priority": "normal",
            "status": "success",
            "payload": {"credential_dumping_suspected": True, "target_process": "lsass.exe"},
        }],
    }


@pytest.fixture
def risk_app(monkeypatch):
    monkeypatch.setenv("INSIEDR_REQUIRE_HTTPS", "false")
    monkeypatch.setenv("INSIEDR_AGENT_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_AGENT_TOKENS", f"{TOKEN}:{AGENT}")
    monkeypatch.setenv("INSIEDR_ENABLE_DETECTION_PIPELINE", "true")

    storage, conn = _make_regression_storage()
    stored: dict[str, dict] = {}

    def store_raw_payload(envelope, payload):
        if payload["payload_id"] in stored:
            return False
        stored[payload["payload_id"]] = {"agent_id": payload["agent_id"], "ciphertext_hash": None}
        return True

    storage.store_raw_payload = store_raw_payload
    storage.get_payload = lambda pid: stored.get(pid)
    storage.is_batch_accepted = lambda *a, **k: False
    storage.record_accepted_batch = lambda *a, **k: None

    from server.services.notification_service import notification_service

    soc: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        notification_service, "publish_notification",
        lambda msg_type, *, tenant_id="", payload=None, scope="tenant": soc.append((msg_type, dict(payload or {}))) or {},
    )

    app = create_app(storage=storage, apply_migrations=False)
    try:
        with TestClient(app) as client:
            yield client, storage, conn, soc
    finally:
        conn.close()


def _post(client, body):
    return client.post("/api/v1/ingest/batch", json=body,
                       headers={"Authorization": f"Bearer {TOKEN}", "X-INSIEDR-AGENT-ID": AGENT})


def _risk_rows(conn):
    return conn.execute("SELECT payload_id, agent_id, risk_score, risk_level FROM risk_events").fetchall()


def test_worker_registers_risk_eval_handler(risk_app):
    client, *_ = risk_app
    assert dispatch.RISK_EVAL_TASK in client.app.state.task_queue_worker._handlers


def test_json_batch_is_scored_through_queued_job(risk_app, monkeypatch):
    client, storage, conn, soc = risk_app
    queue = FakeQueue()
    monkeypatch.setattr(dispatch, "_task_queue", queue)

    body = _lsass_batch()
    res = _post(client, body)
    assert res.status_code == 202, res.text
    assert res.json()["duplicate"] is False

    # Scoring is off the ACK path: nothing scored yet, one bounded job queued.
    assert _risk_rows(conn) == []
    assert len(queue.jobs) == 1
    task_type, job, max_attempts = queue.jobs[0]
    assert task_type == "risk_eval" and max_attempts == dispatch.RISK_EVAL_MAX_ATTEMPTS
    assert job["payload_id"] == body["batch_id"]
    assert not any(k.startswith("_") for k in job["payload"])
    assert ("endpoint.status", {
        "endpoint_id": AGENT, "hostname": "RISK-PC", "status": "online",
        "last_seen_at": job["payload"]["collected_at"],
    }) in soc

    # Simulate the TaskWorker draining the job.
    dispatch.make_risk_eval_handler(storage)(job)

    rows = _risk_rows(conn)
    assert len(rows) == 1
    payload_id, agent_id, score, level = rows[0]
    assert payload_id == body["batch_id"] and agent_id == AGENT
    assert score >= 40 and level in ("high", "critical")

    risk_msgs = [p for t, p in soc if t == "risk.updated"]
    assert risk_msgs == [{
        "endpoint_id": AGENT, "hostname": "RISK-PC", "risk_score": score,
        "risk_level": level, "payload_id": body["batch_id"],
    }]
    assert [p for t, p in soc if t == "alert.created"] == risk_msgs


def test_protobuf_batch_is_scored_inline_without_queue(risk_app, monkeypatch):
    from server.ingestion.models import TelemetryBatch
    from server.proto.codec import telemetry_batch_model_to_proto_bytes
    from shared.protocol import INGEST_PROTOBUF_CONTENT_TYPE
    from tests.test_batch_ingestion import _zstd_compress

    client, _, conn, soc = risk_app
    monkeypatch.setattr(dispatch, "_task_queue", None)

    body = _lsass_batch()
    wire = _zstd_compress(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**body)))
    res = client.post("/api/v1/ingest/batch", content=wire, headers={
        "Authorization": f"Bearer {TOKEN}", "X-INSIEDR-AGENT-ID": AGENT,
        "Content-Type": INGEST_PROTOBUF_CONTENT_TYPE, "Content-Encoding": "zstd",
    })
    assert res.status_code == 202, res.text

    rows = _risk_rows(conn)
    assert len(rows) == 1 and rows[0][0] == body["batch_id"] and rows[0][2] >= 40
    assert any(t == "risk.updated" and p["payload_id"] == body["batch_id"] for t, p in soc)


def test_duplicate_batch_is_not_rescored(risk_app, monkeypatch):
    client, _, conn, soc = risk_app
    queue = FakeQueue()
    monkeypatch.setattr(dispatch, "_task_queue", queue)

    body = _lsass_batch()
    assert _post(client, body).json()["duplicate"] is False
    dup = _post(client, body)
    assert dup.status_code == 202 and dup.json()["duplicate"] is True
    assert len(queue.jobs) == 1


def test_disabled_pipeline_skips_risk_job(risk_app, monkeypatch):
    client, _, conn, soc = risk_app
    queue = FakeQueue()
    monkeypatch.setattr(dispatch, "_task_queue", queue)
    monkeypatch.setenv("INSIEDR_ENABLE_DETECTION_PIPELINE", "false")

    assert _post(client, _lsass_batch()).status_code == 202
    assert queue.jobs == []
    assert _risk_rows(conn) == []
    assert not any(t in ("risk.updated", "alert.created") for t, _ in soc)


def test_enqueue_failure_and_oversize_fall_back_inline(risk_app, monkeypatch):
    client, storage, conn, _ = risk_app

    refused = FakeQueue(accept=False)
    monkeypatch.setattr(dispatch, "_task_queue", refused)
    assert _post(client, _lsass_batch(seq=1)).status_code == 202
    assert len(refused.jobs) == 1 and len(_risk_rows(conn)) == 1

    small = FakeQueue()
    monkeypatch.setattr(dispatch, "_task_queue", small)
    monkeypatch.setattr(dispatch, "RISK_TASK_MAX_BYTES", 64)
    assert _post(client, _lsass_batch(seq=2)).status_code == 202
    assert small.jobs == [] and len(_risk_rows(conn)) == 2


def test_handler_honours_pipeline_toggle_after_enqueue(monkeypatch):
    calls = []
    monkeypatch.setattr("server.risk.pipeline.process_telemetry_risk", lambda s, p: calls.append(p) or {})
    monkeypatch.setenv("INSIEDR_ENABLE_DETECTION_PIPELINE", "false")
    dispatch.make_risk_eval_handler(object())({"payload_id": "p", "tenant_id": "t", "payload": {"payload_id": "p"}})
    assert calls == []


def test_legacy_route_uses_shared_helper(monkeypatch):
    from server.api import ingest

    seen = []
    monkeypatch.setattr(ingest, "_store_legacy", lambda s, e, p: True)
    monkeypatch.setattr(dispatch, "schedule_risk_evaluation", lambda s, p, t, *a, **k: seen.append((p["payload_id"], t)))
    assert ingest.persist_legacy(object(), {}, {"payload_id": "legacy-1", "agent_id": "a"}, "tenant-x") is True
    assert seen == [("legacy-1", "tenant-x")]


def test_replay_storage_is_skipped(monkeypatch):
    class ReplayStorage:
        risk_in_replay = True

    monkeypatch.setenv("INSIEDR_ENABLE_DETECTION_PIPELINE", "true")
    queue = FakeQueue()
    assert dispatch.schedule_risk_evaluation(ReplayStorage(), {"payload_id": "x"}, "t", task_queue=queue) == "skipped"
    assert queue.jobs == []


def test_soc_websocket_accepts_risk_updated():
    from server.api.v1.websocket import SOC_MESSAGE_TYPES

    assert {"risk.updated", "alert.created", "endpoint.status"} <= SOC_MESSAGE_TYPES
