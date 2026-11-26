"""Comprehensive Phase 1-3 P0 verification tests for v1 SOC API, RBAC, isolation, snapshots, and scheduler."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from server.api.cache import api_cache
from server.app import create_app
from server.security.tenant_scope import normalize_tenant_id
from server.services.query_scheduler import HDDQueryScheduler
from server.storage.operational_repo import OperationalRepository
from server.storage.postgres_storage import PostgresStorage, _SQLiteParamAdapter
from server.storage.watermark import watermark_tracker


def _make_soc_storage() -> tuple[PostgresStorage, sqlite3.Connection]:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.executescript(
        """
        CREATE TABLE agents (
            agent_id TEXT PRIMARY KEY,
            tenant_id TEXT DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40',
            hostname TEXT NOT NULL,
            ip_address TEXT,
            agent_version TEXT,
            status TEXT DEFAULT 'active',
            username_last_seen TEXT,
            os_version TEXT,
            last_seen_at TEXT
        );
        CREATE TABLE raw_payloads (
            payload_id TEXT PRIMARY KEY,
            tenant_id TEXT DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40',
            ingest_seq INTEGER DEFAULT 0,
            agent_id TEXT NOT NULL,
            received_at TEXT NOT NULL,
            envelope_created_at TEXT,
            payload_collected_at TEXT,
            hostname TEXT,
            username TEXT,
            crypto_scheme TEXT,
            key_id TEXT,
            nonce_hash TEXT,
            ciphertext_hash TEXT,
            decrypted_payload_hash TEXT,
            encrypted_envelope_json TEXT,
            validation_status TEXT NOT NULL
        );
        CREATE TABLE collector_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT NOT NULL,
            tenant_id TEXT DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40',
            ingest_seq INTEGER DEFAULT 0,
            agent_id TEXT NOT NULL,
            collector TEXT NOT NULL,
            collector_collected_at TEXT,
            hostname TEXT,
            status TEXT NOT NULL,
            payload_json TEXT
        );
        CREATE TABLE risk_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT NOT NULL,
            tenant_id TEXT DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40',
            agent_id TEXT NOT NULL,
            username TEXT,
            risk_level TEXT NOT NULL,
            summary TEXT,
            correlated_signals_json TEXT,
            risk_score REAL NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE normalized_features (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT,
            agent_id TEXT,
            username TEXT,
            feature_name TEXT,
            feature_value_text TEXT,
            feature_value_numeric REAL
        );
        CREATE TABLE clickhouse_outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_id TEXT NOT NULL,
            tenant_id TEXT DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40',
            ingest_seq INTEGER DEFAULT 0,
            table_name TEXT NOT NULL,
            record_json TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            attempts INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            completed_at TEXT,
            error_message TEXT
        );
        CREATE TABLE agent_tasks (
            task_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            command TEXT NOT NULL,
            params_json TEXT,
            signature TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            exit_code INTEGER,
            message TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            dispatched_at TEXT,
            acknowledged_at TEXT,
            lease_expires_at TEXT,
            dispatch_count INTEGER DEFAULT 0,
            completed_at TEXT
        );
        CREATE TABLE command_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            command TEXT NOT NULL,
            params_json TEXT,
            actor_id TEXT,
            actor_role TEXT,
            ip_address TEXT,
            status TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """
    )

    @contextmanager
    def connection():
        yield _SQLiteParamAdapter(conn)

    storage = PostgresStorage.__new__(PostgresStorage)
    storage.connection = connection
    storage._is_sqlite = True
    storage.telemetry_read_backend = "postgres"
    storage.ch = None
    OperationalRepository(storage).ensure_sqlite_schema()
    return storage, conn


def _seed_event(
    conn: sqlite3.Connection,
    *,
    payload_id: str,
    tenant_raw: str,
    ingest_seq: int,
    agent_id: str,
    hostname: str,
    username: str,
    collector: str,
    status: str,
    collected_at: str,
    payload: dict,
) -> None:
    tid = normalize_tenant_id(tenant_raw)
    conn.execute(
        "INSERT OR REPLACE INTO agents (agent_id, tenant_id, hostname, status, username_last_seen, last_seen_at) VALUES (?, ?, ?, 'active', ?, ?)",
        (agent_id, tid, hostname, username, collected_at),
    )
    conn.execute(
        """
        INSERT INTO raw_payloads (
            payload_id, tenant_id, ingest_seq, agent_id, received_at, envelope_created_at,
            payload_collected_at, hostname, username, crypto_scheme, key_id,
            nonce_hash, ciphertext_hash, decrypted_payload_hash, encrypted_envelope_json, validation_status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'aes-256-gcm', 'k1', 'nh', 'ch', 'dh', '{}', 'accepted')
        """,
        (payload_id, tid, ingest_seq, agent_id, collected_at, collected_at, collected_at, hostname, username),
    )
    conn.execute(
        """
        INSERT INTO collector_results (
            payload_id, tenant_id, ingest_seq, agent_id, collector,
            collector_collected_at, hostname, status, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (payload_id, tid, ingest_seq, agent_id, collector, collected_at, hostname, status, json.dumps(payload)),
    )
    conn.execute(
        """
        INSERT INTO soc_ingest_watermarks (tenant_id, committed_seq, replicated_seq, updated_at)
        VALUES (?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(tenant_id) DO UPDATE SET
            committed_seq = MAX(soc_ingest_watermarks.committed_seq, excluded.committed_seq),
            replicated_seq = MAX(soc_ingest_watermarks.replicated_seq, excluded.replicated_seq)
        """,
        (tid, ingest_seq, ingest_seq),
    )
    conn.commit()


@pytest.fixture
def soc_env(monkeypatch, tmp_path):
    api_cache.clear()
    watermark_tracker._next_fallback.clear()
    watermark_tracker._inflight.clear()
    watermark_tracker._committed.clear()
    watermark_tracker._watermark.clear()
    monkeypatch.setenv(
        "INSIEDR_OPERATOR_ROLES",
        ";".join([
            "viewer-alpha:soc_viewer@tenant-alpha",
            "analyst-alpha:soc_analyst@tenant-alpha",
            "analyst-beta:soc_analyst@tenant-beta",
            "admin-alpha:admin@tenant-alpha",
        ]),
    )
    monkeypatch.setenv("INSIEDR_EXPORTS_DIR", str(tmp_path / "exports"))
    storage, conn = _make_soc_storage()
    app = create_app(storage=storage, apply_migrations=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, storage, conn
    conn.close()


def test_strict_auth_and_rbac_enforcement(soc_env):
    client, _, conn = soc_env
    now_iso = datetime.now(timezone.utc).isoformat()
    _seed_event(
        conn,
        payload_id="p-rbac-1",
        tenant_raw="tenant-alpha",
        ingest_seq=1,
        agent_id="ep-a1",
        hostname="WIN-ALPHA-1",
        username="alice",
        collector="process",
        status="warning",
        collected_at=now_iso,
        payload={"process_name": "powershell.exe", "secret_cmd": "whoami"},
    )

    # 1. Unauthenticated access rejected with 401
    assert client.post("/api/v1/events/search", json={}).status_code == 401
    assert client.get("/api/v1/events/watermark").status_code == 401
    assert client.get("/api/v1/saved-views").status_code == 401
    assert client.get("/api/v1/endpoints").status_code == 401
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/system/health").status_code == 401

    # 2. soc_viewer can read metadata search but NOT search payload, write views, mutate alerts, or export
    viewer_hdr = {"Authorization": "Bearer viewer-alpha"}
    ok_search = client.post("/api/v1/events/search", json={"search": "WIN-ALPHA-1"}, headers=viewer_hdr)
    assert ok_search.status_code == 200
    assert len(ok_search.json()["items"]) == 1

    denied_payload = client.post(
        "/api/v1/events/search",
        json={"search": "whoami", "search_scope": "payload"},
        headers=viewer_hdr,
    )
    assert denied_payload.status_code == 403

    denied_view = client.post(
        "/api/v1/saved-views",
        json={"view_name": "My View", "filters": {}},
        headers=viewer_hdr,
    )
    assert denied_view.status_code == 403

    denied_alert = client.patch(
        "/api/v1/alerts/1",
        json={"status": "triaged"},
        headers=viewer_hdr,
    )
    assert denied_alert.status_code == 403

    denied_export = client.post("/api/v1/exports", json={"format": "csv"}, headers=viewer_hdr)
    assert denied_export.status_code == 403

    # 3. soc_analyst CAN perform payload search, triage alerts, save views
    analyst_hdr = {"Authorization": "Bearer analyst-alpha"}
    ok_payload = client.post(
        "/api/v1/events/search",
        json={"search": "whoami", "search_scope": "payload"},
        headers=analyst_hdr,
    )
    assert ok_payload.status_code == 200
    assert len(ok_payload.json()["items"]) == 1


def test_strict_multitenant_isolation_and_snapshot_binding(soc_env):
    client, _, conn = soc_env
    now = datetime.now(timezone.utc)
    t_a = (now - timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")
    t_b = (now - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")

    _seed_event(
        conn,
        payload_id="p-alpha",
        tenant_raw="tenant-alpha",
        ingest_seq=10,
        agent_id="ep-alpha",
        hostname="ALPHA-HOST",
        username="alice",
        collector="usb",
        status="success",
        collected_at=t_a,
        payload={"device_id": "USB-ALPHA"},
    )
    _seed_event(
        conn,
        payload_id="p-beta",
        tenant_raw="tenant-beta",
        ingest_seq=20,
        agent_id="ep-beta",
        hostname="BETA-HOST",
        username="bob",
        collector="usb",
        status="success",
        collected_at=t_b,
        payload={"device_id": "USB-BETA"},
    )

    alpha_hdr = {"Authorization": "Bearer analyst-alpha"}
    admin_alpha_hdr = {"Authorization": "Bearer admin-alpha"}
    beta_hdr = {"Authorization": "Bearer analyst-beta"}

    # Client-supplied foreign tenant_id rejected 403
    spoof = client.post(
        "/api/v1/events/search",
        json={"tenant_id": normalize_tenant_id("tenant-beta")},
        headers=alpha_hdr,
    )
    assert spoof.status_code == 403

    # Alpha only sees ALPHA-HOST, Beta only sees BETA-HOST
    res_a = client.post("/api/v1/events/search", json={}, headers=alpha_hdr)
    assert res_a.status_code == 200
    hosts_a = [item["hostname"] for item in res_a.json()["items"]]
    assert hosts_a == ["ALPHA-HOST"]
    alpha_event_id = res_a.json()["items"][0]["event_id"]
    alpha_snap = res_a.json()["pagination"]["snapshot"]

    res_b = client.post("/api/v1/events/search", json={}, headers=beta_hdr)
    assert res_b.status_code == 200
    hosts_b = [item["hostname"] for item in res_b.json()["items"]]
    assert hosts_b == ["BETA-HOST"]

    # Cross-tenant event detail access blocked 403
    assert client.get(f"/api/v1/events/{alpha_event_id}", headers=beta_hdr).status_code == 403
    assert client.get(f"/api/v1/events/{alpha_event_id}", headers=alpha_hdr).status_code == 200

    # Cross-tenant snapshot reuse blocked 403
    cross_snap = client.post("/api/v1/events/search", json={"snapshot": alpha_snap}, headers=beta_hdr)
    assert cross_snap.status_code == 403


def test_snapshot_stability_prevents_page_drift_under_continuous_ingestion(soc_env):
    client, _, conn = soc_env
    base = datetime.now(timezone.utc) - timedelta(minutes=10)
    for idx in range(1, 6):
        ts = (base + timedelta(seconds=idx * 10)).strftime("%Y-%m-%d %H:%M:%S")
        _seed_event(
            conn,
            payload_id=f"p-snap-{idx}",
            tenant_raw="tenant-alpha",
            ingest_seq=idx,
            agent_id="ep-1",
            hostname="WIN-SNAP-01",
            username="alice",
            collector="file",
            status="success",
            collected_at=ts,
            payload={"file_path": f"C:\\work\\doc{idx}.txt"},
        )

    hdr = {"Authorization": "Bearer analyst-alpha"}
    fixed_range = {
        "start": (base - timedelta(minutes=1)).isoformat(),
        "end": (base + timedelta(minutes=5)).isoformat(),
    }
    p1 = client.post("/api/v1/events/search", json={"limit": 2, "time_range": fixed_range}, headers=hdr)
    assert p1.status_code == 200
    b1 = p1.json()
    assert len(b1["items"]) == 2
    assert b1["meta"]["snapshot_seq"] == 5
    snap = b1["pagination"]["snapshot"]
    cur = b1["pagination"]["next_cursor"]

    # Concurrent ingestion commits seq=6 and seq=7 BEFORE analyst clicks Page 2
    ts_new = (base + timedelta(seconds=90)).strftime("%Y-%m-%d %H:%M:%S")
    _seed_event(
        conn,
        payload_id="p-snap-6",
        tenant_raw="tenant-alpha",
        ingest_seq=6,
        agent_id="ep-1",
        hostname="WIN-NEW-06",
        username="alice",
        collector="file",
        status="success",
        collected_at=ts_new,
        payload={"file_path": "C:\\work\\doc6.txt"},
    )

    seen_ids = [item["payload_id"] for item in b1["items"]]
    while cur:
        pn = client.post(
            "/api/v1/events/search",
            json={"limit": 2, "cursor": cur, "snapshot": snap, "time_range": fixed_range},
            headers=hdr,
        )
        assert pn.status_code == 200
        bn = pn.json()
        seen_ids.extend(item["payload_id"] for item in bn["items"])
        cur = bn["pagination"]["next_cursor"]

    # Snapshot bounded pagination returns EXACTLY seq 1..5 without duplicates or newly arrived seq=6
    assert seen_ids == ["p-snap-5", "p-snap-4", "p-snap-3", "p-snap-2", "p-snap-1"]
    assert len(set(seen_ids)) == 5


def test_saved_views_crud_and_alert_triage_and_export_lifecycle(soc_env):
    client, _, conn = soc_env
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    _seed_event(
        conn,
        payload_id="p-exp-1",
        tenant_raw="tenant-alpha",
        ingest_seq=1,
        agent_id="ep-1",
        hostname="WIN-EXP-01",
        username="alice",
        collector="process",
        status="warning",
        collected_at=now_iso,
        payload={"process_name": "cmd.exe"},
    )
    conn.execute(
        "INSERT INTO risk_events (payload_id, tenant_id, agent_id, username, risk_level, summary, correlated_signals_json, risk_score, created_at) "
        "VALUES ('p-exp-1', ?, 'ep-1', 'alice', 'HIGH', 'Suspicious cmd', '{}', 85.0, ?)",
        (normalize_tenant_id("tenant-alpha"), now_iso),
    )
    conn.commit()

    alpha_hdr = {"Authorization": "Bearer analyst-alpha"}
    admin_alpha_hdr = {"Authorization": "Bearer admin-alpha"}
    beta_hdr = {"Authorization": "Bearer analyst-beta"}

    # Saved views CRUD & tenant scoping
    create_res = client.post(
        "/api/v1/saved-views",
        json={
            "view_name": "High Risk Processes",
            "filters": {"event_types": ["process"], "severity_min": 70},
            "columns": ["event_time", "hostname", "process_name"],
            "is_shared": True,
        },
        headers=alpha_hdr,
    )
    assert create_res.status_code == 200
    view_id = create_res.json()["view_id"]

    assert len(client.get("/api/v1/saved-views", headers=alpha_hdr).json()["items"]) == 1
    assert client.get("/api/v1/saved-views", headers=beta_hdr).json()["items"] == []
    assert client.delete(f"/api/v1/saved-views/{view_id}", headers=beta_hdr).status_code == 404
    assert client.delete(f"/api/v1/saved-views/{view_id}", headers=alpha_hdr).status_code == 200

    # Alerts list + triage
    alerts_res = client.get("/api/v1/alerts", headers=alpha_hdr)
    assert alerts_res.status_code == 200
    assert alerts_res.json()["counts"]["high"] == 1
    alert_id = alerts_res.json()["items"][0]["alert_id"]
    patch_res = client.patch(
        f"/api/v1/alerts/{alert_id}",
        json={"status": "investigating", "note": "Reviewing process tree"},
        headers=alpha_hdr,
    )
    assert patch_res.status_code == 200
    assert client.get("/api/v1/alerts", headers=alpha_hdr).json()["items"][0]["status"] == "investigating"

    # Async export workflow (requires senior_analyst or admin; soc_analyst gets 403)
    assert client.post("/api/v1/exports", json={"format": "csv", "max_rows": 100}, headers=alpha_hdr).status_code == 403
    exp_res = client.post("/api/v1/exports", json={"format": "csv", "max_rows": 100}, headers=admin_alpha_hdr)
    assert exp_res.status_code == 202
    export_id = exp_res.json()["export_id"]

    status_data = None
    for _ in range(30):
        st = client.get(f"/api/v1/exports/{export_id}", headers=admin_alpha_hdr)
        assert st.status_code == 200
        status_data = st.json()
        if status_data["status"] == "completed":
            break
        time.sleep(0.05)

    assert status_data is not None and status_data["status"] == "completed"
    assert status_data["row_count"] == 1
    assert client.get(f"/api/v1/exports/{export_id}", headers=beta_hdr).status_code == 403

    dl = client.get(status_data["download_url"], headers=admin_alpha_hdr)
    assert dl.status_code == 200
    assert "WIN-EXP-01" in dl.text


def test_hdd_query_scheduler_returns_429_when_budget_exhausted():
    from server.api.errors import QueryBusyError

    scheduler = HDDQueryScheduler(global_budget=1)
    with scheduler.admit("fleet_historical_search"):
        with pytest.raises(QueryBusyError) as exc:
            with scheduler.admit("fleet_historical_search"):
                pass
        assert exc.value.status_code == 429
        assert exc.value.retry_after >= 1


def test_stage5_endpoint_sensor_health_api_and_tenant_scoping(soc_env):
    from unittest.mock import Mock

    client, storage, conn = soc_env
    conn.execute(
        "INSERT INTO agents (agent_id, tenant_id, hostname, status) VALUES (?, ?, ?, ?)",
        ("ep-s5-ui", normalize_tenant_id("tenant-alpha"), "WIN-S5-UI", "active"),
    )
    conn.commit()
    storage.get_latest_collector_states = Mock(
        return_value=[
            {
                "collector": "sensor-health",
                "status": "ok",
                "collector_collected_at": "2026-11-26T10:00:00Z",
                "payload_json": {
                    "etw_active": True,
                    "total_dropped_events": 3,
                    "coverage_gap": True,
                    "last_gap_reason": "etw_buffer_lag",
                    "collector_manifest": [
                        {"canonical_name": "print-monitor", "capability": "partial", "input_mode": "replay"},
                        {"canonical_name": "lsass-monitor", "capability": "partial", "input_mode": "replay"},
                    ],
                },
            },
            {
                "collector": "lsass-monitor",
                "status": "unsupported",
                "collector_collected_at": "2026-11-26T10:00:00Z",
                "error_message": "SACL disabled",
                "payload_json": {"coverage_status": "unavailable"},
            },
            {
                "collector": "print-monitor",
                "status": "ok",
                "collector_collected_at": "2026-11-26T10:00:00Z",
                "source_quality": {"partial": True},
                "payload_json": {"printers_installed": 2, "print_jobs_status": "unavailable"},
            },
        ]
    )

    alpha_hdr = {"Authorization": "Bearer analyst-alpha"}
    beta_hdr = {"Authorization": "Bearer analyst-beta"}

    assert client.get("/api/v1/endpoints/ep-s5-ui/sensor-health", headers=beta_hdr).status_code == 404
    res = client.get("/api/v1/endpoints/ep-s5-ui/sensor-health", headers=alpha_hdr)
    assert res.status_code == 200
    body = res.json()
    assert body["endpoint_id"] == "ep-s5-ui"
    assert body["etw_active"] is True
    assert body["dropped_events"] == 3
    assert body["coverage_gap"] is True
    by_col = {c["collector"]: c for c in body["collectors"]}
    assert by_col["lsass-monitor"]["status"] == "unavailable"
    assert by_col["print-monitor"]["status"] == "partial"


def test_stage6_case_evidence_retrieval_audit_and_rbac(soc_env):
    client, storage, conn = soc_env
    conn.execute(
        "INSERT INTO agents (agent_id, tenant_id, hostname, status) VALUES (?, ?, ?, ?)",
        ("ep-case-1", normalize_tenant_id("tenant-alpha"), "WIN-CASE-01", "active"),
    )
    conn.commit()

    viewer_hdr = {"Authorization": "Bearer viewer-alpha"}
    alpha_hdr = {"Authorization": "Bearer analyst-alpha"}
    beta_hdr = {"Authorization": "Bearer analyst-beta"}

    req_body = {
        "case_id": "CASE-777",
        "evidence_type": "file_metadata_hash",
        "target_path": r"C:\Work\Confidential.docx",
        "ttl_minutes": 45,
    }
    assert client.post("/api/v1/endpoints/ep-case-1/case-evidence", json=req_body, headers=viewer_hdr).status_code == 403
    assert client.post("/api/v1/endpoints/ep-case-1/case-evidence", json=req_body, headers=beta_hdr).status_code == 404
    assert client.post(
        "/api/v1/endpoints/ep-case-1/case-evidence",
        json={"case_id": "", "evidence_type": "diagnostics"},
        headers=alpha_hdr,
    ).status_code == 422

    ok_res = client.post("/api/v1/endpoints/ep-case-1/case-evidence", json=req_body, headers=alpha_hdr)
    assert ok_res.status_code == 200
    data = ok_res.json()
    assert data["case_id"] == "CASE-777"
    assert isinstance(data["task_id"], str) and len(data["task_id"]) >= 8
    assert conn.execute("SELECT status FROM agent_tasks WHERE task_id = ?", (data["task_id"],)).fetchone() == ("pending",)
    assert conn.execute("SELECT status FROM command_audit_log WHERE task_id = ?", (data["task_id"],)).fetchone() == ("queued",)

    audit_res = client.get("/api/v1/endpoints/ep-case-1/case-evidence/audit", headers=alpha_hdr)
    assert audit_res.status_code == 200
    items = audit_res.json()["items"]
    assert len(items) == 1
    assert items[0]["case_id"] == "CASE-777"
    assert items[0]["evidence_type"] == "file_metadata_hash"
    assert client.get("/api/v1/endpoints/ep-case-1/case-evidence/audit", headers=beta_hdr).status_code == 404
