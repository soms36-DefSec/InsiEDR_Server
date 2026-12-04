"""Regression tests covering audit fixes across ingestion, endpoint health, case audit, exports, and migrations."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

from fastapi.testclient import TestClient

from server.app import create_app
from server.config import config
from server.security.tenant_scope import normalize_tenant_id
from server.storage.endpoint_events import normalize_collector_events
from server.storage.migration_runner import run_sql_script
from server.storage.operational_repo import OperationalRepository
from server.storage.postgres_storage import PostgresStorage, _SQLiteParamAdapter

ROOT = Path(__file__).resolve().parent.parent


def _make_regression_storage() -> tuple[PostgresStorage, sqlite3.Connection]:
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
            first_seen_at TEXT,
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
            error_type TEXT,
            error_message TEXT,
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
        CREATE TABLE agent_heartbeats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            hostname TEXT,
            ip_address TEXT,
            agent_version TEXT,
            status TEXT,
            metrics_json TEXT,
            config_version TEXT,
            received_at TEXT DEFAULT CURRENT_TIMESTAMP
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


def test_safe_keys_preserve_health_window_and_coverage_when_store_plaintext_false():
    import json

    envelope = {
        "payload_id": "p-reg-1",
        "agent_id": "AGENT-REG-1",
        "hostname": "REG-PC",
        "username": "alice",
        "collected_at": "2026-11-26T10:00:00Z",
        "collectors": [
            {
                "collector": "sensor-health",
                "status": "ok",
                "collected_at": "2026-11-26T10:00:00Z",
                "payload": {
                    "etw_active": True,
                    "total_dropped_events": 2,
                    "coverage_gap": True,
                    "last_gap_reason": "etw_lag",
                    "last_etw_event_at": "2026-11-26T09:59:55Z",
                    "collector_capabilities": [{"collector": "lsass-monitor", "capability": "partial"}],
                    "secret_clipboard": "TOP_SECRET_SHOULD_REDACT",
                },
            },
            {
                "collector": "window-summary",
                "status": "ok",
                "collected_at": "2026-11-26T10:03:00Z",
                "payload": {
                    "window_id": "win-180-1",
                    "partial": True,
                    "gap_reasons": ["usn_journal_gap"],
                    "counters": {"usb_insertions": 1},
                    "means": {"active_fraction": 0.75},
                    "command_line": "curl -u admin:secretpass https://evil.test",
                },
            },
        ],
    }
    rows = normalize_collector_events(envelope, envelope, store_plaintext=False)
    by_collector = {json.loads(r["payload_json"])["collector"]: json.loads(r["payload_json"]) for r in rows}
    sh = by_collector["sensor-health"]
    assert sh["_redacted"] is True
    assert sh["etw_active"] is True
    assert sh["total_dropped_events"] == 2
    assert sh["coverage_gap"] is True
    assert sh["last_etw_event_at"] == "2026-11-26T09:59:55Z"
    assert sh["collector_capabilities"] == [{"collector": "lsass-monitor", "capability": "partial"}]
    assert "secret_clipboard" not in sh

    ws = by_collector["window-summary"]
    assert ws["window_id"] == "win-180-1"
    assert ws["partial"] is True
    assert ws["gap_reasons"] == ["usn_journal_gap"]
    assert ws["counters"] == {"usb_insertions": 1}
    assert "command_line" not in ws


def test_sensor_health_supports_collector_capabilities_and_last_etw_event_at(monkeypatch):
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-a")
    storage, conn = _make_regression_storage()
    try:
        conn.execute(
            "INSERT INTO agents (agent_id, tenant_id, hostname, status) VALUES (?, ?, ?, ?)",
            ("ep-sh-1", normalize_tenant_id("tenant-a"), "SH-PC", "active"),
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
                        "total_dropped_events": 1,
                        "coverage_gap": False,
                        "last_etw_event_at": "2026-11-26T10:00:00Z",
                        "collector_capabilities": [
                            {"collector": "wmi-activity", "capability": "full", "input_mode": "realtime"}
                        ],
                    },
                },
                {
                    "collector": "wmi-activity",
                    "status": "ok",
                    "collector_collected_at": "2026-11-26T10:00:00Z",
                    "payload_json": {"coverage_status": "available"},
                },
            ]
        )
        app = create_app(storage=storage, apply_migrations=False)
        with TestClient(app) as client:
            res = client.get(
                "/api/v1/endpoints/ep-sh-1/sensor-health",
                headers={"Authorization": "Bearer analyst-a"},
            )
            assert res.status_code == 200
            data = res.json()
            assert data["last_etw_event_at"] == "2026-11-26T10:00:00Z"
            wmi = next(c for c in data["collectors"] if c["collector"] == "wmi-activity")
            assert wmi["capability"] == "full"
            assert wmi["input_mode"] == "realtime"
    finally:
        conn.close()


def test_case_evidence_audit_updates_status_on_agent_task_result(monkeypatch):
    agent_tok = "tok-case-agent-001"
    tid = normalize_tenant_id("tenant-case")
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-case")
    monkeypatch.setenv("INSIEDR_AGENT_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_AGENT_TOKENS", f"{agent_tok}:ep-case-audit")
    monkeypatch.setenv("INSIEDR_AGENT_TENANTS", "ep-case-audit:tenant-case")
    storage, conn = _make_regression_storage()
    try:
        conn.execute(
            "INSERT INTO agents (agent_id, tenant_id, hostname, status) VALUES (?, ?, ?, ?)",
            ("ep-case-audit", tid, "CASE-PC", "active"),
        )
        conn.commit()
        app = create_app(storage=storage, apply_migrations=False)
        with TestClient(app) as client:
            req_res = client.post(
                "/api/v1/endpoints/ep-case-audit/case-evidence",
                json={"case_id": "CASE-999", "evidence_type": "process_tree", "ttl_minutes": 30},
                headers={"Authorization": "Bearer analyst-c"},
            )
            assert req_res.status_code == 200
            req_body = req_res.json()
            assert req_body["status"] == "queued"
            task_id = req_body["task_id"]

            # Verify dispatch task, command audit, and case evidence audit committed atomically
            assert conn.execute("SELECT status FROM agent_tasks WHERE task_id = ?", (task_id,)).fetchone() == ("pending",)
            assert conn.execute("SELECT status FROM command_audit_log WHERE task_id = ?", (task_id,)).fetchone() == ("queued",)
            assert conn.execute("SELECT status FROM case_evidence_audit WHERE task_id = ?", (task_id,)).fetchone() == ("queued",)

            done_res = client.post(
                "/api/agent/task-result",
                json={
                    "agent_id": "ep-case-audit",
                    "task_id": task_id,
                    "status": "success",
                    "exit_code": 0,
                    "message": '{"case_id":"CASE-999","process_count":42}',
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                },
                headers={"Authorization": f"Bearer {agent_tok}", "X-INSIEDR-AGENT-ID": "ep-case-audit"},
            )
            assert done_res.status_code == 200
            assert conn.execute("SELECT status FROM agent_tasks WHERE task_id = ?", (task_id,)).fetchone() == ("success",)

            audit_res = client.get(
                "/api/v1/endpoints/ep-case-audit/case-evidence/audit",
                headers={"Authorization": "Bearer analyst-c"},
            )
            assert audit_res.status_code == 200
            items = audit_res.json()["items"]
            assert len(items) == 1
            assert items[0]["status"] == "completed"
    finally:
        conn.close()


def test_batch_ingest_passes_agent_tenant_id_to_admission_controller(monkeypatch):
    tok = "tok-tenant-b-ingest"
    tid = normalize_tenant_id("tenant-bravo")
    monkeypatch.setenv("INSIEDR_REQUIRE_HTTPS", "false")
    monkeypatch.setenv("INSIEDR_AGENT_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_AGENT_TOKENS", f"{tok}:AGENT-BRV-1")
    monkeypatch.setenv("INSIEDR_AGENT_TENANTS", "AGENT-BRV-1:tenant-bravo")

    storage, conn = _make_regression_storage()
    try:
        storage.is_batch_accepted = Mock(return_value=False)
        storage.record_accepted_batch = Mock(return_value=None)
        storage.get_payload = Mock(return_value=None)
        storage.store_raw_payload = Mock(return_value=True)
        app = create_app(storage=storage, apply_migrations=False)
        captured = {}
        orig_check = app.state.admission_controller.check

        def spy_check(**kwargs):
            captured.update(kwargs)
            return orig_check(**kwargs)

        monkeypatch.setattr(app.state.admission_controller, "check", spy_check)

        batch_body = {
            "schema_version": 1,
            "batch_id": "11111111-1111-1111-1111-111111111111",
            "endpoint_id": "AGENT-BRV-1",
            "agent_epoch": "epoch-1",
            "hostname": "BRV-PC",
            "username": "bob",
            "sequence_start": 1,
            "sequence_end": 1,
            "priority": "normal",
            "event_count": 1,
            "events": [
                {
                    "event_id": "22222222-2222-2222-2222-222222222222",
                    "sequence": 1,
                    "event_time": datetime.now(timezone.utc).isoformat(),
                    "event_type": "process",
                    "event_action": "observed",
                    "priority": "normal",
                    "payload": {},
                }
            ],
        }
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/ingest/batch",
                json=batch_body,
                headers={"Authorization": f"Bearer {tok}", "X-INSIEDR-AGENT-ID": "AGENT-BRV-1"},
            )
            assert res.status_code == 202
            assert captured["tenant_id"] == tid
    finally:
        conn.close()


def test_exports_dir_resolves_dynamically_from_env(monkeypatch, tmp_path):
    from server.api.v1.exports import _exports_root

    custom_dir = tmp_path / "dynamic_exports"
    monkeypatch.setenv("INSIEDR_EXPORTS_DIR", str(custom_dir))
    assert _exports_root() == custom_dir.resolve()


def test_migrations_have_unique_prefixes_and_021_uses_pg_bigserial():
    mig_dir = ROOT / "server" / "storage" / "migrations"
    files = sorted(p.name for p in mig_dir.glob("*.sql"))
    prefixes = [f.split("_", 1)[0] for f in files if f[:3].isdigit()]
    # Legacy 002 has two existing files (002_more_schema, 002_training_labels); check 015+ has no duplicates
    late_prefixes = [p for p in prefixes if int(p) >= 15]
    assert len(late_prefixes) == len(set(late_prefixes)), f"Duplicate migration prefixes: {files}"

    sql_021 = (mig_dir / "021_soc_saved_views_and_watermark.sql").read_text(encoding="utf-8")
    assert "BIGSERIAL PRIMARY KEY" in sql_021
    assert "AUTOINCREMENT" not in sql_021
    assert not (mig_dir / "019_soc_saved_views_and_watermark.sql").exists()

    # Apply 021 cleanly into SQLite via migration_runner (translating BIGSERIAL -> AUTOINCREMENT)
    conn = sqlite3.connect(":memory:")
    try:
        applied = run_sql_script(conn, sql_021)
        assert applied > 0
        for tbl in ("soc_saved_views", "soc_ingest_watermarks", "soc_audit_log", "soc_exports", "soc_alert_triage"):
            row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tbl,)).fetchone()
            assert row is not None, f"Missing table {tbl}"
    finally:
        conn.close()


def test_case_evidence_rejects_unknown_endpoint_before_any_db_insert(monkeypatch):
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-u")
    storage, conn = _make_regression_storage()
    try:
        app = create_app(storage=storage, apply_migrations=False)
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/endpoints/ep-does-not-exist/case-evidence",
                json={"case_id": "CASE-404", "evidence_type": "diagnostics", "ttl_minutes": 30},
                headers={"Authorization": "Bearer analyst-u"},
            )
            assert res.status_code == 404

        assert conn.execute("SELECT COUNT(*) FROM agent_tasks").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM command_audit_log").fetchone()[0] == 0
        audit_tbl = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='case_evidence_audit'"
        ).fetchone()
        if audit_tbl is not None:
            assert conn.execute("SELECT COUNT(*) FROM case_evidence_audit").fetchone()[0] == 0
    finally:
        conn.close()


def test_case_evidence_rolls_back_atomically_on_mid_transaction_error(monkeypatch):
    tid = normalize_tenant_id("tenant-rb")
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-rb")
    storage, conn = _make_regression_storage()
    try:
        conn.execute(
            "INSERT INTO agents (agent_id, tenant_id, hostname, status) VALUES (?, ?, ?, ?)",
            ("ep-rollback", tid, "RB-PC", "active"),
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_evidence_audit (
                audit_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                case_id TEXT NOT NULL,
                operator_id TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                target_path TEXT,
                task_id TEXT NOT NULL,
                requested_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TRIGGER fail_case_audit_insert
            BEFORE INSERT ON case_evidence_audit
            BEGIN
                SELECT RAISE(ABORT, 'simulated_mid_transaction_audit_failure');
            END;
            """
        )
        conn.commit()
        app = create_app(storage=storage, apply_migrations=False)
        with TestClient(app, raise_server_exceptions=False) as client:
            res = client.post(
                "/api/v1/endpoints/ep-rollback/case-evidence",
                json={"case_id": "CASE-ROLLBACK", "evidence_type": "process_tree", "ttl_minutes": 30},
                headers={"Authorization": "Bearer analyst-rb"},
            )
            assert res.status_code == 500

        # Neither agent_tasks, command_audit_log, nor case_evidence_audit may leak partial rows
        assert conn.execute("SELECT COUNT(*) FROM agent_tasks").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM command_audit_log").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM case_evidence_audit").fetchone()[0] == 0
    finally:
        conn.close()


def test_batch_ingest_handles_piggybacked_heartbeat_and_task_result_with_control(monkeypatch):
    import json

    tok = "tok-strict-piggy-01"
    monkeypatch.setenv("INSIEDR_REQUIRE_HTTPS", "false")
    monkeypatch.setenv("INSIEDR_AGENT_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_AGENT_TOKENS", f"{tok}:ep-strict-1")
    monkeypatch.setenv("INSIEDR_AGENT_TENANTS", "ep-strict-1:tenant-strict")
    monkeypatch.setenv("INSIEDR_AES_KEY", "cd" * 32)
    monkeypatch.setenv("INSIEDR_HEARTBEAT_HISTORY_INTERVAL_SECONDS", "0")

    storage, conn = _make_regression_storage()
    try:
        tid = normalize_tenant_id("tenant-strict")
        conn.execute(
            "INSERT INTO agents (agent_id, tenant_id, hostname, status) VALUES (?, ?, ?, ?)",
            ("ep-strict-1", tid, "STRICT-PC", "active"),
        )
        conn.execute(
            "INSERT INTO agent_tasks (task_id, agent_id, command, params_json, status) VALUES (?, ?, ?, ?, ?)",
            ("task-done-1", "ep-strict-1", "retrieve_case_evidence", "{}", "dispatched"),
        )
        conn.execute(
            "INSERT INTO agent_tasks (task_id, agent_id, command, params_json, status) VALUES (?, ?, ?, ?, ?)",
            ("task-next-2", "ep-strict-1", "collect_diagnostics", '{"scope":"quick"}', "pending"),
        )
        conn.commit()
        storage.is_batch_accepted = Mock(return_value=False)
        storage.record_accepted_batch = Mock(return_value=None)
        storage.get_payload = Mock(return_value=None)
        storage.store_raw_payload = Mock(return_value=True)

        app = create_app(storage=storage, apply_migrations=False)
        batch_body = {
            "schema_version": 1,
            "batch_id": "33333333-3333-3333-3333-333333333333",
            "endpoint_id": "ep-strict-1",
            "agent_epoch": "epoch-s1",
            "hostname": "STRICT-PC",
            "username": "alice",
            "sequence_start": 1,
            "sequence_end": 1,
            "priority": "normal",
            "event_count": 1,
            "events": [
                {
                    "event_id": "44444444-4444-4444-4444-444444444444",
                    "sequence": 1,
                    "event_time": datetime.now(timezone.utc).isoformat(),
                    "event_type": "window_summary",
                    "event_action": "sealed",
                    "priority": "normal",
                    "payload": {},
                }
            ],
            "heartbeat": {
                "hostname": "STRICT-PC",
                "ip_address": "10.10.1.5",
                "agent_version": "2.0.0",
                "status": "healthy",
                "config_version": "v1-audit-default",
                "metrics": {
                    "cpu_percent": None,
                    "memory_mb": None,
                    "cpu_status": "unavailable",
                    "memory_status": "unavailable",
                    "queue_depth": 0,
                    "spool_bytes": 128,
                    "uptime_seconds": 300,
                },
            },
            "task_results": [
                {
                    "task_id": "task-done-1",
                    "status": "success",
                    "exit_code": 0,
                    "message": "done",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            ],
        }
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/ingest/batch",
                json=batch_body,
                headers={"Authorization": f"Bearer {tok}", "X-INSIEDR-AGENT-ID": "ep-strict-1"},
            )
            assert res.status_code == 202
            ack = res.json()
            assert ack["accepted_events"] == 1
            ctrl = ack["control"]
            assert ctrl is not None
            assert ctrl["policy_matrix"]["policy_version"] == "v1-audit-default"
            assert isinstance(ctrl["signature_hmac"], str) and len(ctrl["signature_hmac"]) == 64
            assert [t["task_id"] for t in ctrl["pending_tasks"]] == ["task-next-2"]

        assert conn.execute("SELECT status FROM agent_tasks WHERE task_id = 'task-done-1'").fetchone()[0] == "success"
        assert conn.execute("SELECT status FROM agent_tasks WHERE task_id = 'task-next-2'").fetchone()[0] == "dispatched"
        hb_row = conn.execute("SELECT metrics_json FROM agent_heartbeats WHERE agent_id = 'ep-strict-1'").fetchone()
        assert hb_row is not None
        hb_metrics = json.loads(hb_row[0])
        assert hb_metrics["cpu_percent"] is None
        assert hb_metrics["memory_mb"] is None
        assert hb_metrics["cpu_status"] == "unavailable"
        assert hb_metrics["memory_status"] == "unavailable"
    finally:
        conn.close()


def test_aesgcm_plugin_previous_keys_expiry_enforcement():
    import os
    from datetime import timedelta
    import pytest
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from server.crypto.aesgcm_plugin import AES_GCM_AAD, AESGCMPlugin, AESGCMPluginError
    from shared.crypto_utils import b64encode
    from shared.protocol import CRYPTO_SCHEME_AESGCM

    primary = os.urandom(32)
    valid_old = os.urandom(32)
    expired_old = os.urandom(32)
    now = datetime.now(timezone.utc)
    plugin = AESGCMPlugin(
        primary,
        previous_keys={
            "valid-kid": {"key": valid_old.hex(), "expires_at": (now + timedelta(hours=2)).isoformat()},
            "expired-kid": {"key": expired_old.hex(), "expires_at": (now - timedelta(minutes=5)).isoformat()},
        },
    )

    def _seal(key_bytes: bytes, kid: str, body: bytes) -> dict:
        nonce = os.urandom(12)
        ct = AESGCM(key_bytes).encrypt(nonce, body, AES_GCM_AAD)
        return {
            "scheme": CRYPTO_SCHEME_AESGCM,
            "key_id": kid,
            "nonce": b64encode(nonce),
            "ciphertext": b64encode(ct),
        }

    assert plugin.decrypt(_seal(valid_old, "valid-kid", b'{"ok":1}')) == b'{"ok":1}'
    with pytest.raises(AESGCMPluginError, match="expired"):
        plugin.decrypt(_seal(expired_old, "expired-kid", b'{"ok":2}'))
    # Unlabeled key_id fallback must ALSO refuse expired historical key material
    with pytest.raises(AESGCMPluginError):
        plugin.decrypt(_seal(expired_old, "unknown-kid", b'{"ok":3}'))


def test_endpoint_events_preserves_unknown_transfer_outcome_and_metrics():
    import json
    from types import SimpleNamespace
    from server.storage.endpoint_events import EndpointEventsQueryService

    ts = datetime.now(timezone.utc).isoformat()
    payload = {
        "payload_id": "p-unk-1",
        "agent_id": "00000000-0000-4000-8000-000000000010",
        "tenant_id": "00000000-0000-4000-8000-000000000020",
        "collected_at": ts,
        "username": "alice",
        "collectors": [
            {
                "collector": "data-movement",
                "status": "ok",
                "collected_at": ts,
                "payload": {
                    "unknown_transfers": 1,
                    "events": [
                        {
                            "event_id": "55555555-5555-4555-8555-555555555551",
                            "transfer_id": "tr-unk-1",
                            "event_action": "destination_closed",
                            "operation_outcome": "unknown",
                            "destination_path": "E:\\doc.pdf",
                            "device_id": "USB:VID_0781&PID_5590:SER1",
                            "observed_bytes": 4096,
                        }
                    ],
                },
            }
        ],
    }
    norm = normalize_collector_events({"payload_id": "p-unk-1"}, payload, received_at=ts, store_plaintext=False)
    assert len(norm) == 1
    body = json.loads(norm[0]["payload_json"])
    assert body["operation_outcome"] == "unknown"

    class _FakeCH:
        def _query(self, sql, params, settings=None):
            cols = [
                "event_time", "event_id", "endpoint_id", "user_name", "event_type", "event_action",
                "process_name", "file_path", "device_id", "correlation_id", "payload_json",
            ]
            rows = [
                (
                    ts,
                    "55555555-5555-4555-8555-555555555551",
                    "00000000-0000-4000-8000-000000000010",
                    "alice",
                    "file",
                    "destination_write",
                    "explorer.exe",
                    "E:\\doc.pdf",
                    "USB:VID_0781&PID_5590:SER1",
                    "corr-1",
                    json.dumps({"transfer_id": "tr-unk-1", "operation_outcome": "in_progress", "observed_bytes": 1024}),
                ),
                (
                    ts,
                    "55555555-5555-4555-8555-555555555552",
                    "00000000-0000-4000-8000-000000000010",
                    "alice",
                    "file",
                    "destination_closed",
                    "explorer.exe",
                    "E:\\doc.pdf",
                    "USB:VID_0781&PID_5590:SER1",
                    "corr-1",
                    json.dumps({"transfer_id": "tr-unk-1", "operation_outcome": "unknown", "observed_bytes": 4096}),
                ),
            ]
            return SimpleNamespace(column_names=cols, result_rows=rows)

    from datetime import timedelta

    svc = EndpointEventsQueryService(_FakeCH())
    report = svc.investigate_usb_file_copy(
        tenant_id="00000000-0000-4000-8000-000000000020",
        endpoint_id="00000000-0000-4000-8000-000000000010",
        start_time=datetime.now(timezone.utc) - timedelta(minutes=5),
        end_time=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    assert len(report["transfers"]) == 1
    assert report["transfers"][0]["operation_outcome"] == "unknown"
    assert report["usb_summary"]["unknown_copies"] == 1
    assert report["usb_summary"]["completed_copies"] == 0


def test_previous_aes_keys_validation_rejects_undated_and_naive_timestamps(monkeypatch):
    import json
    import os
    import pytest
    from server.config import ServerConfig
    from server.crypto.aesgcm_plugin import AESGCMPlugin, AESGCMPluginError
    from shared.crypto_utils import CryptoConfigError

    old_hex = os.urandom(32).hex()
    primary = os.urandom(32)

    bad_configs = [
        (f"rot-k1:{old_hex}", "undated"),  # undated comma entry
        (json.dumps({"rot-k1": old_hex}), "undated"),  # undated JSON string entry
        (json.dumps({"rot-k1": {"key": old_hex}}), "expires_at"),  # JSON dict missing expires_at
        (f"rot-k1:{old_hex}@2026-12-01T12:00:00", "timezone"),  # naive timestamp lacking timezone
        ("{invalid-json", "malformed json"),  # malformed JSON
    ]
    for raw_val, expected_substr in bad_configs:
        monkeypatch.setenv("INSIEDR_PREVIOUS_AES_KEYS", raw_val)
        cfg = ServerConfig()
        with pytest.raises(CryptoConfigError) as exc_info:
            cfg.load_previous_aes_keys()
        assert expected_substr in str(exc_info.value).lower()
        assert "migration" in str(exc_info.value).lower()
        with pytest.raises(RuntimeError, match="Configuration validation failed"):
            cfg.validate_configuration()
        with pytest.raises(RuntimeError, match="Configuration validation failed"):
            create_app(apply_migrations=False)

        monkeypatch.setenv("INSIEDR_ENVIRONMENT", "production")
        monkeypatch.setenv("INSIEDR_AGENT_BEARER_TOKEN", "prod-token-valid-1")
        monkeypatch.setenv("INSIEDR_SECRET_KEY", "prod-secret-valid-1")
        monkeypatch.setenv("INSIEDR_REQUIRE_HTTPS", "true")
        monkeypatch.setenv("INSIEDR_STORE_PLAINTEXT_PAYLOADS", "false")
        monkeypatch.setenv("INSIEDR_ENABLE_PLAINTEXT_CRYPTO", "false")
        monkeypatch.setenv("INSIEDR_CORS_ORIGINS", "https://soc.example.com")
        with pytest.raises(RuntimeError, match="Production readiness validation failed"):
            ServerConfig().validate_production_readiness()
        monkeypatch.delenv("INSIEDR_ENVIRONMENT", raising=False)

    # AESGCMPlugin must likewise refuse undated or naive previous_keys directly
    with pytest.raises(AESGCMPluginError, match="expires_at"):
        AESGCMPlugin(primary, previous_keys={"rot-k1": old_hex})
    with pytest.raises(AESGCMPluginError, match="timezone"):
        AESGCMPlugin(primary, previous_keys={"rot-k1": {"key": old_hex, "expires_at": "2026-12-01T12:00:00"}})


def test_previous_aes_keys_fixed_expiry_across_server_restart_and_deadline(monkeypatch):
    import json
    import os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import server.crypto.aesgcm_plugin as aes_mod
    from server.config import ServerConfig
    from server.plugin_registry import registry
    from shared.crypto_utils import b64encode
    from shared.protocol import CRYPTO_SCHEME_AESGCM

    old_key = os.urandom(32)
    new_key = os.urandom(32)
    tok = "tok-rot-restart-01"
    fixed_deadline_iso = "2026-12-01T12:00:00Z"

    monkeypatch.setenv("INSIEDR_REQUIRE_HTTPS", "false")
    monkeypatch.setenv("INSIEDR_AGENT_AUTH_ENFORCED", "true")
    monkeypatch.setenv("INSIEDR_AGENT_TOKENS", f"{tok}:ep-rot-1")
    monkeypatch.setenv("INSIEDR_AGENT_TENANTS", "ep-rot-1:tenant-rot")
    monkeypatch.setenv("INSIEDR_AES_KEY", new_key.hex())
    monkeypatch.setenv(
        "INSIEDR_PREVIOUS_AES_KEYS",
        json.dumps({"rot-k1": {"key": old_key.hex(), "expires_at": fixed_deadline_iso}}),
    )

    batch_payload = json.dumps(
        {
            "schema_version": 1,
            "batch_id": "66666666-6666-4666-8666-666666666666",
            "endpoint_id": "ep-rot-1",
            "agent_epoch": "epoch-rot-1",
            "hostname": "ROT-PC",
            "username": "alice",
            "sequence_start": 1,
            "sequence_end": 1,
            "priority": "normal",
            "event_count": 1,
            "events": [
                {
                    "event_id": "77777777-7777-4777-8777-777777777777",
                    "sequence": 1,
                    "event_time": "2026-12-01T11:55:00Z",
                    "event_type": "window_summary",
                    "event_action": "sealed",
                    "priority": "normal",
                    "payload": {},
                }
            ],
        }
    ).encode("utf-8")
    nonce = os.urandom(12)
    ct = AESGCM(old_key).encrypt(nonce, batch_payload, aes_mod.AES_GCM_AAD)
    frozen_wire_batch = {
        "protocol_version": "2.0",
        "scheme": CRYPTO_SCHEME_AESGCM,
        "key_id": "rot-k1",
        "nonce": b64encode(nonce),
        "ciphertext": b64encode(ct),
    }

    storage, conn = _make_regression_storage()
    try:
        storage.is_batch_accepted = Mock(return_value=False)
        storage.record_accepted_batch = Mock(return_value=None)
        storage.get_payload = Mock(return_value=None)
        storage.store_raw_payload = Mock(return_value=True)
        headers = {"Authorization": f"Bearer {tok}", "X-INSIEDR-AGENT-ID": "ep-rot-1"}

        # F9 screens event_time against "now"; pin it to the same frozen clock as the key-expiry check.
        import functools
        import server.api.ingestion as ingestion_mod
        monkeypatch.setattr(
            ingestion_mod, "screen_event_times",
            functools.partial(ingestion_mod.screen_event_times,
                              now=datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)),
        )

        # Server start #1 just BEFORE fixed deadline: frozen batch decrypts and is accepted
        monkeypatch.setattr(aes_mod, "_utc_now", lambda: datetime(2026, 12, 1, 11, 59, 55, tzinfo=timezone.utc))
        ServerConfig().validate_configuration()
        app1 = create_app(storage=storage, apply_migrations=False)
        with TestClient(app1) as client1:
            r1 = client1.post("/api/v1/ingest/batch", json=frozen_wire_batch, headers=headers)
            assert r1.status_code == 202
            assert r1.json()["accepted_events"] == 1

        # Simulate process restart with IDENTICAL env/config AT exact deadline: must NOT extend TTL
        registry._plugins.clear()
        monkeypatch.setattr(aes_mod, "_utc_now", lambda: datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc))
        ServerConfig().validate_configuration()
        app2 = create_app(storage=storage, apply_migrations=False)
        with TestClient(app2) as client2:
            r_exact = client2.post("/api/v1/ingest/batch", json=frozen_wire_batch, headers=headers)
            # Refused, but as "retry later": a 4xx would make the agent discard logs that a key fix recovers.
            assert r_exact.status_code == 503
            assert r_exact.json()["error"] == "undecryptable_batch"
            assert "expired" in r_exact.json()["detail"].lower()

            # Past deadline: still refused the same way
            monkeypatch.setattr(aes_mod, "_utc_now", lambda: datetime(2026, 12, 1, 12, 5, 0, tzinfo=timezone.utc))
            r_after = client2.post("/api/v1/ingest/batch", json=frozen_wire_batch, headers=headers)
            assert r_after.status_code == 503
            assert "expired" in r_after.json()["detail"].lower()
    finally:
        conn.close()
