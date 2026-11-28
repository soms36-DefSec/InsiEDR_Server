"""Tests for the ClickHouse + PostgreSQL optimized storage implementation package."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import sqlite3
import threading
import uuid
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from scripts.archive_endpoint_events import (
    archive_hot_endpoint_events,
    verify_and_restore_archive,
    write_verified_archive_batch,
)
from scripts.loadtest_500_endpoints import build_agent_scenarios, run_qualification
from server.api import endpoint_events as ee_api
from server.api.deps import get_storage
from server.api.errors import register_error_handlers
from server.ingestion.models import TelemetryBatch, TelemetryEvent, batch_to_internal_payload
from server.storage.clickhouse_migrations import (
    apply_clickhouse_migrations,
    validate_identifier,
    verify_clickhouse_objects,
)
from server.storage.clickhouse_storage import ClickHouseStorage
from server.storage.endpoint_events import (
    ENDPOINT_EVENTS_TABLE,
    EndpointEventsBatchWriter,
    EndpointEventsQueryService,
    normalize_collector_events,
    normalize_ip,
)
from server.storage.hybrid_storage import HybridStorage
from server.storage.migration_runner import split_sql_statements
from server.storage.operational_repo import (
    DEFAULT_TENANT_UUID,
    HeartbeatCoalescer,
    OperationalRepository,
    coerce_uuid,
)
from server.storage.operations import operations_snapshot
from server.storage.postgres_storage import _SQLiteParamAdapter


ROOT = Path(__file__).resolve().parents[1]


def _make_sqlite_pg():
    conn = sqlite3.connect(":memory:", check_same_thread=False)

    @contextmanager
    def connection():
        yield _SQLiteParamAdapter(conn)

    pg = SimpleNamespace(_is_sqlite=True, connection=connection, db=conn)
    repo = OperationalRepository(pg)
    repo.ensure_sqlite_schema()
    return pg, repo, conn


# ---------------------------------------------------------------------------
# 1. ClickHouse Migrations & DDL Validation
# ---------------------------------------------------------------------------


def test_clickhouse_migrations_are_idempotent_and_safe():
    executed: list[str] = []
    inserted_names: list[str] = []

    class FakeCH:
        def command(self, sql, settings=None):
            executed.append(sql)

        def query(self, sql, parameters=None, settings=None):
            if "ch_schema_migrations" in sql:
                return SimpleNamespace(result_rows=[[n] for n in inserted_names])
            if "system.tables" in sql:
                return SimpleNamespace(
                    result_rows=[
                        ("endpoint_events", "MergeTree"),
                        ("events_hourly", "SummingMergeTree"),
                        ("mv_events_hourly", "MaterializedView"),
                    ]
                )
            return SimpleNamespace(result_rows=[])

        def insert(self, *, table, data, column_names):
            assert table == "ch_schema_migrations"
            inserted_names.append(data[0][0])

    client = FakeCH()
    # endpoint_events migrations stay pending (unrecorded) while the opt-in is off.
    from server.storage.clickhouse_migrations import ENDPOINT_EVENTS_MIGRATIONS

    skipped = apply_clickhouse_migrations(client, database="insiedr_analytics", skip=ENDPOINT_EVENTS_MIGRATIONS)
    assert skipped == ["003_telemetry_events_time_order.sql", "004_retention_policy_ttl.sql"]
    assert not any("endpoint_events" in s for s in executed)
    first = apply_clickhouse_migrations(client, database="insiedr_analytics")
    assert first == ["001_endpoint_events.sql", "002_events_hourly_mv.sql"]
    assert any("CREATE TABLE IF NOT EXISTS endpoint_events" in s for s in executed)
    assert any("SummingMergeTree" in s for s in executed)
    assert any("CREATE MATERIALIZED VIEW IF NOT EXISTS mv_events_hourly" in s for s in executed)

    second = apply_clickhouse_migrations(client, database="insiedr_analytics")
    assert second == []

    status = verify_clickhouse_objects(client, database="insiedr_analytics")
    assert status == {"endpoint_events": True, "events_hourly": True, "mv_events_hourly": True}

    with pytest.raises(ValueError):
        validate_identifier("insiedr; DROP TABLE x")


# ---------------------------------------------------------------------------
# 2. Normalized Event Projection, IP Normalization, & Deterministic Retries
# ---------------------------------------------------------------------------


def test_normalize_collector_events_deterministic_retries_and_redaction():
    payload_id = str(uuid.uuid4())
    envelope = {"payload_id": payload_id, "scheme": "aes-256-gcm"}
    decrypted = {
        "payload_id": payload_id,
        "agent_id": "WIN-042",
        "username": "alice",
        "collected_at": "2026-11-25T10:15:00Z",
        "collectors": [
            {
                "collector": "process-watcher",
                "status": "success",
                "payload": {
                    "events": [
                        {
                            "process_name": "powershell.exe",
                            "process_id": 4120,
                            "parent_process_id": 1200,
                            "event_action": "start",
                            "secret_token": "should_redact",
                        }
                    ]
                },
            },
            {
                "collector": "network",
                "status": "success",
                "payload": {
                    "connections_sample": [
                        {"src_ip": "10.0.0.5:51234", "dst_ip": "198.51.100.10", "dst_port": 443}
                    ]
                },
            },
            {
                "collector": "usb",
                "status": "success",
                "payload": {
                    "device_id": "USB\\VID_0781\\999",
                    "correlation_id": "corr-usb-1",
                    "event_action": "connected",
                },
            },
        ],
    }

    rows_1 = normalize_collector_events(envelope, decrypted, store_plaintext=False)
    rows_2 = normalize_collector_events(envelope, decrypted, store_plaintext=False)
    assert len(rows_1) == 3
    assert [r["event_id"] for r in rows_1] == [r["event_id"] for r in rows_2]
    assert uuid.UUID(rows_1[0]["endpoint_id"]) == uuid.UUID(coerce_uuid("endpoint", "WIN-042"))
    assert rows_1[0]["event_type"] == "process"
    assert rows_1[0]["process_name"] == "powershell.exe"
    assert "should_redact" not in rows_1[0]["payload_json"]

    assert rows_1[1]["src_ip"] == "::ffff:10.0.0.5"
    assert rows_1[1]["dst_ip"] == "::ffff:198.51.100.10"
    assert rows_1[1]["dst_port"] == 443
    assert normalize_ip("invalid-ip") == "::"

    assert rows_1[2]["event_type"] == "usb"
    assert rows_1[2]["device_id"] == "USB\\VID_0781\\999"
    assert rows_1[2]["correlation_id"] == "corr-usb-1"


def test_clickhouse_storage_single_table_endpoint_events_mode(monkeypatch):
    mock_client = MagicMock()
    mock_client.command.return_value = None
    ch = ClickHouseStorage(client=mock_client, dlq_enabled=False)

    monkeypatch.setenv("INSIEDR_CH_ENDPOINT_EVENTS_MODE", "only")
    ch.store_raw_payload(
        envelope={"scheme": "aes-256-gcm", "key_id": "k1"},
        decrypted_payload={
            "payload_id": str(uuid.uuid4()),
            "agent_id": "WIN-042",
            "hostname": "WIN-042",
            "collected_at": "2026-11-25T10:15:00Z",
            "collectors": [
                {"collector": "process", "status": "success", "payload": {"process_name": "cmd.exe", "pid": 99}},
            ],
        },
    )
    ch.close()
    inserted_tables = [call.kwargs["table"] for call in mock_client.insert.call_args_list]
    assert inserted_tables == [ENDPOINT_EVENTS_TABLE]


def test_endpoint_events_batch_writer_flushes_on_threshold():
    batches: list[tuple[str, int]] = []
    done = threading.Event()

    def fake_insert(table, rows):
        batches.append((table, len(rows)))
        done.set()

    writer = EndpointEventsBatchWriter(fake_insert, batch_size=2, flush_interval=10.0, max_buffer_rows=10, dlq_enabled=False)
    writer.start()
    try:
        pid = str(uuid.uuid4())
        writer.enqueue_payload(
            {"payload_id": pid},
            {
                "payload_id": pid,
                "agent_id": "WIN-042",
                "collectors": [
                    {"collector": "process", "status": "success", "payload": {"process_name": "a.exe"}},
                    {"collector": "file", "status": "success", "payload": {"file_path": "C:\\x.txt"}},
                ],
            },
        )
        assert done.wait(timeout=3.0)
        assert batches == [(ENDPOINT_EVENTS_TABLE, 2)]
    finally:
        writer.stop()


# ---------------------------------------------------------------------------
# 3. Keyset Pagination, Single-Event Lookup, USB Correlation, & Hourly Queries
# ---------------------------------------------------------------------------


def test_endpoint_events_query_service_and_fastapi_routes(monkeypatch):
    tenant_a = coerce_uuid("tenant", "tenant-a")
    tenant_b = coerce_uuid("tenant", "tenant-b")
    monkeypatch.setenv("INSIEDR_OPERATOR_API_KEY", "")
    monkeypatch.setenv(
        "INSIEDR_OPERATOR_ROLES",
        "tok-analyst-a:soc_analyst@tenant-a;tok-viewer-a:soc_viewer@tenant-a;tok-analyst-b:soc_analyst@tenant-b",
    )
    ep_uuid = coerce_uuid("endpoint", "WIN-042")
    ev1 = str(uuid.uuid4())
    ev2 = str(uuid.uuid4())
    ev3 = str(uuid.uuid4())
    t1 = datetime(2026, 11, 25, 10, 30, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 25, 10, 20, 0, tzinfo=timezone.utc)
    t3 = datetime(2026, 11, 25, 10, 10, 0, tzinfo=timezone.utc)

    pg, _, sqlite_conn = _make_sqlite_pg()

    class MockCH:
        def __init__(self):
            self.calls = []

        def is_connected(self):
            return True

        def _query(self, sql, params, settings=None):
            self.calls.append((sql, params, settings))
            if "FROM events_hourly" in sql:
                return SimpleNamespace(
                    column_names=["hour", "event_type", "total"],
                    result_rows=[(datetime(2026, 11, 25, 10, 0, tzinfo=timezone.utc), "process", 420)],
                )
            if "AND event_type IN ('usb', 'file')" in sql:
                return SimpleNamespace(
                    column_names=[
                        "event_time", "event_id", "endpoint_id", "user_name", "event_type",
                        "event_action", "process_name", "file_path", "device_id", "correlation_id", "payload_json",
                    ],
                    result_rows=[
                        (t3, uuid.UUID(ev3), uuid.UUID(ep_uuid), "alice", "usb", "connected", "", "", "USB-1", "corr-1", "{}"),
                        (t2, uuid.UUID(ev2), uuid.UUID(ep_uuid), "alice", "file", "copy", "explorer.exe", "E:\\secret.pdf", "USB-1", "corr-1",
                         json.dumps({"source_path": "C:\\secret.pdf", "destination_path": "E:\\secret.pdf", "operation_outcome": "success"})),
                    ],
                )
            if "AND event_id = toUUID" in sql:
                return SimpleNamespace(
                    column_names=[
                        "tenant_id", "endpoint_id", "event_id", "event_time", "ingest_time",
                        "event_type", "event_action", "severity", "user_name", "process_name",
                        "process_id", "parent_process_id", "process_guid", "file_path",
                        "file_hash_sha256", "src_ip", "dst_ip", "dst_port", "device_id",
                        "correlation_id", "schema_version", "payload_json",
                    ],
                    result_rows=[
                        (
                            uuid.UUID(tenant_a), uuid.UUID(ep_uuid), uuid.UUID(ev1), t1, t1,
                            "process", "start", 10, "alice", "powershell.exe", 4120, 1000, "{abc}",
                            "", "", "::", "::", 0, "", "corr-0", 1, "{}",
                        )
                    ],
                )
            return SimpleNamespace(
                column_names=[
                    "event_time", "event_id", "event_type", "event_action", "severity",
                    "process_name", "process_id", "file_path", "device_id", "correlation_id",
                ],
                result_rows=[
                    (t1, uuid.UUID(ev1), "process", "start", 10, "powershell.exe", 4120, "", "", "c1"),
                    (t2, uuid.UUID(ev2), "file", "write", 10, "explorer.exe", 900, "E:\\a.txt", "USB-1", "c2"),
                    (t3, uuid.UUID(ev3), "usb", "connect", 10, "", 0, "", "USB-1", "c2"),
                ],
            )

    ch = MockCH()
    storage = SimpleNamespace(pg=pg, ch=ch)

    app = FastAPI()
    app.include_router(ee_api.router)
    register_error_handlers(app)
    app.dependency_overrides[get_storage] = lambda: storage
    unauth_client = TestClient(app)
    assert unauth_client.get(
        "/api/v1/endpoint-events",
        params={"endpoint_id": ep_uuid},
    ).status_code == 401

    client = TestClient(app, headers={"Authorization": "Bearer tok-analyst-a"})
    viewer = TestClient(app, headers={"Authorization": "Bearer tok-viewer-a"})

    # Tenant A request omits tenant_id and resolves to tenant_a automatically
    r1 = client.get(
        "/api/v1/endpoint-events",
        params={"endpoint_id": ep_uuid, "start_time": "2026-11-25T10:00:00Z", "end_time": "2026-11-25T11:00:00Z", "limit": 2},
    )
    assert r1.status_code == 200
    assert ch.calls[-1][1]["tenant_id"] == tenant_a
    body1 = r1.json()
    assert body1["has_more"] is True
    assert len(body1["events"]) == 2
    assert body1["next_cursor"] is not None

    # Cross-tenant parameter tampering is rejected with 403
    r_cross = client.get(
        "/api/v1/endpoint-events",
        params={"endpoint_id": ep_uuid, "tenant_id": tenant_b},
    )
    assert r_cross.status_code == 403

    # Viewer cannot mutate cases (RBAC enforcement)
    assert viewer.post("/api/v1/cases", json={"title": "Unauthorized"}).status_code == 403

    # Second page uses keyset cursor and does not emit OFFSET
    r2 = client.get(
        "/api/v1/endpoint-events",
        params={
            "endpoint_id": ep_uuid,
            "start_time": "2026-11-25T10:00:00Z",
            "end_time": "2026-11-25T11:00:00Z",
            "limit": 2,
            "cursor": body1["next_cursor"],
        },
    )
    assert r2.status_code == 200
    sql_p2, params_p2, settings_p2 = ch.calls[-1]
    assert "OFFSET" not in sql_p2.upper()
    assert "cursor_time" in params_p2 and params_p2["cursor_id"] == ev2
    assert settings_p2 == {"max_execution_time": 5, "max_threads": 2}

    # Hourly MV query
    rh = client.get(
        "/api/v1/endpoint-events/hourly",
        params={"start_time": "2026-11-25T09:00:00Z", "end_time": "2026-11-25T11:00:00Z"},
    )
    assert rh.status_code == 200 and rh.json()["buckets"][0]["total"] == 420

    # USB file-copy correlation
    ru = client.get(
        "/api/v1/endpoint-events/usb-correlation",
        params={"endpoint_id": ep_uuid, "start_time": "2026-11-25T10:00:00Z", "end_time": "2026-11-25T11:00:00Z"},
    )
    assert ru.status_code == 200
    assert ru.json()["correlations"][0]["has_usb_and_file"] is True

    # Case + ClickHouse event hydration workflow + Tenant B isolation on case
    rc = client.post("/api/v1/cases", json={"title": "USB Exfil Check"})
    assert rc.status_code == 200
    case_id = rc.json()["case_id"]
    ra = client.post(
        f"/api/v1/cases/{case_id}/events",
        json={"event_id": ev1, "endpoint_id": ep_uuid, "event_time": "2026-11-25T10:30:00Z"},
    )
    assert ra.status_code == 200
    rg = client.get(f"/api/v1/cases/{case_id}/events", params={"hydrate": "true"})
    assert rg.status_code == 200
    assert rg.json()["events"][0]["detail"]["process_name"] == "powershell.exe"

    client_b = TestClient(app, headers={"Authorization": "Bearer tok-analyst-b"})
    assert client_b.get(f"/api/v1/cases/{case_id}/events").json()["events"] == []
    sqlite_conn.close()


def test_batch_to_internal_payload_preserves_event_ids_in_endpoint_events():
    ev_id = uuid.uuid4()
    batch_id = uuid.uuid4()
    batch = TelemetryBatch(
        schema_version=1,
        batch_id=batch_id,
        endpoint_id="WIN-099",
        agent_epoch="epoch-1",
        hostname="WIN-099",
        username="bob",
        sequence_start=10,
        sequence_end=10,
        event_count=1,
        priority="critical",
        events=[
            TelemetryEvent(
                event_id=ev_id,
                sequence=10,
                event_time=datetime(2026, 11, 25, 11, 0, 0, tzinfo=timezone.utc),
                event_type="process",
                event_action="create",
                priority="critical",
                user_name="bob",
                process_name="mimikatz.exe",
                payload={"process_id": 777, "dst_ip": "192.0.2.5", "dst_port": 4444},
            )
        ],
    )
    internal = batch_to_internal_payload(batch)
    rows = normalize_collector_events({"payload_id": str(batch_id)}, internal, store_plaintext=True)
    assert len(rows) == 1
    assert rows[0]["event_id"] == str(ev_id)
    assert rows[0]["severity"] == 90
    assert rows[0]["process_name"] == "mimikatz.exe"
    assert rows[0]["dst_ip"] == "::ffff:192.0.2.5"
    assert rows[0]["dst_port"] == 4444


# ---------------------------------------------------------------------------
# 4. PostgreSQL Schema Migration SQL, Operational Repo & Heartbeat Coalescing
# ---------------------------------------------------------------------------


def test_pg_migration_020_and_heartbeat_coalescer():
    sql_text = (ROOT / "server/storage/migrations/020_operational_endpoints_cases_pg.sql").read_text(encoding="utf-8")
    stmts = split_sql_statements(sql_text)
    assert any("CREATE TABLE IF NOT EXISTS endpoints" in s for s in stmts)
    assert any("CREATE TABLE IF NOT EXISTS detection_alerts" in s for s in stmts)
    assert any("CREATE TABLE IF NOT EXISTS investigation_cases" in s for s in stmts)
    assert any("CREATE TABLE IF NOT EXISTS case_events" in s for s in stmts)
    assert any("CREATE TABLE IF NOT EXISTS archive_manifests" in s for s in stmts)

    _, repo, conn = _make_sqlite_pg()
    coalescer = HeartbeatCoalescer(repo.upsert_endpoints_batch, flush_interval=60.0, max_pending=1000)

    # Simulate 500 concurrent endpoints sending 2 rapid heartbeats each = 1000 calls coalesced to 500 rows
    for round_idx in range(2):
        for i in range(500):
            coalescer.submit(
                endpoint_id=f"WIN-{i:04d}",
                hostname=f"WIN-{i:04d}",
                agent_version="2.0.0",
                status="active",
                last_seen=datetime(2026, 11, 25, 12, round_idx, 0, tzinfo=timezone.utc),
            )
    flushed = coalescer.flush()
    assert coalescer.total_received == 1000
    assert flushed == 500
    endpoints = repo.list_endpoints(tenant_id=DEFAULT_TENANT_UUID, limit=600)
    assert len(endpoints) == 500

    # Alert workflow
    aid = repo.create_detection_alert(
        tenant_id=DEFAULT_TENANT_UUID,
        endpoint_id="WIN-0001",
        rule_id="USB_EXFIL_01",
        severity=85,
        title="Suspicious removable media copy",
    )
    assert len(repo.list_active_alerts(DEFAULT_TENANT_UUID)) == 1
    assert repo.update_alert_status(tenant_id=DEFAULT_TENANT_UUID, alert_id=aid, status="resolved") is True
    assert repo.list_active_alerts(DEFAULT_TENANT_UUID) == []
    conn.close()


def test_hybrid_storage_heartbeat_coalescer_batches_concurrent_agents():
    pg, _, conn = _make_sqlite_pg()
    hybrid = HybridStorage(postgres_storage=pg, clickhouse_storage=None, telemetry_read_backend="postgres")
    hybrid.start_heartbeat_coalescer(flush_interval=60.0, max_pending=500)
    try:
        for _ in range(3):
            for idx in range(10):
                hybrid.upsert_agent_heartbeat(
                    agent_id=f"AGENT-{idx:02d}",
                    hostname=f"WIN-HOST-{idx:02d}",
                    agent_version="2.1.0",
                    status="active",
                    metrics={"os_version": "Windows 11"},
                    tenant_id="tenant-x",
                )
        flushed = hybrid.flush_heartbeats()
        assert flushed == 10
        listed = hybrid.operational.list_endpoints(tenant_id="tenant-x", limit=50)
        assert len(listed) == 10
        assert listed[0]["os_version"] == "Windows 11"
    finally:
        hybrid.close()
        conn.close()


# ---------------------------------------------------------------------------
# 5. Archive Checksum Verification, Operational Monitoring & Compose/XML Checks
# ---------------------------------------------------------------------------


def test_archive_write_verify_and_tamper_detection(tmp_path):
    _, repo, conn = _make_sqlite_pg()
    rows = [
        {
            "tenant_id": DEFAULT_TENANT_UUID,
            "endpoint_id": coerce_uuid("endpoint", "WIN-001"),
            "event_id": str(uuid.uuid4()),
            "event_time": datetime(2026, 11, 10, 12, i, 0, tzinfo=timezone.utc),
            "event_type": "process",
        }
        for i in range(5)
    ]
    manifest = write_verified_archive_batch(rows, archive_dir=tmp_path)
    repo.record_archive_manifest(**manifest)
    restored = verify_and_restore_archive(manifest["object_path"], expected_sha256=manifest["sha256"])
    assert len(restored) == 5

    # Corrupt archive triggers verification error
    Path(manifest["object_path"]).write_bytes(gzip.compress(b"tampered"))
    with pytest.raises(RuntimeError, match="Checksum mismatch"):
        verify_and_restore_archive(manifest["object_path"], expected_sha256=manifest["sha256"])
    assert len(repo.list_archive_manifests(tenant_id=DEFAULT_TENANT_UUID, verified_only=True)) == 1
    conn.close()


def test_archive_hot_endpoint_events_batches_and_records_manifests(tmp_path):
    _, repo, conn = _make_sqlite_pg()
    ep = uuid.UUID(coerce_uuid("endpoint", "WIN-042"))
    ten = uuid.UUID(DEFAULT_TENANT_UUID)
    cols = ["tenant_id", "endpoint_id", "event_id", "event_time", "event_type"]
    rows_page1 = [
        (ten, ep, uuid.uuid4(), datetime(2026, 11, 1, 10, i, 0, tzinfo=timezone.utc), "process")
        for i in range(3)
    ]
    rows_page2 = [
        (ten, ep, uuid.uuid4(), datetime(2026, 11, 1, 11, 0, 0, tzinfo=timezone.utc), "file")
    ]

    class FakeCH:
        def __init__(self):
            self.pages = [rows_page1, rows_page2]

        def _query(self, sql, params):
            batch = self.pages.pop(0) if self.pages else []
            return SimpleNamespace(column_names=cols, result_rows=batch)

    summary = archive_hot_endpoint_events(
        ch_storage=FakeCH(),
        ops_repo=repo,
        archive_dir=tmp_path / "cold",
        hot_days=7,
        batch_rows=3,
    )
    assert summary["ok"] is True
    assert summary["batches"] == 2
    assert summary["events"] == 4
    manifests = repo.list_archive_manifests(tenant_id=DEFAULT_TENANT_UUID, verified_only=True)
    assert len(manifests) == 2
    total_restored = sum(
        len(verify_and_restore_archive(m["object_path"], expected_sha256=m["sha256"]))
        for m in manifests
    )
    assert total_restored == 4
    conn.close()


def test_operations_snapshot_reports_clickhouse_parts_and_merges(monkeypatch, tmp_path):
    monkeypatch.setenv("INSIEDR_DLQ_DIR", str(tmp_path))
    monkeypatch.setenv("INSIEDR_CH_MAX_ACTIVE_PARTS_ALERT", "250")
    monkeypatch.setenv("INSIEDR_MAINTENANCE_ENABLED", "false")
    pg, _, conn = _make_sqlite_pg()
    from server.storage.outbox import OutboxRepository
    monkeypatch.setattr(OutboxRepository, "metrics", lambda _: {"pending": {"count": 0, "oldest_age_seconds": 0, "max_attempts": 0}})

    mock_ch = SimpleNamespace(
        is_connected=lambda: True,
        _query=lambda sql, params=None: (
            SimpleNamespace(result_rows=[("endpoint_events", 320, 1024 * 1024)])
            if "system.parts" in sql
            else SimpleNamespace(result_rows=[(2, 4.5)])
        ),
    )
    snap = operations_snapshot(SimpleNamespace(pg=pg, ch=mock_ch, connection=pg.connection), SimpleNamespace())
    assert snap["clickhouse"]["max_active_parts"] == 320
    assert snap["clickhouse"]["running_merges"] == 2
    assert "clickhouse_parts_high" in snap["alerts"]
    conn.close()


def test_compose_and_clickhouse_xml_profiles_match_12gb_hdd_budget():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    db_cmd = " ".join(compose["services"]["db"]["command"])
    assert "max_connections=40" in db_cmd
    assert "min_wal_size=256MB" in db_cmd
    assert "max_wal_size=2GB" in db_cmd
    assert compose["services"]["backend"]["environment"]["INSIEDR_PG_POOL_MAX"] == "12"
    assert compose["services"]["backend"]["environment"].get("INSIEDR_RAM_TELEMETRY_ENABLED") not in (True, "true", "1")
    assert compose["services"]["backend"]["environment"].get("INSIEDR_CH_ENDPOINT_EVENTS_ENABLED") == "${INSIEDR_CH_ENDPOINT_EVENTS_ENABLED:-false}"

    low_mem = ET.fromstring((ROOT / "deploy/clickhouse/low-memory.xml").read_text(encoding="utf-8"))
    assert low_mem.findtext("uncompressed_cache_size") == "0"

    q_limits = ET.fromstring((ROOT / "deploy/clickhouse/query-limits.xml").read_text(encoding="utf-8"))
    soc = q_limits.find("./profiles/soc_dashboard")
    assert soc is not None
    assert soc.findtext("max_execution_time") == "5"
    assert soc.findtext("max_threads") == "2"
    assert soc.findtext("max_memory_usage") == "1073741824"


# ---------------------------------------------------------------------------
# 6. 500-Endpoint Load-Test Qualification Harness Smoke Check
# ---------------------------------------------------------------------------


def test_500_endpoint_loadtest_dry_run_and_scenarios():
    args = SimpleNamespace(
        base_url="http://127.0.0.1:5000",
        agents=500,
        duration=1.0,
        interval=1.0,
        concurrency=32,
        query_interval=1.0,
        agent_prefix="qual-win",
        template=None,
        burst=True,
        with_soc_queries=True,
        dry_run=True,
    )
    import asyncio
    report = asyncio.run(run_qualification(args))
    assert report["ok"] is True
    assert report["agents"] == 500
    assert report["scenarios"] == ["duplicate", "late", "normal"]
    assert report["backlog_projection"]["meets_4h_sla"] is True
    assert report["backlog_projection"]["avg_windows_per_slot"] >= 7.0
    assert report["batch_wire_bytes"] < 2 * 1024 * 1024
    assert report["phase_buckets_populated"] > 100

    key = os.urandom(32)
    from scripts.loadtest_500_endpoints import DEFAULT_TEMPLATE
    scenarios = build_agent_scenarios("qual-win-0001", DEFAULT_TEMPLATE, key)
    assert scenarios["normal"][0]["payload_id"] == scenarios["duplicate"][0]["payload_id"]
    assert scenarios["late"][0]["payload_id"] != scenarios["normal"][0]["payload_id"]


def test_stage3_multi_window_usb_correlation_dedup_and_redaction():
    ep_id = "ep-usb-stage3"
    tid_ok = str(uuid.uuid4())
    tid_cancel = str(uuid.uuid4())
    corr1 = "usb-mount-1"
    corr2 = "usb-mount-2"
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    batch = TelemetryBatch(
        schema_version=1,
        batch_id=uuid.uuid4(),
        endpoint_id=ep_id,
        agent_epoch="epoch-s3",
        hostname="WIN-S3",
        username="CORP\\bob",
        sequence_start=1,
        sequence_end=2,
        event_count=2,
        priority="normal",
        events=[
            TelemetryEvent(
                event_id=uuid.uuid4(),
                sequence=1,
                event_time=t0,
                event_type="devices",
                event_action="collected",
                priority="normal",
                user_name="CORP\\bob",
                payload={
                    "events": [
                        {
                            "event_id": str(uuid.uuid4()),
                            "event_time": "2026-11-26T10:00:05.000Z",
                            "action": "arrival",
                            "physical_device_id": "USB:VID_0951&PID_1666:SER1",
                            "mount_generation": 1,
                            "correlation_id": corr1,
                            "trust_state": "unapproved",
                        },
                        {
                            "event_id": str(uuid.uuid4()),
                            "event_time": "2026-11-26T10:02:40.000Z",
                            "action": "removal",
                            "physical_device_id": "USB:VID_0951&PID_1666:SER1",
                            "mount_generation": 1,
                            "correlation_id": corr1,
                        },
                        {
                            "event_id": str(uuid.uuid4()),
                            "event_time": "2026-11-26T10:03:10.000Z",
                            "action": "arrival",
                            "physical_device_id": "USB:VID_0951&PID_1666:SER1",
                            "mount_generation": 2,
                            "correlation_id": corr2,
                            "trust_state": "unapproved",
                        },
                    ]
                },
            ),
            TelemetryEvent(
                event_id=uuid.uuid4(),
                sequence=2,
                event_time=t0,
                event_type="data-movement",
                event_action="collected",
                priority="normal",
                user_name="CORP\\bob",
                payload={
                    "events": [
                        {
                            "event_id": str(uuid.uuid4()),
                            "transfer_id": tid_ok,
                            "event_time": "2026-11-26T10:02:55.000Z",
                            "event_action": "transfer_attempted",
                            "user_name": "CORP\\bob",
                            "process_name": "robocopy.exe",
                            "source_path": "C:\\Confidential\\secret.docx",
                            "destination_path": "E:\\secret.docx",
                            "device_id": "USB:VID_0951&PID_1666:SER1",
                            "observed_bytes": 524288,
                            "operation_outcome": "in_progress",
                            "relationship_basis": "observed",
                            "destination_trust": "unapproved",
                            "sensitivity_provenance": "labeled_confidential",
                            "correlation_id": corr1,
                            "secret_clipboard": "MUST_BE_REDACTED",
                        },
                        {
                            "event_id": str(uuid.uuid4()),
                            "transfer_id": tid_ok,
                            "event_time": "2026-11-26T10:03:05.000Z",
                            "event_action": "transfer_completed",
                            "user_name": "CORP\\bob",
                            "process_name": "robocopy.exe",
                            "source_path": "C:\\Confidential\\secret.docx",
                            "destination_path": "E:\\secret.docx",
                            "device_id": "USB:VID_0951&PID_1666:SER1",
                            "observed_bytes": 1048576,
                            "operation_outcome": "completed",
                            "relationship_basis": "observed",
                            "destination_trust": "unapproved",
                            "sensitivity_provenance": "labeled_confidential",
                            "correlation_id": corr1,
                        },
                        {
                            "event_id": str(uuid.uuid4()),
                            "transfer_id": tid_cancel,
                            "event_time": "2026-11-26T10:03:20.000Z",
                            "event_action": "transfer_canceled",
                            "user_name": "CORP\\bob",
                            "process_name": "explorer.exe",
                            "source_path": "C:\\Restricted\\plan.bin",
                            "destination_path": "E:\\plan.bin",
                            "device_id": "USB:VID_0951&PID_1666:SER1",
                            "observed_bytes": 131072,
                            "operation_outcome": "canceled",
                            "relationship_basis": "observed",
                            "destination_trust": "unapproved",
                            "sensitivity_provenance": "labeled_restricted",
                            "correlation_id": corr2,
                        },
                    ]
                },
            ),
        ],
    )

    internal =batch_to_internal_payload(batch)
    rows = normalize_collector_events({"payload_id": str(batch.batch_id)}, internal, store_plaintext=False)
    assert len(rows) == 6
    assert all("MUST_BE_REDACTED" not in r["payload_json"] for r in rows)

    cols = [
        "event_time", "event_id", "endpoint_id", "user_name", "event_type",
        "event_action", "process_name", "file_path", "device_id", "correlation_id", "payload_json",
    ]
    ch_rows = [
        tuple(
            uuid.UUID(r[c]) if c in ("event_id", "endpoint_id") else r[c]
            for c in cols
        )
        for r in rows
    ]
    mock_ch = SimpleNamespace(
        is_connected=lambda: True,
        _query=lambda sql, params, settings=None: SimpleNamespace(column_names=cols, result_rows=ch_rows),
    )
    svc = EndpointEventsQueryService(mock_ch)
    res = svc.investigate_usb_file_copy(
        tenant_id=DEFAULT_TENANT_UUID,
        endpoint_id=ep_id,
        start_time="2026-11-26T09:59:00Z",
        end_time="2026-11-26T10:05:00Z",
    )
    assert res["usb_summary"]["insertions"] == 2
    assert res["usb_summary"]["removals"] == 1
    assert res["usb_summary"]["distinct_devices"] == 1
    assert res["usb_summary"]["completed_copies"] == 1
    assert res["usb_summary"]["canceled_copies"] == 1
    assert len(res["transfers"]) == 2
    completed_tr = next(t for t in res["transfers"] if t["transfer_id"] == tid_ok)
    assert completed_tr["observed_bytes"] == 1048576
    assert completed_tr["user_name"] == "CORP\\bob"
    assert completed_tr["operation_outcome"] == "completed"
