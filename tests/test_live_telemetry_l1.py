"""Audit Phase L1: projected collector_results columns, join-free search, /api/v1/events/tail and the backfill."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from scripts.backfill_collector_projection import backfill, pending_count
from server.api.cache import api_cache
from server.app import create_app
from server.security.tenant_scope import normalize_tenant_id
from server.services.filter_compiler import collector_names_for_event_type
from server.storage.telemetry_projection import AGENT_COLLECTORS, PROJECTION_COLUMNS, project_collector_row
from server.storage.watermark import watermark_tracker
from tests.test_soc_v1_foundation import _make_soc_storage

ALPHA = "tenant-alpha"
BETA = "tenant-beta"


def _add_projection_columns(conn: sqlite3.Connection) -> None:
    for ddl in (
        "event_time TEXT", "ingested_at TEXT", "username TEXT", "severity INTEGER",
        "event_action TEXT", "process_name TEXT", "summary_preview TEXT", "file_path TEXT", "dest_ip TEXT",
        "file_hash TEXT", "process_guid TEXT", "usb_device_id TEXT",
        "canonical_event_id TEXT", "record_schema_version INTEGER", "agent_version TEXT",
    ):
        conn.execute(f"ALTER TABLE collector_results ADD COLUMN {ddl}")
    # Match the production constraints the insert path relies on (ON CONFLICT targets, outbox columns).
    conn.executescript(
        """
        DROP TABLE raw_payloads;
        CREATE TABLE raw_payloads (
            payload_id TEXT NOT NULL, agent_id TEXT, received_at TEXT NOT NULL, envelope_created_at TEXT,
            payload_collected_at TEXT, hostname TEXT, username TEXT, crypto_scheme TEXT, key_id TEXT,
            nonce_hash TEXT, ciphertext_hash TEXT, decrypted_payload_hash TEXT, encrypted_envelope_json TEXT,
            validation_status TEXT, tenant_id TEXT, ingest_seq INTEGER DEFAULT 0,
            UNIQUE (payload_id, received_at)
        );
        DROP TABLE clickhouse_outbox;
        CREATE TABLE clickhouse_outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_table TEXT, record_json TEXT, status TEXT,
            attempts INTEGER DEFAULT 0, created_at TEXT, tenant_id TEXT, ingest_seq INTEGER DEFAULT 0
        );
        DROP TABLE normalized_features;
        CREATE TABLE normalized_features (
            id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id TEXT, agent_id TEXT, username TEXT, hostname TEXT,
            collector TEXT, entity_user TEXT, feature_name TEXT, feature_value_numeric REAL,
            feature_value_text TEXT, feature_value_json TEXT, feature_timestamp TEXT, source_quality TEXT,
            quality_notes TEXT, created_at TEXT
        );
        ALTER TABLE collector_results ADD COLUMN error_type TEXT;
        ALTER TABLE collector_results ADD COLUMN error_message TEXT;
        ALTER TABLE collector_results ADD COLUMN source_quality TEXT;
        """
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS payload_registry (payload_id TEXT PRIMARY KEY, agent_id TEXT, "
        "received_at TEXT, ciphertext_hash TEXT, decrypted_hash TEXT)"
    )
    conn.commit()


def _reset_watermarks() -> None:
    api_cache.clear()
    watermark_tracker._next_fallback.clear()
    watermark_tracker._inflight.clear()
    watermark_tracker._committed.clear()
    watermark_tracker._watermark.clear()


@pytest.fixture
def l1_env(monkeypatch, tmp_path):
    _reset_watermarks()
    # One shared dashboard (F6): the dashboard reads the deployment's default tenant.
    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", ALPHA)
    monkeypatch.setenv("INSIEDR_STORE_PLAINTEXT_PAYLOADS", "true")
    monkeypatch.setenv("INSIEDR_EXPORTS_DIR", str(tmp_path / "exports"))
    storage, conn = _make_soc_storage()
    _add_projection_columns(conn)
    # The agents upsert uses PostgreSQL-only SQL (GREATEST); it is not what these tests cover.
    storage._upsert_agent = lambda *a, **k: None
    app = create_app(storage=storage, apply_migrations=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, storage, conn
    conn.close()
    _reset_watermarks()


def _ingest(storage, *, payload_id: str, tenant: str, collectors: list[dict], username: str = "alice",
            collected_at: str | None = None) -> None:
    ts = collected_at or datetime.now(timezone.utc).isoformat()
    payload = {
        "payload_id": payload_id,
        "tenant_id": tenant,
        "agent_id": f"ep-{tenant}",
        "hostname": f"WIN-{tenant.upper()}",
        "username": username,
        "collected_at": ts,
        "collectors": [{"hostname": f"WIN-{tenant.upper()}", "collected_at": ts, **c} for c in collectors],
    }
    assert storage.store_raw_payload({"scheme": "aes-256-gcm", "key_id": "k1", "ciphertext": payload_id}, payload)


def _capture_sql(storage):
    """Wrap storage.connection so every executed SQL string is recorded."""
    seen: list[str] = []
    original = storage.connection

    from contextlib import contextmanager

    @contextmanager
    def spying():
        with original() as conn:
            real_cursor = conn.cursor

            def cursor():
                cur = real_cursor()
                real_execute = cur.execute

                def execute(sql, params=None):
                    seen.append(sql)
                    return real_execute(sql, params)

                cur.execute = execute
                return cur

            conn.cursor = cursor
            yield conn

    storage.connection = spying
    return seen


H_ALPHA: dict[str, str] = {}  # no credentials: one shared dashboard (F6)


def test_projection_function_never_leaves_event_time_null():
    now = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
    proj = project_collector_row("process-watcher", "success", {"process_name": "cmd.exe", "pid": 4},
                                 username="bob", ingested_at=now)
    assert proj["event_time"] == now
    assert proj["process_name"] == "cmd.exe"
    assert proj["summary_preview"] == "Process: cmd.exe (PID: 4)"
    assert proj["username"] == "bob"
    # Agents put the details in `events`: the suspicious event speaks for the record, else the first one.
    lsass = project_collector_row("lsass-monitor", "success", {"event_action": "collected", "events": [
        {"process_name": "svchost.exe", "suspicious": False, "event_action": "lsass_access"},
        {"process_name": "mimikatz.exe", "suspicious": True, "event_action": "lsass_access"}]})
    assert (lsass["process_name"], lsass["event_action"]) == ("mimikatz.exe", "lsass_access")
    assert lsass["summary_preview"].endswith(" (+1 more)")
    net = project_collector_row("network", "success", {"connections_opened": 1, "events": [
        {"remote_ip": "203.0.113.9", "dest_port": 443, "process_name": None}]})
    assert (net["dest_ip"], net["summary_preview"]) == ("203.0.113.9", "Conn: 203.0.113.9:443 (TCP)")
    v6 = project_collector_row("network", "success", {"events": [{"remote_ip": "2606:4700::1", "dest_port": 443}]})
    assert v6["summary_preview"] == "DestIP=2606:4700::1, DestPort=443"
    dns = project_collector_row("dns-monitor", "success", {"events": [{"event_id": "x", "query_name": "example.com"}]})
    assert dns["summary_preview"] == "Domain=example.com"
    assert project_collector_row("network", "success", {"events": []})["process_name"] == ""

    proj2 = project_collector_row("x", "critical", None, received_at="2026-11-01T00:00:00Z")
    assert proj2["event_time"] == "2026-11-01T00:00:00Z"
    assert proj2["severity"] == 90
    assert set(proj) == set(PROJECTION_COLUMNS)


def test_insert_time_projection_populates_columns(l1_env):
    _, storage, conn = l1_env
    _ingest(storage, payload_id="p-proj-1", tenant=ALPHA, username="alice",
            collectors=[{"collector": "process-watcher", "status": "warning",
                         "payload": {"process_name": "powershell.exe", "pid": 77}}])
    row = conn.execute(
        "SELECT event_time, ingested_at, username, severity, event_action, process_name, summary_preview, "
        "collector_collected_at FROM collector_results WHERE payload_id = 'p-proj-1'"
    ).fetchone()
    event_time, ingested_at, username, severity, action, pname, preview, cca = row
    assert event_time == cca and event_time
    assert ingested_at
    assert username == "alice"
    assert severity == 45  # status warning
    assert action == "create"
    assert pname == "powershell.exe"
    assert preview == "Process: powershell.exe (PID: 77)"


def test_detail_columns_projected_and_returned_by_search_and_tail(l1_env):
    client, storage, conn = l1_env
    _ingest(storage, payload_id="p-det-1", tenant=ALPHA, collectors=[
        {"collector": "network", "status": "success",
         "payload": {"dest_ip": "10.1.2.3", "port": 443, "process_guid": "{abc}"}},
        {"collector": "file-integrity-monitor", "status": "success",
         "payload": {"path": "C:/secret/plan.docx", "sha256": "f" * 64}},
        {"collector": "usb-monitor", "status": "success", "payload": {"device_id": "USB\\VID_0951"}},
    ])
    rows = conn.execute(
        "SELECT collector, file_path, dest_ip, file_hash, process_guid, usb_device_id FROM collector_results "
        "WHERE payload_id = 'p-det-1' ORDER BY id"
    ).fetchall()
    assert rows == [
        ("network", None, "10.1.2.3", None, "{abc}", None),
        ("file-integrity-monitor", "C:/secret/plan.docx", None, "f" * 64, None, None),
        ("usb-monitor", None, None, None, None, "USB\\VID_0951"),
    ]

    def by_type(items):
        return {i["event_type"]: i for i in items}

    search = by_type(client.post("/api/v1/events/search", json={}, headers=H_ALPHA).json()["items"])
    tail = by_type(client.get("/api/v1/events/tail", params={"after_seq": 0}, headers=H_ALPHA).json()["items"])
    for items in (search, tail):
        assert items["network"]["dest_ip"] == "10.1.2.3"
        assert items["network"]["process_guid"] == "{abc}"
        assert items["file-integrity-monitor"]["file_path"] == "C:/secret/plan.docx"
        assert items["file-integrity-monitor"]["file_hash"] == "f" * 64
        assert items["usb-monitor"]["usb_device_id"] == "USB\\VID_0951"
        assert items["usb-monitor"]["dest_ip"] is None


def test_detail_columns_are_bounded():
    proj = project_collector_row("file", "success", {"file_path": "x" * 5000, "hash": "h" * 500,
                                                     "device_name": "d" * 900})
    assert len(proj["file_path"]) <= 1024
    assert len(proj["file_hash"]) <= 128
    assert len(proj["usb_device_id"]) <= 256
    assert proj["dest_ip"] is None


def test_insert_time_projection_respects_plaintext_policy(l1_env, monkeypatch):
    _, storage, conn = l1_env
    monkeypatch.setenv("INSIEDR_STORE_PLAINTEXT_PAYLOADS", "false")
    _ingest(storage, payload_id="p-priv-1", tenant=ALPHA,
            collectors=[{"collector": "process-watcher", "status": "success",
                         "payload": {"process_name": "secret.exe"}}])
    pname, preview, pj = conn.execute(
        "SELECT process_name, summary_preview, payload_json FROM collector_results WHERE payload_id = 'p-priv-1'"
    ).fetchone()
    assert pj is None
    assert pname == ""
    assert "secret" not in (preview or "")


def test_search_is_join_free_and_selects_no_payload(l1_env):
    client, storage, _ = l1_env
    _ingest(storage, payload_id="p-s-1", tenant=ALPHA,
            collectors=[{"collector": "process-watcher", "status": "success",
                         "payload": {"process_name": "notepad.exe", "pid": 9}}])
    seen = _capture_sql(storage)
    res = client.post("/api/v1/events/search", json={}, headers=H_ALPHA)
    assert res.status_code == 200, res.text
    body = res.json()
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["process_name"] == "notepad.exe"
    assert item["user_name"] == "alice"
    assert item["summary_preview"] == "Process: notepad.exe (PID: 9)"
    assert item["ingest_seq"] > 0
    assert set(item) >= {
        "event_id", "payload_id", "event_time", "ingest_time", "ingest_seq", "endpoint_id", "hostname",
        "user_name", "event_type", "event_action", "severity", "process_name", "file_path", "dest_ip",
        "file_hash", "process_guid", "usb_device_id", "correlation_id", "status", "summary_preview",
    }
    search_sql = [s for s in seen if "FROM collector_results cr" in s and "ORDER BY" in s]
    assert search_sql, seen
    for sql in search_sql:
        assert "raw_payloads" not in sql
        assert "payload_json" not in sql
        assert "event_time" in sql
    assert not [s for s in seen if "information_schema" in s]


def test_column_probe_runs_once_per_storage(l1_env):
    client, storage, _ = l1_env
    client.post("/api/v1/events/search", json={}, headers=H_ALPHA)
    seen = _capture_sql(storage)
    api_cache.clear()
    client.post("/api/v1/events/search", json={"search": "x"}, headers=H_ALPHA)
    assert not [s for s in seen if "PRAGMA table_info(collector_results)" in s]


def test_event_type_filter_is_exact_collector_list(l1_env):
    client, storage, _ = l1_env
    _ingest(storage, payload_id="p-et-1", tenant=ALPHA,
            collectors=[{"collector": "usb-monitor", "status": "success", "payload": {"device_name": "Kingston"}},
                        {"collector": "process-watcher", "status": "success", "payload": {"process_name": "a.exe"}},
                        {"collector": "devices", "status": "success", "payload": {}},
                        {"collector": "my-usbish-thing", "status": "success", "payload": {}}])
    seen = _capture_sql(storage)
    res = client.post("/api/v1/events/search", json={"filters": {"event_types": ["usb"]}}, headers=H_ALPHA)
    assert res.status_code == 200, res.text
    types = sorted(i["event_type"] for i in res.json()["items"])
    assert types == ["devices", "usb-monitor"]
    sql = next(s for s in seen if "ORDER BY" in s and "FROM collector_results cr" in s)
    assert "cr.collector IN (" in sql
    assert "LIKE" not in sql


def test_collector_names_cover_real_agent_names():
    assert "usb-monitor" in collector_names_for_event_type("usb")
    assert "devices" in collector_names_for_event_type("usb")
    assert {"process-watcher", "lsass-monitor", "memory-scanner", "wmi-activity"} <= set(
        collector_names_for_event_type("process"))
    assert {"usn-monitor", "usn_monitor", "file-integrity-monitor", "decoy-monitor"} <= set(
        collector_names_for_event_type("file"))
    assert "dns-monitor" in collector_names_for_event_type("network")
    assert "keystroke-biometrics" in collector_names_for_event_type("keystroke")


def test_every_category_the_facets_offer_can_be_filtered(l1_env):
    client, storage, _ = l1_env
    _ingest(storage, payload_id="p-cat-1", tenant=ALPHA,
            collectors=[{"collector": c, "status": "success", "payload": {"n": 1}} for c in AGENT_COLLECTORS])
    for collector in AGENT_COLLECTORS:
        res = client.post("/api/v1/events/search", json={"filters": {"event_types": [collector]}}, headers=H_ALPHA)
        assert res.status_code == 200, res.text
        assert collector in {i["event_type"] for i in res.json()["items"]}


def test_process_and_severity_filters_use_projected_columns(l1_env):
    client, storage, _ = l1_env
    _ingest(storage, payload_id="p-pf-1", tenant=ALPHA,
            collectors=[{"collector": "process-watcher", "status": "critical", "payload": {"process_name": "mimikatz.exe"}},
                        {"collector": "process-watcher", "status": "success", "payload": {"process_name": "calc.exe"}}])
    res = client.post("/api/v1/events/search", json={"filters": {"process_name": "mimi"}}, headers=H_ALPHA)
    assert [i["process_name"] for i in res.json()["items"]] == ["mimikatz.exe"]
    api_cache.clear()
    res = client.post("/api/v1/events/search", json={"filters": {"severity_min": 80}}, headers=H_ALPHA)
    assert [i["process_name"] for i in res.json()["items"]] == ["mimikatz.exe"]


def test_search_cursor_pagination_without_join(l1_env):
    client, storage, _ = l1_env
    base = datetime.now(timezone.utc) - timedelta(minutes=5)
    for n in range(5):
        _ingest(storage, payload_id=f"p-cur-{n}", tenant=ALPHA, collected_at=(base + timedelta(seconds=n)).isoformat(),
                collectors=[{"collector": "network", "status": "success", "payload": {"dest_ip": f"10.0.0.{n}"}}])
    window = {"start": (base - timedelta(minutes=1)).isoformat(), "end": (base + timedelta(minutes=10)).isoformat()}
    first = client.post("/api/v1/events/search", json={"limit": 2, "time_range": window}, headers=H_ALPHA).json()
    assert first["pagination"]["has_more"] is True
    seen_ids = [i["event_id"] for i in first["items"]]
    cursor = first["pagination"]["next_cursor"]
    while cursor:
        page = client.post("/api/v1/events/search", json={"limit": 2, "cursor": cursor, "time_range": window,
                                                           "snapshot": first["pagination"]["snapshot"]},
                           headers=H_ALPHA).json()
        assert "items" in page, page
        seen_ids += [i["event_id"] for i in page["items"]]
        cursor = page["pagination"]["next_cursor"]
    assert len(seen_ids) == 5 == len(set(seen_ids))


def test_search_returns_unbackfilled_rows(l1_env):
    client, storage, conn = l1_env
    tid = normalize_tenant_id(ALPHA)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO collector_results (payload_id, tenant_id, ingest_seq, agent_id, collector, "
        "collector_collected_at, hostname, status, payload_json) VALUES (?, ?, 1, 'ep', 'logon', ?, 'H', 'success', '{}')",
        ("p-old-1", tid, now_iso),
    )
    conn.commit()
    res = client.post("/api/v1/events/search", json={}, headers=H_ALPHA)
    items = res.json()["items"]
    assert [i["payload_id"] for i in items] == ["p-old-1"]
    assert items[0]["event_action"] == "logon"
    assert items[0]["summary_preview"]


def test_tail_endpoint_orders_limits_and_isolates_tenants(l1_env):
    client, storage, _ = l1_env
    for n in range(4):
        _ingest(storage, payload_id=f"p-tail-a{n}", tenant=ALPHA,
                collectors=[{"collector": "process-watcher", "status": "success",
                             "payload": {"process_name": f"a{n}.exe"}}])
    _ingest(storage, payload_id="p-tail-b0", tenant=BETA,
            collectors=[{"collector": "process-watcher", "status": "success", "payload": {"process_name": "b.exe"}}])

    seen = _capture_sql(storage)
    res = client.get("/api/v1/events/tail", params={"after_seq": 0, "limit": 200}, headers=H_ALPHA)
    assert res.status_code == 200, res.text
    body = res.json()
    seqs = [i["ingest_seq"] for i in body["items"]]
    assert seqs == sorted(seqs) and len(seqs) == 4
    assert {i["process_name"] for i in body["items"]} == {"a0.exe", "a1.exe", "a2.exe", "a3.exe"}
    assert body["last_seq"] == seqs[-1]
    assert body["has_more"] is False
    assert body["watermark"] >= body["last_seq"]
    tail_sql = [s for s in seen if "ingest_seq >" in s]
    assert tail_sql and all("raw_payloads" not in s and "payload_json" not in s for s in tail_sql)
    assert not [s for s in seen if "soc_ingest_watermarks" in s]  # watermark comes from memory

    after = client.get("/api/v1/events/tail", params={"after_seq": seqs[1]}, headers=H_ALPHA).json()
    assert [i["ingest_seq"] for i in after["items"]] == seqs[2:]

    limited = client.get("/api/v1/events/tail", params={"after_seq": 0, "limit": 2}, headers=H_ALPHA).json()
    assert [i["ingest_seq"] for i in limited["items"]] == seqs[:2]
    assert limited["has_more"] is True and limited["last_seq"] == seqs[1]

    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("INSIEDR_DEFAULT_TENANT_ID", BETA)
        beta = client.get("/api/v1/events/tail", params={"after_seq": 0}).json()
    assert [i["process_name"] for i in beta["items"]] == ["b.exe"]

    empty = client.get("/api/v1/events/tail", params={"after_seq": seqs[-1]}, headers=H_ALPHA).json()
    assert empty["items"] == [] and empty["last_seq"] == seqs[-1]


def test_tail_keeps_ingest_groups_whole_and_applies_filters(l1_env):
    client, storage, _ = l1_env
    _ingest(storage, payload_id="p-grp-1", tenant=ALPHA,
            collectors=[{"collector": "process-watcher", "status": "success", "payload": {"process_name": "x.exe"}},
                        {"collector": "usb-monitor", "status": "success", "payload": {}}])
    _ingest(storage, payload_id="p-grp-2", tenant=ALPHA,
            collectors=[{"collector": "process-watcher", "status": "success", "payload": {"process_name": "y.exe"}},
                        {"collector": "usb-monitor", "status": "success", "payload": {}}])
    res = client.get("/api/v1/events/tail", params={"after_seq": 0, "limit": 3}, headers=H_ALPHA).json()
    assert res["has_more"] is True
    assert len(res["items"]) == 2 and len({i["ingest_seq"] for i in res["items"]}) == 1
    usb = client.get("/api/v1/events/tail", params={"after_seq": 0, "event_types": "usb"}, headers=H_ALPHA).json()
    assert [i["event_type"] for i in usb["items"]] == ["usb-monitor", "usb-monitor"]
    # Filtered-out rows after the last match are not re-read: last_seq advances to the watermark.
    only_first = client.get("/api/v1/events/tail", params={"after_seq": 0, "process_name": "x.exe"},
                            headers=H_ALPHA).json()
    assert [i["process_name"] for i in only_first["items"]] == ["x.exe"]
    assert only_first["last_seq"] == only_first["watermark"] > only_first["items"][0]["ingest_seq"]


def test_tail_needs_no_credentials_and_bounds_limit(l1_env):
    client, _, _ = l1_env
    assert client.get("/api/v1/events/tail").status_code == 200
    assert client.get("/api/v1/events/tail", params={"limit": 501}, headers=H_ALPHA).status_code == 422
    assert client.get("/api/v1/events/tail", params={"after_seq": -1}, headers=H_ALPHA).status_code == 422


def test_tail_does_not_pass_contiguous_watermark(l1_env):
    client, storage, conn = l1_env
    _ingest(storage, payload_id="p-wm-1", tenant=ALPHA,
            collectors=[{"collector": "logon", "status": "success", "payload": {}}])
    tid = normalize_tenant_id(ALPHA)
    committed = watermark_tracker.current(tid)
    # A row whose sequence is not yet contiguous-committed (simulates an out-of-order commit).
    conn.execute(
        "INSERT INTO collector_results (payload_id, tenant_id, ingest_seq, agent_id, collector, collector_collected_at, "
        "hostname, status, event_time) VALUES ('p-wm-2', ?, ?, 'ep', 'logon', ?, 'H', 'success', ?)",
        (tid, committed + 5, datetime.now(timezone.utc).isoformat(), datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    res = client.get("/api/v1/events/tail", params={"after_seq": 0}, headers=H_ALPHA).json()
    assert [i["payload_id"] for i in res["items"]] == ["p-wm-1"]


def test_backfill_script_fills_old_rows_in_batches_and_resumes():
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE raw_payloads (payload_id TEXT, username TEXT, received_at TEXT);
        CREATE TABLE collector_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id TEXT, collector TEXT, collector_collected_at TEXT,
            status TEXT, payload_json TEXT, event_time TEXT, ingested_at TEXT, username TEXT, severity INTEGER,
            event_action TEXT, process_name TEXT, summary_preview TEXT, file_path TEXT, dest_ip TEXT,
            file_hash TEXT, process_guid TEXT, usb_device_id TEXT
        );
        """
    )
    for n in range(23):
        pid = f"p{n // 2}"
        conn.execute("INSERT INTO raw_payloads VALUES (?, ?, ?)", (pid, f"user{n // 2}", "2026-11-01T00:00:05Z"))
        conn.execute(
            "INSERT INTO collector_results (payload_id, collector, collector_collected_at, status, payload_json) "
            "VALUES (?, 'process-watcher', ?, 'success', ?)",
            (pid, None if n == 3 else f"2026-11-01T00:00:{n:02d}Z",
             json.dumps({"process_name": f"p{n}.exe", "dest_ip": f"10.0.0.{n}"})),
        )
    conn.commit()
    assert pending_count(conn) == 23

    sleeps: list[float] = []
    done = backfill(conn, batch_size=5, sleep_s=0.25, max_batches=2, sleep_fn=sleeps.append)
    assert done == 10 and pending_count(conn) == 13
    assert sleeps == [0.25, 0.25]

    rest = backfill(conn, batch_size=5, sleep_s=0, sleep_fn=sleeps.append)
    assert rest == 13 and pending_count(conn) == 0
    assert backfill(conn, batch_size=5, sleep_s=0) == 0

    row = conn.execute(
        "SELECT event_time, username, process_name, summary_preview, severity FROM collector_results WHERE id = 1"
    ).fetchone()
    assert row == ("2026-11-01T00:00:00Z", "user0", "p0.exe", "Process: p0.exe", 10)
    assert conn.execute("SELECT dest_ip, file_path FROM collector_results WHERE id = 6").fetchone() == ("10.0.0.5", None)
    # No collected_at: falls back to raw_payloads.received_at, never NULL.
    assert conn.execute("SELECT event_time FROM collector_results WHERE id = 4").fetchone()[0] == "2026-11-01T00:00:05Z"
    conn.close()
