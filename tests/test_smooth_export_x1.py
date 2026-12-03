"""Audit Phase X: smooth export (bounded-memory streaming, XLSX cap, async jobs, routing, payload sources)."""
from __future__ import annotations

import csv
import io
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest

from server.api.cache import api_cache
from server.api.deps import DashboardPrincipal
from server.api.v1 import exports as exports_api
from server.services import export_engine as engine
from server.services import live_query_cache as lqc
from server.services import telemetry_router as router
from server.services.event_query_service import EventQueryService
from server.services.filter_compiler import EventSearchRequest
from tests.test_live_telemetry_l1 import ALPHA, _ingest, l1_env  # noqa: F401  (l1_env is a fixture)

OP = DashboardPrincipal(actor="analyst", tenant_id=ALPHA)
COVERED = router.ReplicationStatus(100, 100, None, False, 0.0)


@pytest.fixture(autouse=True)
def _fresh_state():
    lqc.reset_live_caches()
    router.reset_replication_status_cache()
    api_cache.clear()
    yield
    exports_api.export_jobs.stop()
    lqc.reset_live_caches()
    router.reset_replication_status_cache()
    api_cache.clear()


def _seed(storage, n: int, *, prefix: str = "x", collector: str = "process-watcher", when: datetime | None = None):
    for i in range(n):
        ts = (when + timedelta(seconds=i)).isoformat() if when else None
        _ingest(storage, payload_id=f"{prefix}-{i}", tenant=ALPHA, collected_at=ts,
                collectors=[{"collector": collector, "status": "warning" if i % 3 == 0 else "success",
                             "payload": {"process_name": f"{prefix}{i}.exe", "pid": i}}])


def _recent_req(**kw) -> EventSearchRequest:
    now = datetime.now(timezone.utc)
    return EventSearchRequest(time_range={"start": now - timedelta(hours=1), "end": now + timedelta(minutes=1)}, **kw)


def _wait_job(client, export_id: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        body = client.get(f"/api/v1/exports/{export_id}").json()
        if body["status"] not in ("pending", "running") or time.monotonic() > deadline:
            return body
        time.sleep(0.05)


def _search_body(**kw) -> dict:
    return json.loads(_recent_req(**kw).model_dump_json())


# --------------------------------------------------------------------------------------------- streaming engine


def test_streaming_yields_bounded_chunks_with_multiple_fetches(l1_env, monkeypatch):
    _client, storage, _conn = l1_env
    _seed(storage, 23)
    calls: list[int] = []
    original = EventQueryService._search_postgres

    def spy(self, plan, *a, **k):
        calls.append(int(plan["limit"]))
        return original(self, plan, *a, **k)

    monkeypatch.setattr(EventQueryService, "_search_postgres", spy)
    stats = engine.ExportStats()
    plan = engine.plan_export(OP, _recent_req())
    chunks = list(engine.iter_export_chunks(storage, OP, plan, max_rows=1000, chunk_size=5, stats=stats))

    assert [len(c) for c in chunks] == [5, 5, 5, 5, 3]
    assert len(calls) == 5 and max(calls) == 5  # one 5-row query per chunk, never the whole result
    ids = [it["event_id"] for c in chunks for it in c]
    assert len(ids) == len(set(ids)) == 23
    times = [it["event_time"] for c in chunks for it in c]
    assert times == sorted(times, reverse=True)
    assert stats.rows == 23 and stats.chunks == 5 and stats.backends == ["postgres"] and not stats.truncated

    # Row cap: stops after max_rows and reports that more rows match.
    stats2 = engine.ExportStats()
    capped = list(engine.iter_export_chunks(storage, OP, plan, max_rows=7, chunk_size=5, stats=stats2))
    assert sum(len(c) for c in capped) == 7 and stats2.truncated


def test_keyset_does_not_skip_rows_sharing_a_millisecond(l1_env):
    _client, storage, conn = l1_env
    base = datetime.now(timezone.utc).replace(microsecond=500000) - timedelta(minutes=5)
    for i in range(6):
        _ingest(storage, payload_id=f"ms-{i}", tenant=ALPHA, collected_at=(base + timedelta(microseconds=i * 10)).isoformat(),
                collectors=[{"collector": "process-watcher", "status": "success", "payload": {"pid": i}}])
    plan = engine.plan_export(OP, _recent_req())
    rows = [it for c in engine.iter_export_chunks(storage, OP, plan, max_rows=100, chunk_size=2) for it in c]
    assert len(rows) == 6


def test_csv_and_ndjson_header_and_row_shape_match_log_explorer(l1_env):
    client, storage, _conn = l1_env
    _seed(storage, 4)
    search = _search_body()
    explorer = client.post("/api/v1/events/search", json=search).json()["items"]

    res = client.post("/api/v1/exports", json={"format": "csv", "search": search, "max_rows": 100})
    assert res.status_code == 202
    job = _wait_job(client, res.json()["export_id"])
    assert job["status"] == "completed" and job["row_count"] == 4
    rows = list(csv.reader(io.StringIO(client.get(job["download_url"]).text)))
    assert rows[0] == engine.EXPORT_COLUMNS
    exported = [dict(zip(rows[0], r)) for r in rows[1:]]
    # Same rows, order, projected fields and severity as Log Explorer for the same filters.
    for got, want in zip(exported, explorer):
        for col in ("event_id", "event_time", "hostname", "user_name", "event_type", "status", "summary_preview"):
            assert got[col] == str(want[col] or "")
        assert int(got["severity"]) == want["severity"]
    assert len(exported) == len(explorer)

    res = client.post("/api/v1/exports", json={"format": "ndjson", "search": search, "include_payload": True})
    job = _wait_job(client, res.json()["export_id"])
    lines = [json.loads(line) for line in client.get(job["download_url"]).text.splitlines()]
    assert len(lines) == 4
    assert list(lines[0]) == engine.EXPORT_COLUMNS + ["payload"]
    assert lines[0]["payload"]["process_name"].endswith(".exe")  # PostgreSQL payload_json (inside 14 days)
    assert job["include_payload"] is True


def test_legacy_export_urls_keep_their_header_on_the_engine(l1_env):
    client, storage, _conn = l1_env
    _seed(storage, 3, collector="process-watcher")
    _seed(storage, 2, prefix="f", collector="file-monitor")
    res = client.get("/api/v1/export/logs.csv?collector=file-monitor")
    assert res.status_code == 200
    rows = list(csv.reader(io.StringIO(res.text)))
    assert rows[0] == engine.LEGACY_CSV_COLUMNS
    assert len(rows) == 3 and {r[5] for r in rows[1:]} == {"file-monitor"}
    assert json.loads(rows[1][7])["process_name"].startswith("f")  # payload_json column still filled

    lines = client.get("/api/export/logs.json?limit=2").text.splitlines()
    first = json.loads(lines[0])
    assert len(lines) == 2 and {"id", "collected_at", "agent_id", "collector", "event_id"} <= set(first)
    assert client.get("/api/export/logs.csv?start_time=not-a-date").status_code == 422


# --------------------------------------------------------------------------------------------- XLSX


def test_xlsx_cap_message_and_write_only_workbook(l1_env, monkeypatch):
    import openpyxl

    client, storage, _conn = l1_env
    monkeypatch.setenv("INSIEDR_EXPORT_XLSX_MAX_ROWS", "5")
    _seed(storage, 8)
    res = client.post("/api/v1/exports", json={"format": "xlsx", "search": _search_body(), "max_rows": 1000})
    assert res.status_code == 202
    assert res.json()["max_rows"] == 5 and "CSV" in res.json()["notice"]
    job = _wait_job(client, res.json()["export_id"])
    assert job["status"] == "completed" and job["row_count"] == 5
    assert job["truncated"] is True and "CSV" in job["notice"] and "5 rows" in job["notice"]
    dl = client.get(job["download_url"])
    wb = openpyxl.load_workbook(io.BytesIO(dl.content), read_only=True)
    sheet = wb["Events"]
    values = list(sheet.iter_rows(values_only=True))
    assert list(values[0]) == engine.EXPORT_COLUMNS and len(values) == 6
    # No openpyxl spill files are left behind in the export directory.
    assert not list(engine.exports_dir().glob("openpyxl.*"))


# --------------------------------------------------------------------------------------------- async jobs


def test_async_job_lifecycle_create_done_download_range_and_ttl_cleanup(l1_env):
    client, storage, _conn = l1_env
    _seed(storage, 6)
    res = client.post("/api/v1/exports", json={"format": "csv", "search": _search_body(), "max_rows": 100})
    export_id = res.json()["export_id"]
    job = _wait_job(client, export_id)
    assert job["status"] == "completed" and job["expires_at"] and job["file_size_bytes"] > 0
    assert job["backends"] == ["postgres"]

    full = client.get(job["download_url"])
    assert full.status_code == 200
    assert int(full.headers["content-length"]) == len(full.content) == job["file_size_bytes"]
    assert full.headers["accept-ranges"] == "bytes"
    part = client.get(job["download_url"], headers={"Range": "bytes=10-19"})
    assert part.status_code == 206 and part.content == full.content[10:20]
    assert part.headers["content-range"] == f"bytes 10-19/{len(full.content)}"
    assert client.get(job["download_url"], headers={"Range": f"bytes={len(full.content) + 5}-"}).status_code == 416

    listed = client.get("/api/v1/exports").json()
    assert listed["items"][0]["export_id"] == export_id and listed["xlsx_max_rows"] == engine.xlsx_max_rows()

    path = Path(engine.exports_dir()) / f"export_{export_id}.csv"
    assert path.is_file()
    removed = exports_api.cleanup_expired_exports(storage, now=datetime.now(timezone.utc) + timedelta(hours=25))
    assert removed >= 1 and not path.exists()
    assert client.get(f"/api/v1/exports/{export_id}").json()["status"] == "expired"
    assert client.get(job["download_url"]).status_code == 410


def test_cancel_stops_a_running_job_and_failure_is_reported(l1_env, monkeypatch):
    client, storage, _conn = l1_env
    _seed(storage, 3)
    gate = threading.Event()
    original = engine.iter_export_chunks

    def slow(*a, **k):
        for chunk in original(*a, **k):
            gate.wait(5)
            if k["should_cancel"]():
                raise engine.ExportCancelled()
            yield chunk

    monkeypatch.setattr(engine, "iter_export_chunks", slow)
    export_id = client.post("/api/v1/exports", json={"search": _search_body()}).json()["export_id"]
    deadline = time.monotonic() + 5
    while client.get(f"/api/v1/exports/{export_id}").json()["status"] != "running" and time.monotonic() < deadline:
        time.sleep(0.02)
    assert client.delete(f"/api/v1/exports/{export_id}").json()["status"] == "cancelled"
    gate.set()
    time.sleep(0.3)
    assert client.get(f"/api/v1/exports/{export_id}").json()["status"] == "cancelled"
    assert not list(engine.exports_dir().glob(f"export_{export_id}*"))

    def boom(*a, **k):
        raise engine.ExportStorageError("Not enough free disk space for exports")
        yield  # pragma: no cover

    monkeypatch.setattr(engine, "iter_export_chunks", boom)
    failed = _wait_job(client, client.post("/api/v1/exports", json={"search": _search_body()}).json()["export_id"])
    assert failed["status"] == "failed" and "free disk space" in failed["error_message"]


def test_at_most_one_export_job_runs_at_a_time(l1_env, monkeypatch):
    client, storage, _conn = l1_env
    _seed(storage, 2)
    lock = threading.Lock()
    state = {"active": 0, "peak": 0}
    original = engine.iter_export_chunks

    def tracked(*a, **k):
        with lock:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        try:
            time.sleep(0.15)
            yield from original(*a, **k)
        finally:
            with lock:
                state["active"] -= 1

    monkeypatch.setattr(engine, "iter_export_chunks", tracked)
    ids = [client.post("/api/v1/exports", json={"search": _search_body()}).json()["export_id"] for _ in range(3)]
    jobs = [_wait_job(client, eid) for eid in ids]
    assert [j["status"] for j in jobs] == ["completed"] * 3
    assert state["peak"] == 1


def test_restart_recovery_fails_interrupted_and_requeues_pending(l1_env):
    _client, storage, conn = l1_env
    filters = json.dumps({"version": 2, "search": _search_body(), "options": {"max_rows": 10}, "result": {}})
    for eid, status in (("run-1", "running"), ("pend-1", "pending")):
        conn.execute("INSERT INTO soc_exports (export_id, tenant_id, actor, status, format, filters_json) "
                     "VALUES (?, ?, 'analyst', ?, 'csv', ?)", (eid, OP.tenant_id, status, filters))
    conn.commit()
    exports_api.export_jobs.stop()
    exports_api.export_jobs.ensure_started(storage)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        rows = dict(conn.execute("SELECT export_id, status FROM soc_exports").fetchall())
        if rows["pend-1"] == "completed":
            break
        time.sleep(0.05)
    assert rows == {"run-1": "failed", "pend-1": "completed"}


# --------------------------------------------------------------------------------------------- routing + payloads


class ExportFakeCH:
    """ClickHouse fake that honours the export's keyset and answers payload lookups."""

    cols = ["event_id", "payload_id", "timestamp", "ingest_time", "ingest_seq", "agent_id", "hostname",
            "username", "collector_name", "status", "event_action", "severity", "process_name", "file_path",
            "dest_ip", "file_hash", "process_guid", "usb_device_id", "correlation_id", "summary_preview"]

    def __init__(self, start: datetime, n: int) -> None:
        self.rows = [
            (UUID(int=5000 + i), f"ch-p{i}", start + timedelta(minutes=i), start + timedelta(minutes=i), 5,
             "ep-a", "WIN-A", "alice", "process-watcher", "success", "observe", 10, "cmd.exe", "", "", "", "",
             "", "", "Process: cmd.exe")
            for i in range(n)
        ]
        self.queries: list[tuple[str, dict, dict]] = []

    def is_connected(self) -> bool:
        return True

    def _query(self, sql, params=None, settings=None, query_id=None):
        params = dict(params or {})
        self.queries.append((sql, params, dict(settings or {})))
        if "raw_payload_json" in sql:
            if "ids" in params:
                return SimpleNamespace(result_rows=[(i, json.dumps({"from": "ch", "id": i})) for i in params["ids"]])
            return SimpleNamespace(result_rows=[(p, "process-watcher", json.dumps({"from": "ch", "pid": p}))
                                                for p in params["pids"]])
        rows = sorted(self.rows, key=lambda r: (r[2], r[0]), reverse=True)
        rows = [r for r in rows if params["start"] <= r[2] < params["end"]]
        if "cursor_time" in params:
            c_ts = datetime.fromisoformat(params["cursor_time"].replace("Z", "+00:00"))
            c_id = UUID(params["cursor_id"])
            rows = [r for r in rows if (r[2], r[0]) < (c_ts, c_id)]
        return SimpleNamespace(result_rows=rows[: int(params["limit"])], column_names=self.cols)


class RoutedStorage:
    def __init__(self, pg, ch, mode="auto"):
        self.pg = pg
        self.ch = ch
        self.telemetry_read_backend = mode


def test_old_ranges_stream_from_clickhouse_with_export_limits(l1_env, monkeypatch):
    _client, pg, _conn = l1_env
    monkeypatch.setattr(router, "replication_status", lambda s, t, w: COVERED)
    start = datetime.now(timezone.utc) - timedelta(days=3)
    ch = ExportFakeCH(start, 12)
    storage = RoutedStorage(pg, ch)
    req = EventSearchRequest(time_range={"start": start - timedelta(hours=1), "end": start + timedelta(hours=1)})
    plan = engine.plan_export(OP, req)
    assert [s.backend for s in engine.export_segments(storage, plan, {"ingest_seq": 0})] == ["clickhouse"]

    stats = engine.ExportStats()
    chunks = list(engine.iter_export_chunks(storage, OP, plan, max_rows=100, chunk_size=5, stats=stats))
    assert [len(c) for c in chunks] == [5, 5, 2] and stats.backends == ["clickhouse"]
    searches = [q for q in ch.queries if "FROM telemetry_events" in q[0] and "raw_payload_json" not in q[0]]
    assert len(searches) == 3
    assert all(q[2] == {"max_execution_time": 30, "max_threads": 1} for q in searches)

    # A range that reaches into the hot window is split: PostgreSQL first (newest), then ClickHouse.
    wide = engine.plan_export(OP, EventSearchRequest(time_range={"start": start, "end": datetime.now(timezone.utc)}))
    segs = engine.export_segments(storage, wide, {"ingest_seq": 0})
    assert [s.backend for s in segs] == ["postgres", "clickhouse"] and segs[0].start == segs[1].end
    # Replication behind: the whole range stays on PostgreSQL; forced postgres mode likewise.
    monkeypatch.setattr(router, "replication_status", lambda s, t, w: router.UNKNOWN_STATUS)
    assert [s.backend for s in engine.export_segments(storage, plan, {"ingest_seq": 0})] == ["postgres"]
    assert [s.backend for s in engine.export_segments(RoutedStorage(pg, ch, "postgres"), plan, {})] == ["postgres"]


def test_payloads_older_than_postgres_retention_come_from_clickhouse(l1_env, monkeypatch):
    _client, pg, conn = l1_env
    _seed(pg, 1, prefix="new")
    new_row = conn.execute("SELECT id, payload_id FROM collector_results WHERE payload_id = 'new-0'").fetchone()
    now = datetime.now(timezone.utc)
    items = [
        {"event_id": str(new_row[0]), "payload_id": new_row[1], "event_type": "process-watcher",
         "event_time": now.isoformat()},
        {"event_id": "999999", "payload_id": "old-p", "event_type": "process-watcher",
         "event_time": (now - timedelta(days=20)).isoformat()},
    ]
    ch = ExportFakeCH(now, 0)
    storage = RoutedStorage(pg, ch, "postgres")
    stats = engine.ExportStats()
    engine.attach_payloads(storage, router.PG, ALPHA, items, stats)

    assert json.loads(items[0]["payload_json"])["process_name"] == "new0.exe"
    assert json.loads(items[1]["payload_json"]) == {"from": "ch", "pid": "old-p"}
    assert stats.payload_sources == {"postgres": 1, "clickhouse": 1, "missing": 0}
    lookups = [q for q in ch.queries if "raw_payload_json" in q[0]]
    assert len(lookups) == 1 and lookups[0][1]["pids"] == ("old-p",)  # the recent row never asked ClickHouse

    ch_items = [{"event_id": str(UUID(int=7)), "payload_id": "c", "event_type": "x", "event_time": now.isoformat()}]
    engine.attach_payloads(storage, router.CH, ALPHA, ch_items)
    assert json.loads(ch_items[0]["payload_json"])["from"] == "ch"


def test_export_directory_falls_back_when_not_writable(monkeypatch, tmp_path):
    monkeypatch.delenv("INSIEDR_EXPORTS_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    blocked = tmp_path / "data"
    blocked.write_text("not a directory")  # data/exports cannot be created
    monkeypatch.setenv("INSIEDR_DLQ_DIR", str(tmp_path / "dlq"))
    engine._dir_cache.clear()
    assert engine.exports_dir() == (tmp_path / "dlq" / "exports").resolve()
    engine._dir_cache.clear()


def test_export_sanitizes_spreadsheet_formulas_and_enforces_feature_tenant_isolation(monkeypatch):
    import openpyxl
    from fastapi.testclient import TestClient
    from server.app import create_app

    # 1. Formula injection neutralization while preserving numeric scalars and plain negative numbers
    assert engine.sanitize_spreadsheet_cell("=CMD|'/C calc'!A0") == "'=CMD|'/C calc'!A0"
    assert engine.sanitize_spreadsheet_cell("+1+cmd") == "'+1+cmd"
    assert engine.sanitize_spreadsheet_cell("-@SUM(1,1)") == "'-@SUM(1,1)"
    assert engine.sanitize_spreadsheet_cell("\t=1") == "'\t=1"
    assert engine.sanitize_spreadsheet_cell("-42.5") == "-42.5"
    assert engine.sanitize_spreadsheet_cell(50) == 50

    csv_text = "".join(engine.iter_csv([[{
        "event_id": "1",
        "event_time": "2026-11-29T00:00:00Z",
        "ingest_time": "2026-11-29T00:00:01Z",
        "endpoint_id": "ep-1",
        "hostname": "host-1",
        "user_name": "=HYPERLINK(\"http://evil\")",
        "event_type": "process-watcher",
        "event_action": "spawn",
        "severity": 70,
        "process_name": "powershell.exe",
        "file_path": "+cmd",
        "dest_ip": None,
        "status": "success",
        "summary_preview": "@SUM(1+1)",
        "file_hash": "",
        "process_guid": "",
        "usb_device_id": "",
        "payload_id": "p-1",
    }]], include_payload=False))
    parsed_rows = list(csv.reader(io.StringIO(csv_text)))
    row = dict(zip(parsed_rows[0], parsed_rows[1]))
    assert row["user_name"].startswith("'=")
    assert row["file_path"] == "'+cmd"
    assert row["summary_preview"] == "'@SUM(1+1)"
    assert row["severity"] == "70"

    # 2. /api/v1/export/features.xlsx isolates cross-tenant rows and neutralizes cells
    class MultiTenantFeatureStorage:
        def list_agents(self, limit=5000, offset=0):
            return [
                {"agent_id": "ep-alpha", "tenant_id": "tenant-alpha"},
                {"agent_id": "ep-beta", "tenant_id": "tenant-beta"},
            ]

        def list_normalized_features(self, limit=1000, offset=0, **kwargs):
            return [
                {
                    "id": 1,
                    "payload_id": "p-a",
                    "agent_id": "ep-alpha",
                    "username": "=evil",
                    "hostname": "host-a",
                    "collector": "process",
                    "feature_name": "spawn_count",
                    "feature_value_numeric": 3,
                    "source_quality": "high",
                },
                {
                    "id": 2,
                    "payload_id": "p-b",
                    "agent_id": "ep-beta",
                    "username": "secret-beta-user",
                    "hostname": "host-b",
                    "collector": "process",
                    "feature_name": "spawn_count",
                    "feature_value_numeric": 9,
                    "source_quality": "high",
                },
            ]

    monkeypatch.setenv("INSIEDR_DEFAULT_TENANT_ID", "tenant-alpha")
    client = TestClient(create_app(storage=MultiTenantFeatureStorage(), apply_migrations=False))
    res = client.get("/api/v1/export/features.xlsx")
    assert res.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(res.content), read_only=True)
    vals = list(wb["Normalized_Features"].iter_rows(values_only=True))
    assert len(vals) == 2
    assert vals[1][4] == "'=evil"
    assert vals[1][8] == 3
    assert [r[4] for r in vals[1:]] == ["'=evil"]


def test_payloads_stored_only_encrypted_are_decrypted_for_export(l1_env, monkeypatch):
    from server.crypto import stored_payload

    _client, pg, conn = l1_env
    monkeypatch.setenv("INSIEDR_STORE_PLAINTEXT_PAYLOADS", "false")
    t1, t2 = "2026-12-03T10:00:00.000+00:00", "2026-12-03T10:00:01.000+00:00"
    entries = [
        {"collector": "usb", "status": "success", "collected_at": t1, "payload": {"n": 1}},
        {"collector": "usb", "status": "success", "collected_at": t2, "payload": {"n": 2}},
        {"collector": "dns", "status": "success", "collected_at": t1, "payload": {"n": 3}},
        {"collector": "file", "status": "success", "collected_at": t1, "payload": {"n": 4}},
        {"collector": "file", "status": "success", "collected_at": t1, "payload": {"n": 5}},
    ]
    _ingest(pg, payload_id="enc-1", tenant=ALPHA, collectors=entries)
    monkeypatch.setattr(stored_payload, "decrypt_stored_envelope",
                        lambda envelope, scheme=None: {"collectors": entries})
    rows = conn.execute("SELECT id, payload_id, collector, collector_collected_at FROM collector_results "
                        "WHERE payload_id = 'enc-1' ORDER BY id").fetchall()
    items = [{"event_id": str(r[0]), "payload_id": r[1], "event_type": r[2], "event_time": r[3]} for r in rows]
    stats = engine.ExportStats()
    engine.attach_payloads(pg, router.PG, ALPHA, items, stats)

    values = [json.loads(it["payload_json"])["n"] if it["payload_json"] else None for it in items]
    assert values == [1, 2, 3, None, None]  # two identical type+time events cannot be told apart, so no guess
    assert stats.payload_sources["decrypted"] == 3 and stats.payload_sources["missing"] == 2


def test_undecryptable_payload_does_not_break_the_export(l1_env, monkeypatch):
    _client, pg, conn = l1_env
    monkeypatch.setenv("INSIEDR_STORE_PLAINTEXT_PAYLOADS", "false")
    _seed(pg, 1, prefix="lost")
    row = conn.execute("SELECT id FROM collector_results WHERE payload_id = 'lost-0'").fetchone()
    items = [{"event_id": str(row[0]), "payload_id": "lost-0", "event_type": "process-watcher",
              "event_time": datetime.now(timezone.utc).isoformat()}]
    engine.attach_payloads(pg, router.PG, ALPHA, items)
    assert items[0]["payload_json"] is None


def test_clickhouse_event_detail_decrypts_when_no_plaintext_is_stored(l1_env, monkeypatch):
    from server.crypto import stored_payload

    _client, pg, _conn = l1_env
    event_id, when = str(UUID(int=9)), "2026-12-03T10:00:00.000+00:00"
    entry = {"id": event_id, "collector": "usb", "status": "success", "collected_at": when, "payload": {"n": 7}}
    monkeypatch.setenv("INSIEDR_STORE_PLAINTEXT_PAYLOADS", "false")
    _ingest(pg, payload_id="enc-2", tenant=ALPHA, collectors=[entry])
    monkeypatch.setattr(stored_payload, "decrypt_stored_envelope",
                        lambda envelope, scheme=None: {"collectors": [entry]})
    ch = SimpleNamespace(
        is_connected=lambda: True, _query=lambda *a, **k: None,
        get_telemetry_event_detail=lambda _id: {
            "event_id": event_id, "payload_id": "enc-2", "collector_name": "usb", "status": "success",
            "timestamp": when, "payload": {}, "tenant_id": ALPHA})
    detail = EventQueryService(RoutedStorage(pg, ch, "auto")).get_event_detail(OP, event_id)
    assert detail["payload"] == {"n": 7}
