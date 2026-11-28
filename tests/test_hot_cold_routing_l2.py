"""Audit Phase L2: hot/cold routing between PostgreSQL and ClickHouse, plus the telemetry_events part of E3.

No ClickHouse server is used here: ClickHouse is a recording fake (``FakeCH``) or a ``Mock`` client, as in the other
ClickHouse tests. PostgreSQL is the SQLite stand-in from the L1 tests.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest

from server.api.cache import api_cache
from server.api.errors import AnalyticsUnavailableError
from server.security.tenant_scope import normalize_tenant_id
from server.services import live_query_cache as lqc
from server.services import telemetry_router as router
from server.services.event_query_service import EventQueryService
from server.services.filter_compiler import EventAggregateRequest, EventSearchRequest
from server.storage.clickhouse_migrations import ENDPOINT_EVENTS_MIGRATIONS, apply_clickhouse_migrations
from server.storage.clickhouse_storage import ClickHouseStorage
from server.storage.migration_runner import split_sql_statements
from server.storage.telemetry_cursor import encode_cursor, peek_cursor_backend
from server.storage.telemetry_projection import project_collector_row
from tests.test_live_cache_l3 import ALPHA_OP, _seed
from tests.test_live_telemetry_l1 import ALPHA, _ingest, l1_env  # noqa: F401  (l1_env is a fixture)

ROOT = Path(__file__).resolve().parents[1]
MIGRATION_003 = ROOT / "server" / "storage" / "clickhouse_migrations" / "003_telemetry_events_time_order.sql"
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
COVERED = router.ReplicationStatus(100, 100, None, False, 0.0)


@pytest.fixture(autouse=True)
def _fresh_state():
    lqc.reset_live_caches()
    router.reset_replication_status_cache()
    api_cache.clear()
    yield
    lqc.reset_live_caches()
    router.reset_replication_status_cache()
    api_cache.clear()


def _plan(start: datetime, end: datetime, **kw) -> dict:
    plan = {"tenant_id": ALPHA, "start_time": start, "end_time": end, "search": "", "search_scope": "metadata"}
    plan.update(kw)
    return plan


def _decide(kind, start, end, *, status=COVERED, ch=True, mode=router.AUTO, cursor=None, **kw):
    return router.decide(kind, _plan(start, end, **kw), mode=mode, ch_available=ch, status=status,
                         now=NOW, window=timedelta(minutes=30), cursor_backend=cursor)


# --------------------------------------------------------------------------------------------- decision table


def test_routing_decision_table():
    behind = router.ReplicationStatus(90, 100, NOW - timedelta(hours=3), False, 120.0)
    rows = [
        # (kind, start, end, extra, expected backend, expected reason)
        ("search", NOW - timedelta(minutes=15), NOW, {}, "postgres", "hot_window"),  # live first page
        ("search", NOW - timedelta(hours=2), NOW - timedelta(minutes=10), {}, "postgres", "hot_window"),  # overlap
        ("search", NOW - timedelta(days=2), NOW - timedelta(hours=1), {}, "clickhouse", "cold_range"),
        ("tail", NOW - timedelta(days=2), NOW - timedelta(hours=1), {}, "postgres", "tail"),
        ("histogram", NOW - timedelta(days=7), NOW, {}, "hybrid", "cold_plus_hot"),  # long live histogram
        ("histogram", NOW - timedelta(days=7), NOW - timedelta(days=1), {}, "clickhouse", "cold_range"),
        ("facets", NOW - timedelta(days=1), NOW, {}, "hybrid", "cold_plus_hot"),
        ("histogram", NOW - timedelta(minutes=15), NOW, {}, "postgres", "short_range"),
        ("search", NOW - timedelta(hours=1), NOW, {"search": "mimikatz", "search_scope": "payload"},
         "clickhouse", "payload_search"),
    ]
    for kind, start, end, extra, backend, reason in rows:
        decision = _decide(kind, start, end, **extra)
        assert (decision.backend, decision.reason) == (backend, reason), (kind, start, end, extra)
    hybrid = _decide("histogram", NOW - timedelta(days=7), NOW)
    assert hybrid.split == NOW - timedelta(minutes=30)

    # ClickHouse down: everything on PostgreSQL.
    for kind in ("search", "histogram", "facets"):
        assert _decide(kind, NOW - timedelta(days=3), NOW - timedelta(days=2), ch=False).reason == "clickhouse_unavailable"

    # Replication behind the range: PostgreSQL with strict limits (fallback=True).
    lagging = _decide("search", NOW - timedelta(days=1), NOW - timedelta(hours=1), status=behind)
    assert (lagging.backend, lagging.reason, lagging.fallback) == ("postgres", "replication_behind", True)
    # ...but a range that ends before the frontier is complete in ClickHouse.
    assert _decide("search", NOW - timedelta(days=2), NOW - timedelta(hours=4), status=behind).backend == "clickhouse"
    assert _decide("histogram", NOW - timedelta(days=7), NOW, status=behind).backend == "postgres"
    payload_lag = _decide("search", NOW - timedelta(hours=1), NOW, status=behind, search="x", search_scope="payload")
    assert payload_lag.backend == "postgres" and payload_lag.fallback
    assert _decide("search", NOW - timedelta(days=2), NOW - timedelta(days=1),
                   status=router.UNKNOWN_STATUS).backend == "postgres"

    # Overrides and cursor pinning.
    assert _decide("search", NOW - timedelta(days=3), NOW - timedelta(days=2), mode="postgres").backend == "postgres"
    assert _decide("search", NOW - timedelta(minutes=5), NOW, mode="clickhouse").backend == "clickhouse"
    assert _decide("search", NOW - timedelta(days=3), NOW - timedelta(days=2), cursor="postgres").reason == "cursor_pinned"
    pinned_ch = _decide("search", NOW - timedelta(minutes=5), NOW, cursor="clickhouse", status=behind)
    assert (pinned_ch.backend, pinned_ch.reason) == ("clickhouse", "cursor_pinned")


def test_hot_window_is_configurable(monkeypatch):
    monkeypatch.setenv("INSIEDR_HOT_WINDOW_MINUTES", "120")
    assert router.hot_window() == timedelta(minutes=120)
    plan = _plan(NOW - timedelta(days=1), NOW - timedelta(hours=1))
    decision = router.decide("search", plan, mode="auto", ch_available=True, status=COVERED, now=NOW)
    assert decision.backend == "postgres"  # the range ends inside the 2 h hot window


def test_replication_status_covers_and_probe(l1_env):
    _client, storage, conn = l1_env
    _seed(storage, n=2)  # two recent payloads: seq 1, 2
    old = (datetime.now(timezone.utc) - timedelta(hours=5)).isoformat()
    # A late upload from an endpoint that was offline: new sequence, event_time 5 hours ago.
    _ingest(storage, payload_id="p-old", tenant=ALPHA, collected_at=old,
            collectors=[{"collector": "process-watcher", "status": "success", "payload": {}}])
    seqs = sorted(r[0] for r in conn.execute("SELECT DISTINCT ingest_seq FROM collector_results"))
    assert len(seqs) == 3
    committed = seqs[-1]
    now = datetime.now(timezone.utc)

    # Nothing replicated yet: unknown, never covers.
    assert not router._probe_status(storage, ALPHA, {"replicated_seq": 0, "committed_seq": committed}).covers(NOW)
    # Fully replicated: no frontier.
    full = router._probe_status(storage, ALPHA, {"replicated_seq": committed, "committed_seq": committed})
    assert full.frontier is None and full.lag_seconds == 0.0 and full.covers(now)
    # Only the second recent payload is pending: the frontier is its (recent) event_time.
    recent = router._probe_status(storage, ALPHA, {"replicated_seq": seqs[0], "committed_seq": seqs[1]})
    assert recent.frontier is not None and not recent.unknown
    assert recent.frontier > now - timedelta(minutes=5)
    assert recent.covers(now - timedelta(hours=1))
    assert not recent.covers(now)
    assert recent.lag_seconds is not None and recent.lag_seconds >= 0
    # The late upload is pending: the frontier moves back 5 hours, so older ranges stop being "covered".
    late = router._probe_status(storage, ALPHA, {"replicated_seq": seqs[1], "committed_seq": committed})
    assert late.frontier < now - timedelta(hours=4)
    assert not late.covers(now - timedelta(hours=1))
    assert late.covers(now - timedelta(hours=6))
    # Too far behind to probe cheaply: unknown, so PostgreSQL keeps serving.
    import os
    os.environ["INSIEDR_CH_ROUTE_MAX_LAG_SEQ"] = "1"
    try:
        far = router._probe_status(storage, ALPHA, {"replicated_seq": 1, "committed_seq": 10_000})
        assert far.unknown and not far.covers(NOW - timedelta(days=30))
    finally:
        del os.environ["INSIEDR_CH_ROUTE_MAX_LAG_SEQ"]


# --------------------------------------------------------------------------------------------- service fixtures


def _is_hist(sql: str) -> bool:
    return " AS t, " in sql


class FakeCH:
    """Records ClickHouse SQL and answers search/histogram/facet/rollup queries."""

    def __init__(self) -> None:
        self.queries: list[tuple[str, dict]] = []
        self.fail = False
        self.search_rows: list[tuple] = []
        self.rollup_valid_from: datetime | None = None
        self.detail_calls: list[str] = []

    def is_connected(self) -> bool:
        return True

    def _query(self, sql, params=None, settings=None, query_id=None):
        self.queries.append((sql, dict(params or {})))
        if self.fail:
            raise RuntimeError("Code: 210. Connection refused (clickhouse:8123)")
        if "telemetry_rollup_state" in sql:
            return SimpleNamespace(result_rows=[(self.rollup_valid_from,)] if self.rollup_valid_from else [])
        if _is_hist(sql):
            return SimpleNamespace(result_rows=[(datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc), 5)])
        if "AS val" in sql:
            return SimpleNamespace(result_rows=[("process-watcher", 7)])
        cols = ["event_id", "payload_id", "timestamp", "ingest_time", "ingest_seq", "agent_id", "hostname",
                "username", "collector_name", "status", "event_action", "severity", "process_name", "file_path",
                "dest_ip", "file_hash", "process_guid", "usb_device_id", "correlation_id", "summary_preview"]
        limit = int((params or {}).get("limit", 101))
        return SimpleNamespace(result_rows=self.search_rows[:limit], column_names=cols)

    def get_telemetry_event_detail(self, event_id):
        self.detail_calls.append(event_id)
        return {"event_id": event_id, "collector_name": "process-watcher", "status": "success",
                "tenant_id": ALPHA, "payload": {}, "hostname": "WIN-A", "timestamp": NOW.isoformat()}


class RoutedStorage:
    """HybridStorage-shaped wrapper: PostgreSQL (SQLite) + a fake ClickHouse + a read mode."""

    def __init__(self, pg, ch, mode="auto"):
        self.pg = pg
        self.ch = ch
        self.telemetry_read_backend = mode

    def get_telemetry_event_detail(self, event_id):
        return None


def _ch_row(i: int, when: datetime) -> tuple:
    return (UUID(int=1000 + i), f"p{i}", when, when, 5, "ep-a", "WIN-A", "alice", "process-watcher", "success",
            "observe", 10, "cmd.exe", "", "", "", "", "", "", "Process: cmd.exe")


@pytest.fixture
def routed(l1_env, monkeypatch):
    _client, pg, conn = l1_env
    ch = FakeCH()
    storage = RoutedStorage(pg, ch)
    state = {"status": COVERED}
    monkeypatch.setattr(router, "replication_status", lambda s, t, w: state["status"])
    return storage, ch, pg, state


def _cold_req(**kw) -> EventSearchRequest:
    end = datetime.now(timezone.utc) - timedelta(hours=2)
    return EventSearchRequest(time_range={"start": end - timedelta(days=1), "end": end}, **kw)


def _ch_search_sql(ch: FakeCH) -> list[str]:
    return [q for q, _ in ch.queries if "FROM telemetry_events" in q and not _is_hist(q) and " AS val" not in q]


# --------------------------------------------------------------------------------------------- service routing


def test_cold_search_goes_to_clickhouse_with_projection_friendly_sql(routed):
    storage, ch, _pg, _state = routed
    when = datetime.now(timezone.utc) - timedelta(hours=3)
    ch.search_rows = [_ch_row(i, when - timedelta(seconds=i)) for i in range(3)]
    res = EventQueryService(storage).search_events(ALPHA_OP, _cold_req(limit=2))
    assert res["meta"]["backend"] == "clickhouse"
    assert res["meta"]["route_reason"] == "cold_range"
    assert res["meta"]["replication_lag_seconds"] == 0.0
    sql = _ch_search_sql(ch)[0]
    assert "event_time >= %(start)s" in sql and "timestamp >= %(start)s" in sql
    assert "ORDER BY event_time DESC, event_id DESC" in sql
    assert peek_cursor_backend(res["pagination"]["next_cursor"]) == "clickhouse"
    assert [i["event_id"] for i in res["items"]] == [str(UUID(int=1000)), str(UUID(int=1001))]


def test_live_and_hot_searches_stay_on_postgres(routed):
    storage, ch, pg, _state = routed
    _seed(pg, n=3)
    end = datetime.now(timezone.utc)
    res = EventQueryService(storage).search_events(
        ALPHA_OP, EventSearchRequest(time_range={"start": end - timedelta(minutes=15), "end": end}))
    assert res["meta"]["backend"] == "postgres" and res["meta"]["route_reason"] == "hot_window"
    assert len(res["items"]) == 3
    assert _ch_search_sql(ch) == []
    tail = EventQueryService(storage).tail_events(ALPHA_OP, EventSearchRequest(), after_seq=0)
    assert tail["meta"]["backend"] == "postgres" and len(tail["items"]) == 3


def test_replication_lag_routes_cold_search_to_postgres_with_strict_limit(routed):
    storage, ch, pg, state = routed
    state["status"] = router.ReplicationStatus(1, 9, datetime.now(timezone.utc) - timedelta(days=3), False, 42.0)
    res = EventQueryService(storage).search_events(ALPHA_OP, _cold_req(limit=250))
    assert res["meta"]["backend"] == "postgres"
    assert res["meta"]["route_reason"] == "replication_behind" and res["meta"]["fallback"] is True
    assert res["meta"]["replication_lag_seconds"] == 42.0
    assert _ch_search_sql(ch) == []


def test_fallback_to_postgres_when_clickhouse_raises(routed, monkeypatch):
    storage, ch, pg, _state = routed
    ch.fail = True
    limits: list[int] = []
    original = EventQueryService._search_postgres

    def spy(self, plan, *a, **k):
        limits.append(plan["limit"])
        return original(self, plan, *a, **k)

    monkeypatch.setattr(EventQueryService, "_search_postgres", spy)
    res = EventQueryService(storage).search_events(ALPHA_OP, _cold_req(limit=250))
    assert res["meta"]["backend"] == "postgres"
    assert res["meta"]["route_reason"] == "clickhouse_error" and res["meta"]["fallback"] is True
    assert limits == [100]  # INSIEDR_PG_FALLBACK_MAX_LIMIT

    # Histogram and facets fall back too.
    end = datetime.now(timezone.utc) - timedelta(days=1)
    agg = EventAggregateRequest(time_range={"start": end - timedelta(days=2), "end": end})
    hist = EventQueryService(storage).get_histogram(ALPHA_OP, agg)
    assert hist["meta"]["backend"] == "postgres" and hist["meta"]["route_reason"] == "clickhouse_error"
    facets = EventQueryService(storage).get_facets(ALPHA_OP, agg)
    assert facets["meta"]["backend"] == "postgres"


def test_forced_clickhouse_mode_does_not_fall_back(routed):
    storage, ch, _pg, _state = routed
    storage.telemetry_read_backend = "clickhouse"
    ch.fail = True
    with pytest.raises(AnalyticsUnavailableError):
        EventQueryService(storage).search_events(ALPHA_OP, _cold_req())


def test_cursor_pins_pagination_to_first_page_backend(routed):
    storage, ch, pg, state = routed
    when = datetime.now(timezone.utc) - timedelta(hours=3)
    ch.search_rows = [_ch_row(i, when - timedelta(seconds=i)) for i in range(5)]
    req = _cold_req(limit=2)
    service = EventQueryService(storage)
    first = service.search_events(ALPHA_OP, req)
    cursor = first["pagination"]["next_cursor"]

    # Replication now looks behind: the page-2 request still continues on ClickHouse (pinned).
    state["status"] = router.ReplicationStatus(1, 9, None, True, None)
    second = service.search_events(ALPHA_OP, req.model_copy(update={"cursor": cursor}))
    assert second["meta"]["backend"] == "clickhouse" and second["meta"]["route_reason"] == "cursor_pinned"
    assert "(event_time, event_id) <" in _ch_search_sql(ch)[-1]

    # A ClickHouse cursor cannot continue on PostgreSQL when ClickHouse fails: the error surfaces.
    ch.fail = True
    with pytest.raises(AnalyticsUnavailableError):
        service.search_events(ALPHA_OP, req.model_copy(update={"cursor": cursor, "limit": 3}))

    # A PostgreSQL cursor stays on PostgreSQL even for a range ClickHouse could serve.
    ch.fail = False
    state["status"] = COVERED
    for i in range(4):
        _ingest(pg, payload_id=f"cold-{i}", tenant=ALPHA, collected_at=(when - timedelta(minutes=i)).isoformat(),
                collectors=[{"collector": "process-watcher", "status": "success", "payload": {}}])
    storage.telemetry_read_backend = "postgres"  # e.g. the first page was served before switching to auto
    pg_first = EventQueryService(storage).search_events(ALPHA_OP, req)
    storage.telemetry_read_backend = "auto"
    pg_cursor = pg_first["pagination"]["next_cursor"]
    assert peek_cursor_backend(pg_cursor) == "postgres"
    n_ch = len(_ch_search_sql(ch))
    pg_second = EventQueryService(storage).search_events(ALPHA_OP, req.model_copy(update={"cursor": pg_cursor}))
    assert pg_second["meta"]["backend"] == "postgres" and pg_second["meta"]["route_reason"] == "cursor_pinned"
    assert len(_ch_search_sql(ch)) == n_ch
    assert {i["event_id"] for i in pg_first["items"]}.isdisjoint({i["event_id"] for i in pg_second["items"]})


def test_cache_keys_include_routed_backend(routed):
    storage, ch, pg, state = routed
    service = EventQueryService(storage)
    plan = {"tenant_id": ALPHA, "search": "", "workload": "x"}
    assert service._cache_key("search", ALPHA_OP, plan, 5, "postgres") != service._cache_key(
        "search", ALPHA_OP, plan, 5, "clickhouse")
    assert service._live_key("search", ALPHA_OP, plan, backend="postgres", window=900) != service._live_key(
        "search", ALPHA_OP, plan, backend="clickhouse", window=900)
    assert service._live_key("histogram", ALPHA_OP, plan, backend="hybrid", window=900) != service._live_key(
        "histogram", ALPHA_OP, plan, backend="postgres", window=900)

    # Behaviour: a PostgreSQL answer for a cold range is not reused once the same request routes to ClickHouse.
    when = datetime.now(timezone.utc) - timedelta(hours=3)
    ch.search_rows = [_ch_row(0, when)]
    req = _cold_req()
    state["status"] = router.ReplicationStatus(1, 9, None, True, None)
    assert service.search_events(ALPHA_OP, req)["meta"]["backend"] == "postgres"
    state["status"] = COVERED
    res = service.search_events(ALPHA_OP, req)
    assert res["meta"]["backend"] == "clickhouse" and len(_ch_search_sql(ch)) == 1

    # Live aggregates: a hybrid entry and a PostgreSQL entry are separate.
    end = datetime.now(timezone.utc)
    agg = EventAggregateRequest(time_range={"start": end - timedelta(days=2), "end": end})
    assert service.get_histogram(ALPHA_OP, agg)["meta"]["backend"] == "hybrid"
    state["status"] = router.ReplicationStatus(1, 9, None, True, None)
    assert service.get_histogram(ALPHA_OP, agg)["meta"]["backend"] == "postgres"


def test_hybrid_histogram_adds_clickhouse_cold_and_postgres_hot(routed):
    storage, ch, pg, _state = routed
    _seed(pg, n=3)  # recent rows, inside the hot window
    ch.rollup_valid_from = datetime.now(timezone.utc) - timedelta(days=30)
    end = datetime.now(timezone.utc)
    res = EventQueryService(storage).get_histogram(
        ALPHA_OP, EventAggregateRequest(time_range={"start": end - timedelta(days=3), "end": end}))
    assert res["meta"]["backend"] == "hybrid" and res["interval"] == "2h"
    assert res["total_events"] == 5 + 3  # 5 from the fake ClickHouse bucket, 3 from PostgreSQL
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:00:00Z", b["timestamp"]) for b in res["buckets"])
    hist_sql = [q for q, _ in ch.queries if _is_hist(q)][0]
    assert "FROM telemetry_events_hourly" in hist_sql and "UNION ALL" in hist_sql  # rollup + raw edge hours
    params = [p for q, p in ch.queries if _is_hist(q)][0]
    assert params["end"] <= end - timedelta(minutes=29)  # ClickHouse only counts up to the hot window


def test_histogram_skips_rollup_before_valid_from(routed):
    storage, ch, _pg, _state = routed
    ch.rollup_valid_from = None  # migration not applied / state missing
    end = datetime.now(timezone.utc) - timedelta(days=1)
    EventQueryService(storage).get_histogram(
        ALPHA_OP, EventAggregateRequest(time_range={"start": end - timedelta(days=3), "end": end}))
    hist_sql = [q for q, _ in ch.queries if _is_hist(q)][0]
    assert "telemetry_events_hourly" not in hist_sql and "event_time >= %(start)s" in hist_sql


def test_hybrid_facets_merge_counts(routed):
    storage, ch, pg, _state = routed
    _seed(pg, n=2)
    end = datetime.now(timezone.utc)
    res = EventQueryService(storage).get_facets(
        ALPHA_OP, EventAggregateRequest(time_range={"start": end - timedelta(days=1), "end": end}))
    assert res["meta"]["backend"] == "hybrid" and res["meta"]["approximate"] is False
    assert res["event_types"] == [{"value": "process-watcher", "count": 7 + 2}]


def test_event_detail_routes_by_id_shape(routed):
    storage, ch, _pg, _state = routed
    eid = str(uuid4())
    detail = EventQueryService(storage).get_event_detail(ALPHA_OP, eid)
    assert ch.detail_calls == [eid] and detail["event_id"] == eid


def test_hybrid_storage_accepts_auto():
    from server.storage.hybrid_storage import HybridStorage

    storage = HybridStorage(postgres_storage=Mock(), clickhouse_storage=None, telemetry_read_backend="auto")
    assert router.read_mode(storage) == "auto"
    with pytest.raises(ValueError):
        HybridStorage(postgres_storage=Mock(), clickhouse_storage=None, telemetry_read_backend="nope")


def test_peek_cursor_backend_rejects_forgery():
    good = encode_cursor("clickhouse", "k", NOW.isoformat(), UUID(int=1), snapshot_seq=1, tenant_id=ALPHA)
    assert peek_cursor_backend(good) == "clickhouse"
    head, body, _sig = good.split(".")
    assert peek_cursor_backend(f"{head}.{body}.{'0' * 24}") is None
    assert peek_cursor_backend("garbage") is None


# --------------------------------------------------------------------------------------------- replication path


def _replicated_telemetry_rows(client: Mock) -> list[dict]:
    rows = []
    for call in client.insert.call_args_list:
        if call.kwargs["table"] == "telemetry_events":
            cols = call.kwargs["column_names"]
            rows.extend(dict(zip(cols, r)) for r in call.kwargs["data"])
    return rows


def test_replication_time_projection_fills_clickhouse_columns():
    client = Mock()
    storage = ClickHouseStorage(client=client)
    storage.batcher.stop()
    created = datetime(2026, 11, 28, 9, 0, tzinfo=timezone.utc)
    payload = {"process_name": "powershell.exe", "pid": 77, "file_path": "C:\\x.ps1", "sha256": "ab" * 32}
    record = {
        "outbox_id": 1, "target_table": "raw_payloads", "attempts": 1, "created_at": created,
        "record_json": {
            "envelope": {}, "_tenant_id": ALPHA, "_ingest_seq": 42,
            "payload": {"payload_id": "p-ch-1", "agent_id": "ep-a", "username": "alice",
                        "collected_at": "2026-11-28T08:59:00+00:00",
                        "collectors": [{"collector": "process-watcher", "status": "warning",
                                        "collected_at": "2026-11-28T08:58:30+00:00", "payload": payload}]},
        },
    }
    storage.replicate_outbox_batch([record])
    (row,) = _replicated_telemetry_rows(client)
    expected = project_collector_row("process-watcher", "warning", payload,
                                     collector_collected_at="2026-11-28T08:58:30+00:00",
                                     payload_collected_at="2026-11-28T08:59:00+00:00",
                                     received_at=created, username="alice", payload_id="p-ch-1",
                                     ingested_at=created)
    assert row["event_time"] == row["timestamp"] == datetime(2026, 11, 28, 8, 58, 30, tzinfo=timezone.utc)
    assert row["ingested_at"] == created
    for col in ("username", "severity", "event_action", "process_name", "summary_preview"):
        assert row[col] == expected[col], col
    for col in ("file_path", "dest_ip", "file_hash", "process_guid", "usb_device_id"):
        assert row[col] == (expected[col] or ""), col
    assert row["process_name"] == "powershell.exe" and row["severity"] == expected["severity"]
    assert row["tenant_id"] == normalize_tenant_id(ALPHA) and row["ingest_seq"] == 42


def test_batch_and_legacy_payloads_reach_telemetry_events_through_outbox(l1_env, monkeypatch):
    """PostgreSQL write path → clickhouse_outbox row → ClickHouseStorage.replicate_outbox_batch → telemetry_events."""
    _client, pg, conn = l1_env
    from server.api import ingestion
    from server.ingestion.models import TelemetryBatch, TelemetryEvent, batch_to_internal_payload

    monkeypatch.setattr("server.risk.dispatch.schedule_risk_evaluation", lambda *a, **k: None)
    # Legacy single-payload path.
    _ingest(pg, payload_id="legacy-1", tenant=ALPHA,
            collectors=[{"collector": "process-watcher", "status": "success", "payload": {"process_name": "a.exe"}}])
    # Batch path (POST /ingest/batch → persist_batch → store_raw_payload), with the real batch adapter.
    batch_id = uuid4()
    batch = TelemetryBatch(
        schema_version=1, batch_id=batch_id, endpoint_id="ep-tenant-alpha", agent_epoch="epoch-1",
        hostname="WIN-A", username="bob", sequence_start=1, sequence_end=1, event_count=1, priority="normal",
        events=[TelemetryEvent(event_id=uuid4(), sequence=1, event_time=datetime.now(timezone.utc),
                               event_type="network", event_action="connect", priority="normal",
                               user_name="bob", payload={"dest_ip": "10.0.0.9", "dest_port": 443})],
    )
    internal = batch_to_internal_payload(batch)
    internal.update(tenant_id=ALPHA, agent_epoch="epoch-1", sequence_start=1, sequence_end=1)
    assert ingestion.persist_batch(pg, {"scheme": "aes-256-gcm", "key_id": "k1", "ciphertext": "b1"}, internal)

    rows = conn.execute(
        "SELECT target_table, record_json, created_at, tenant_id, ingest_seq FROM clickhouse_outbox ORDER BY id"
    ).fetchall()
    assert len(rows) == 2
    records = [
        {"outbox_id": i, "target_table": t, "record_json": json.loads(j), "attempts": 1,
         "created_at": datetime.now(timezone.utc)}
        for i, (t, j, _c, _tid, _seq) in enumerate(rows, 1)
    ]
    client = Mock()
    ch = ClickHouseStorage(client=client)
    ch.batcher.stop()
    ch.replicate_outbox_batch(records)
    tel = {r["payload_id"]: r for r in _replicated_telemetry_rows(client)}
    assert set(tel) == {"legacy-1", internal["payload_id"]}
    batch_row = tel[internal["payload_id"]]
    assert tel["legacy-1"]["process_name"] == "a.exe" and batch_row["dest_ip"] == "10.0.0.9"
    seqs = {r[4] for r in rows}
    assert {tel["legacy-1"]["ingest_seq"], batch_row["ingest_seq"]} == seqs and 0 not in seqs
    assert all(r["tenant_id"] == normalize_tenant_id(ALPHA) and r["event_time"] == r["timestamp"]
               for r in tel.values())


# --------------------------------------------------------------------------------------------- migration SQL


def _statements(path: Path) -> list[str]:
    text = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines()
                     if not line.lstrip().startswith("--"))
    return [s.strip() for s in split_sql_statements(text) if s.strip()]


def test_migration_003_sql_is_well_formed():
    stmts = _statements(MIGRATION_003)
    assert stmts, "migration is empty"
    for stmt in stmts:
        assert stmt.count("(") == stmt.count(")"), stmt
        assert re.match(r"^(ALTER TABLE|CREATE TABLE IF NOT EXISTS|CREATE MATERIALIZED VIEW IF NOT EXISTS|INSERT INTO)",
                        stmt), stmt
        if "ADD COLUMN" in stmt or "ADD PROJECTION" in stmt:
            assert "IF NOT EXISTS" in stmt, stmt
        assert "MATERIALIZE PROJECTION" not in stmt  # never a startup rewrite on the HDD
        assert "DROP " not in stmt.upper()
    joined = "\n".join(stmts)
    proj = next(s for s in stmts if "ADD PROJECTION" in s)
    assert "ORDER BY (tenant_id, event_time, event_id)" in proj
    assert "raw_payload_json" not in proj  # the projection skips the payload body
    for col in ("event_time", "ingested_at", "ingest_seq", "tenant_id", "username", "severity", "event_action",
                "process_name", "summary_preview", "file_path", "dest_ip", "file_hash", "process_guid",
                "usb_device_id", "timestamp"):
        assert re.search(rf"\b{col}\b", proj), col
    assert "event_time DateTime64(3, 'UTC') DEFAULT timestamp CODEC(Delta(8), ZSTD(1))" in joined
    assert "ttl_only_drop_parts = 1" in joined
    mv = next(s for s in stmts if "MATERIALIZED VIEW" in s)
    assert "FROM telemetry_events" in mv and "toStartOfHour(event_time)" in mv
    rollup = next(s for s in stmts if "CREATE TABLE IF NOT EXISTS telemetry_events_hourly" in s)
    assert "SummingMergeTree" in rollup and "PARTITION BY toYYYYMM(hour)" in rollup


def test_telemetry_events_low_cardinality_columns_in_base_schema():
    schema = (ROOT / "server" / "storage" / "clickhouse_schema.sql").read_text(encoding="utf-8")
    block = schema[schema.index("CREATE TABLE IF NOT EXISTS telemetry_events"):]
    block = block[: block.index(") ENGINE")]
    for col in ("hostname", "username", "collector_name", "status", "event_action"):
        assert re.search(rf"\b{col}\s+LowCardinality\(String\)", block), col
    assert "PARTITION BY toYYYYMM(timestamp)" in schema[schema.index("CREATE TABLE IF NOT EXISTS telemetry_events"):]


def test_ensure_schema_runs_telemetry_migration_without_endpoint_events(monkeypatch):
    monkeypatch.delenv("INSIEDR_CH_ENDPOINT_EVENTS_ENABLED", raising=False)
    client = Mock()
    client.query.return_value = SimpleNamespace(result_rows=[])
    storage = ClickHouseStorage(client=client)
    try:
        storage.ensure_schema()
    finally:
        storage.batcher.stop()
    commands = [c.args[0] for c in client.command.call_args_list]
    assert any("ADD PROJECTION IF NOT EXISTS p_tenant_time" in c for c in commands)
    assert any("CREATE MATERIALIZED VIEW IF NOT EXISTS mv_telemetry_events_hourly" in c for c in commands)
    assert not any("CREATE TABLE IF NOT EXISTS endpoint_events" in c for c in commands)
    recorded = [c.kwargs["data"][0][0] for c in client.insert.call_args_list
                if c.kwargs.get("table") == "ch_schema_migrations"]
    assert recorded == ["003_telemetry_events_time_order.sql", "004_retention_policy_ttl.sql"]
    assert not set(recorded) & ENDPOINT_EVENTS_MIGRATIONS


def test_migration_runner_is_idempotent_for_003():
    applied: list[str] = []

    class FakeClient:
        def command(self, sql, settings=None):
            pass

        def query(self, sql, parameters=None, settings=None):
            return SimpleNamespace(result_rows=[[n] for n in applied])

        def insert(self, *, table, data, column_names):
            applied.append(data[0][0])

    client = FakeClient()
    assert apply_clickhouse_migrations(client, skip=ENDPOINT_EVENTS_MIGRATIONS) == [
        MIGRATION_003.name, "004_retention_policy_ttl.sql"]
    assert apply_clickhouse_migrations(client, skip=ENDPOINT_EVENTS_MIGRATIONS) == []
