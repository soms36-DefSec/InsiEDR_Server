"""Audit Phase L3: single-flight live caches, in-memory watermarks, throttled histogram/facets and their metrics."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from server.api.deps import OperatorPrincipal
from server.monitoring.ingestion_metrics import ingestion_metrics
from server.services import live_query_cache as lqc
from server.services.event_query_service import EventQueryService
from server.services.filter_compiler import EventAggregateRequest, EventSearchRequest
from server.services.notification_service import notification_service
from tests.test_live_telemetry_l1 import (  # noqa: F401  (l1_env is a fixture)
    ALPHA,
    BETA,
    H_ALPHA,
    _capture_sql,
    _ingest,
    l1_env,
)

ALPHA_OP = OperatorPrincipal(actor="analyst-alpha", roles={"soc_analyst"}, tenant_id=ALPHA)
BETA_OP = OperatorPrincipal(actor="analyst-beta", roles={"soc_analyst"}, tenant_id=BETA)


@pytest.fixture(autouse=True)
def _fresh_live_caches():
    lqc.reset_live_caches()
    yield
    lqc.reset_live_caches()


def _live_req(minutes: int = 15, **kw) -> EventSearchRequest:
    """What the dashboard sends in live mode: an absolute range ending at "now" (millisecond precision)."""
    end = datetime.now(timezone.utc)
    return EventSearchRequest(time_range={"start": end - timedelta(minutes=minutes), "end": end}, **kw)


def _seed(storage, tenant: str = ALPHA, n: int = 3, prefix: str = "p") -> None:
    for i in range(n):
        _ingest(storage, payload_id=f"{prefix}-{tenant}-{i}", tenant=tenant,
                collectors=[{"collector": "process-watcher", "status": "success",
                             "payload": {"process_name": f"{prefix}{i}.exe"}}])


def _count_search_queries(monkeypatch, delay: float = 0.0) -> list[int]:
    calls: list[int] = []
    original = EventQueryService._search_postgres

    def counting(self, *args, **kwargs):
        calls.append(1)
        if delay:
            time.sleep(delay)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(EventQueryService, "_search_postgres", counting)
    return calls


def test_concurrent_identical_live_searches_run_one_query(l1_env, monkeypatch):
    _client, storage, _ = l1_env
    _seed(storage)
    calls = _count_search_queries(monkeypatch, delay=0.3)
    service = EventQueryService(storage)
    n = 10
    barrier = threading.Barrier(n)
    results: list[dict] = [None] * n  # type: ignore[list-item]
    errors: list[BaseException] = []

    def worker(i: int) -> None:
        try:
            req = _live_req()  # each "dashboard" computes its own range, milliseconds apart
            barrier.wait()
            results[i] = service.search_events(ALPHA_OP, req)
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert not errors
    assert len(calls) == 1
    first_ids = [i["event_id"] for i in results[0]["items"]]
    assert len(first_ids) == 3
    assert all([i["event_id"] for i in r["items"]] == first_ids for r in results)
    statuses = sorted(r["meta"]["cache"] for r in results)
    assert statuses.count("miss") == 1 and set(statuses) <= {"miss", "coalesced", "hit"}
    assert lqc.live_search_cache.counts["miss"] == 1
    assert lqc.live_search_cache.counts["coalesced"] + lqc.live_search_cache.counts["hit"] == n - 1


def test_live_cache_expires_after_ttl(l1_env, monkeypatch):
    _client, storage, _ = l1_env
    _seed(storage)
    calls = _count_search_queries(monkeypatch)
    monkeypatch.setattr(lqc.live_search_cache, "ttl", 0.2)
    service = EventQueryService(storage)
    service.search_events(ALPHA_OP, _live_req())
    assert service.search_events(ALPHA_OP, _live_req())["meta"]["cache"] == "hit"
    assert len(calls) == 1
    time.sleep(0.3)
    assert service.search_events(ALPHA_OP, _live_req())["meta"]["cache"] == "miss"
    assert len(calls) == 2


def test_announcement_makes_cached_live_page_stale(l1_env, monkeypatch):
    """A dashboard reacting to telemetry.available must see the announced rows, not the page from before."""
    _client, storage, _ = l1_env
    _seed(storage, n=2)
    calls = _count_search_queries(monkeypatch)
    service = EventQueryService(storage)
    before = service.search_events(ALPHA_OP, _live_req())
    _seed(storage, n=1, prefix="late")
    # Not announced yet: the shared page from a moment ago is still served (and never shows unannounced rows).
    assert service.search_events(ALPHA_OP, _live_req())["meta"]["cache"] == "hit"
    notification_service.notify_telemetry_committed(tenant_id=ALPHA, committed_events=1, immediate=True)
    after = service.search_events(ALPHA_OP, _live_req())
    assert after["meta"]["cache"] == "miss" and len(calls) == 2
    assert len(after["items"]) == len(before["items"]) + 1
    assert after["meta"]["snapshot_seq"] > before["meta"]["snapshot_seq"]
    assert max(i["ingest_seq"] for i in after["items"]) <= after["meta"]["snapshot_seq"]


def test_tenants_and_filters_never_share_entries(l1_env, monkeypatch):
    _client, storage, _ = l1_env
    _seed(storage, ALPHA, n=2)
    _seed(storage, BETA, n=1)
    calls = _count_search_queries(monkeypatch)
    service = EventQueryService(storage)
    alpha = service.search_events(ALPHA_OP, _live_req())
    beta = service.search_events(BETA_OP, _live_req())
    assert len(calls) == 2
    assert {i["payload_id"] for i in alpha["items"]} == {"p-tenant-alpha-0", "p-tenant-alpha-1"}
    assert {i["payload_id"] for i in beta["items"]} == {"p-tenant-beta-0"}

    filtered = service.search_events(ALPHA_OP, _live_req(filters={"process_name": "p1.exe"}))
    assert len(calls) == 3 and [i["process_name"] for i in filtered["items"]] == ["p1.exe"]
    other_window = service.search_events(ALPHA_OP, _live_req(minutes=60))
    assert len(calls) == 4 and other_window["meta"]["cache"] == "miss"
    other_limit = service.search_events(ALPHA_OP, _live_req(limit=1))
    assert len(calls) == 5 and len(other_limit["items"]) == 1

    keys = list(lqc.live_search_cache._entries)
    assert sum(ALPHA in k for k in keys) == 4 and sum(BETA in k for k in keys) == 1


def test_shared_page_cursor_is_bound_to_each_requester(l1_env):
    """Pages are shared, but next_cursor must validate against the requester's own time range."""
    _client, storage, _ = l1_env
    _seed(storage, n=3)
    service = EventQueryService(storage)
    req_a = _live_req(limit=1)
    time.sleep(0.01)
    req_b = _live_req(limit=1)
    page_a = service.search_events(ALPHA_OP, req_a)
    page_b = service.search_events(ALPHA_OP, req_b)
    assert page_b["meta"]["cache"] == "hit"
    assert page_a["pagination"]["next_cursor"] != page_b["pagination"]["next_cursor"]
    nxt = service.search_events(
        ALPHA_OP,
        EventSearchRequest(time_range=req_b.time_range.model_dump(), limit=1,
                           cursor=page_b["pagination"]["next_cursor"],
                           snapshot=page_b["pagination"]["snapshot"]),
    )
    assert nxt["items"] and nxt["items"][0]["event_id"] != page_b["items"][0]["event_id"]


def test_paginated_and_historical_requests_bypass_live_cache(l1_env):
    _client, storage, _ = l1_env
    _seed(storage, n=2)
    service = EventQueryService(storage)
    end = datetime.now(timezone.utc) - timedelta(minutes=5)
    service.search_events(ALPHA_OP, EventSearchRequest(time_range={"start": end - timedelta(hours=1), "end": end}))
    assert len(lqc.live_search_cache) == 0
    assert lqc.live_search_cache.counts["miss"] == 0


def test_tail_cache_keys_on_after_seq(l1_env, monkeypatch):
    client, storage, _ = l1_env
    _seed(storage, n=4)
    calls: list[int] = []
    original = EventQueryService._tail_uncached

    def counting(self, *a, **k):
        calls.append(1)
        return original(self, *a, **k)

    monkeypatch.setattr(EventQueryService, "_tail_uncached", counting)
    first = client.get("/api/v1/events/tail", params={"after_seq": 0}, headers=H_ALPHA).json()
    again = client.get("/api/v1/events/tail", params={"after_seq": 0}, headers=H_ALPHA).json()
    assert len(calls) == 1 and again["meta"]["cache"] == "hit"
    assert again["items"] == first["items"] and again["last_seq"] == first["last_seq"]
    seqs = [i["ingest_seq"] for i in first["items"]]
    later = client.get("/api/v1/events/tail", params={"after_seq": seqs[1]}, headers=H_ALPHA).json()
    assert len(calls) == 2 and [i["ingest_seq"] for i in later["items"]] == seqs[2:]
    other_limit = client.get("/api/v1/events/tail", params={"after_seq": 0, "limit": 1}, headers=H_ALPHA).json()
    assert len(calls) == 3 and len(other_limit["items"]) == 1
    # last_seq semantics are unchanged: it never passes the committed watermark.
    assert first["last_seq"] <= first["watermark"]


def test_concurrent_identical_tails_run_one_query(l1_env, monkeypatch):
    _client, storage, _ = l1_env
    _seed(storage, n=2)
    calls: list[int] = []
    original = EventQueryService._tail_uncached

    def slow(self, *a, **k):
        calls.append(1)
        time.sleep(0.3)
        return original(self, *a, **k)

    monkeypatch.setattr(EventQueryService, "_tail_uncached", slow)
    service = EventQueryService(storage)
    n = 8
    barrier = threading.Barrier(n)
    out: list[dict] = []

    def worker() -> None:
        barrier.wait()
        out.append(service.tail_events(ALPHA_OP, EventSearchRequest(), after_seq=0))

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(calls) == 1 and len(out) == n
    assert all(o["last_seq"] == out[0]["last_seq"] for o in out)


def test_watermark_reads_do_not_hit_database_when_warm(l1_env):
    _client, storage, _ = l1_env
    _seed(storage, n=2)
    service = EventQueryService(storage)
    service.search_events(ALPHA_OP, _live_req())  # cold: one database read warms the tenant
    assert lqc.live_watermarks.counts["database"] == 1
    seen = _capture_sql(storage)
    lqc.live_search_cache.clear()
    service.search_events(ALPHA_OP, _live_req())
    service.tail_events(ALPHA_OP, EventSearchRequest(), after_seq=0)
    service.get_histogram(ALPHA_OP, EventAggregateRequest())
    assert not [s for s in seen if "soc_ingest_watermarks" in s or "MAX(ingest_seq)" in s]
    assert lqc.live_watermarks.counts["database"] == 1
    assert lqc.live_watermarks.counts["memory"] >= 2


def test_watermark_merges_in_process_commits_and_background_refresh(l1_env):
    _client, storage, _ = l1_env
    _seed(storage, n=1)
    first = lqc.live_watermarks.read(storage, ALPHA)
    _seed(storage, n=1, prefix="next")  # this process commits: the tracker advances, no refresh needed
    second = lqc.live_watermarks.read(storage, ALPHA)
    assert second["committed_seq"] > first["committed_seq"]
    assert lqc.live_watermarks.counts["database"] == 1
    assert lqc.live_watermarks.refresh_once() == 1
    assert lqc.live_watermarks.counts["refresh"] == 1


def test_watermark_cold_or_stale_falls_back_to_database(l1_env, monkeypatch):
    _client, storage, _ = l1_env
    _seed(storage, n=1)
    monkeypatch.setattr(lqc.live_watermarks, "max_age", 0.05)
    lqc.live_watermarks.read(storage, ALPHA)
    time.sleep(0.1)
    wm = lqc.live_watermarks.read(storage, ALPHA)
    assert lqc.live_watermarks.counts["database"] == 2
    assert wm["committed_seq"] >= 1 and wm["watermark"] == f"commit-{wm['ingest_seq']}"


def test_refresher_thread_starts_and_stops():
    cache = lqc.LiveWatermarkCache(refresh_seconds=0.5)
    cache.start()
    assert cache._thread is not None and cache._thread.is_alive()
    cache.stop()
    assert cache._thread is None


def test_histogram_and_facets_are_throttled_in_live_mode(l1_env, monkeypatch):
    _client, storage, _ = l1_env
    _seed(storage, n=2)
    hist_calls: list[int] = []
    facet_calls: list[int] = []
    orig_h = EventQueryService._histogram_postgres
    orig_f = EventQueryService._facets_postgres
    monkeypatch.setattr(EventQueryService, "_histogram_postgres",
                        lambda self, *a, **k: (hist_calls.append(1), orig_h(self, *a, **k))[1])
    monkeypatch.setattr(EventQueryService, "_facets_postgres",
                        lambda self, *a, **k: (facet_calls.append(1), orig_f(self, *a, **k))[1])
    service = EventQueryService(storage)

    def agg() -> EventAggregateRequest:
        end = datetime.now(timezone.utc)
        return EventAggregateRequest(time_range={"start": end - timedelta(minutes=15), "end": end})

    first = service.get_histogram(ALPHA_OP, agg())
    for _ in range(3):
        _seed(storage, n=1, prefix=f"x{_}")
        notification_service.notify_telemetry_committed(tenant_id=ALPHA, committed_events=1, immediate=True)
        assert service.get_histogram(ALPHA_OP, agg()) == first  # announcements do not bust the 15 s window
        service.get_facets(ALPHA_OP, agg())
    assert len(hist_calls) == 1 and len(facet_calls) == 1
    assert lqc.live_aggregate_cache.ttl == lqc.LIVE_AGGREGATE_CACHE_SECONDS == 15.0

    monkeypatch.setattr(lqc.live_aggregate_cache, "ttl", 0.1)
    lqc.live_aggregate_cache.clear()
    service.get_histogram(ALPHA_OP, agg())
    time.sleep(0.15)
    service.get_histogram(ALPHA_OP, agg())
    assert len(hist_calls) == 3  # re-queried once the window expired
    # Different tenants keep separate aggregate entries.
    service.get_histogram(BETA_OP, agg())
    assert len(hist_calls) == 4


def test_memory_stays_bounded():
    cache = lqc.SingleFlightCache("t", ttl=60.0, max_entries=16)
    for i in range(1000):
        cache.get_or_compute(f"k{i}", lambda i=i: {"v": i})
    assert len(cache) == 16
    assert cache.counts["evicted"] == 1000 - 16
    assert cache.get_or_compute("k999", lambda: {"v": -1})[1] == "hit"  # most recent kept (LRU)
    assert cache.get_or_compute("k0", lambda: {"v": -1})[0] == {"v": -1}  # oldest evicted
    assert not cache._flights

    expiring = lqc.SingleFlightCache("e", ttl=0.05, max_entries=16)
    for i in range(10):
        expiring.get_or_compute(f"a{i}", lambda: 1)
    time.sleep(0.1)
    expiring.get_or_compute("fresh", lambda: 1)
    assert len(expiring) == 1  # expired entries are swept on insert

    wm = lqc.LiveWatermarkCache(max_tenants=4)
    for i in range(20):
        wm._store(f"t{i}", object, {"committed_seq": i}, read=True)
    assert len(wm._entries) == 4

    for i in range(lqc._MAX_ANNOUNCED_TENANTS + 50):
        lqc.note_announced_watermark(f"tenant-{i}")
    assert len(lqc._announced) == lqc._MAX_ANNOUNCED_TENANTS


def test_single_flight_errors_reach_waiters_and_are_not_cached():
    cache = lqc.SingleFlightCache("err", ttl=5.0, max_entries=8)
    gate = threading.Event()
    calls: list[int] = []

    def boom():
        calls.append(1)
        gate.wait(2)
        raise RuntimeError("db down")

    errors: list[str] = []

    def worker() -> None:
        try:
            cache.get_or_compute("k", boom)
        except RuntimeError as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=worker) for _ in range(5)]
    for t in threads:
        t.start()
    time.sleep(0.2)
    gate.set()
    for t in threads:
        t.join(5)
    assert len(calls) == 1 and errors == ["db down"] * 5
    assert len(cache) == 0
    assert cache.get_or_compute("k", lambda: "ok") == ("ok", "miss")


def test_stale_flight_is_not_joined_after_announcement():
    cache = lqc.SingleFlightCache("gen", ttl=5.0, max_entries=8)
    started = threading.Event()
    release = threading.Event()

    def slow_old():
        started.set()
        release.wait(2)
        return "old"

    out: dict[str, object] = {}
    t = threading.Thread(target=lambda: out.setdefault("old", cache.get_or_compute("k", slow_old, generation=1)))
    t.start()
    started.wait(2)
    # A request after a newer announcement does not wait for the older query; it runs its own.
    assert cache.get_or_compute("k", lambda: "new", generation=2) == ("new", "miss")
    release.set()
    t.join(5)
    assert out["old"] == ("old", "miss")
    assert cache.get_or_compute("k", lambda: "x", generation=2) == ("new", "hit")  # older result did not overwrite


def test_metrics_expose_cache_and_watermark_counters(l1_env):
    client, storage, _ = l1_env
    _seed(storage, n=1)
    service = EventQueryService(storage)
    service.search_events(ALPHA_OP, _live_req())
    service.search_events(ALPHA_OP, _live_req())
    text = ingestion_metrics.render_prometheus()
    assert 'insiedr_live_cache_requests_total{cache="search",result="miss"} 1' in text
    assert 'insiedr_live_cache_requests_total{cache="search",result="hit"} 1' in text
    assert 'insiedr_live_cache_requests_total{cache="tail",result="coalesced"} 0' in text
    assert 'insiedr_live_cache_entries{cache="search"} 1' in text
    assert 'insiedr_watermark_reads_total{source="database"} 1' in text
    assert 'insiedr_watermark_reads_total{source="memory"} 1' in text
    res = client.get("/internal/metrics")
    assert res.status_code == 200 and "insiedr_live_cache_requests_total" in res.text


def test_live_window_detection():
    now = datetime.now(timezone.utc)
    assert lqc.live_window_seconds({"start_time": now - timedelta(minutes=15), "end_time": now}, now) == 900
    assert lqc.live_window_seconds(
        {"start_time": now - timedelta(minutes=15, seconds=1), "end_time": now - timedelta(seconds=1)}, now
    ) == 900
    old_end = now - timedelta(minutes=2)
    assert lqc.live_window_seconds({"start_time": old_end - timedelta(hours=1), "end_time": old_end}, now) is None
