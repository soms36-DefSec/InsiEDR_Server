"""Latency benchmark for the Log Explorer live path (audit Phase L1/L6).

Measures p50/p95 of:
  * first_page_legacy   - the pre-L1 search (collector_results LEFT JOIN raw_payloads, payload_json parsed per row)
  * first_page          - the L1 join-free search over projected columns
  * first_page_filtered - L1 search with an event-type filter (exact collector IN list)
  * tail                - GET /events/tail equivalent (rows after a recent ingest_seq), live cache bypassed

--clients N (Phase L3) adds a fan-out run: N simulated dashboards issue the live first page and the tail at the
same moment after each announced commit, once with the L3 single-flight cache and once with it bypassed. It
reports database queries per refresh and per-request p50/p95. All queries share one connection behind a lock,
so the "without" numbers show queueing on one database connection, not PostgreSQL pool behaviour.

Backends:
  * sqlite   (default): self-contained, seeds an in-memory database. Useful to compare the two query shapes on one
             machine; it says nothing about PostgreSQL on the HDD VM.
  * postgres: --dsn or INSIEDR_TEST_POSTGRES_DSN. Expects a migrated database (migration 023 applied).
             --seed N inserts N synthetic rows first (batched generate_series, tenant 'bench-tenant').
             Use a scratch database, never production.

Examples:
    python scripts/bench/query_bench.py --rows 200000
    python scripts/bench/query_bench.py --rows 100000 --clients 10 --refreshes 20
    python scripts/bench/query_bench.py --backend postgres --dsn postgresql://... --seed 5000000 --iterations 50
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sqlite3
import statistics
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from server.api.deps import OperatorPrincipal  # noqa: E402
from server.api.errors import QueryBusyError  # noqa: E402
from server.security.tenant_scope import normalize_tenant_id  # noqa: E402
from server.services.event_query_service import EventQueryService, _collector_results_schema  # noqa: E402
from server.services.filter_compiler import EventSearchRequest, compile_search_plan  # noqa: E402
from server.storage.postgres_storage import _SQLiteParamAdapter  # noqa: E402
from server.storage.telemetry_projection import project_collector_row  # noqa: E402
from server.storage.watermark import watermark_tracker  # noqa: E402
from server.services import live_query_cache as lqc  # noqa: E402

TENANT = "bench-tenant"
COLLECTORS = [
    ("process-watcher", lambda i: {"process_name": f"proc{i % 50}.exe", "pid": i % 30000}),
    ("network", lambda i: {"dest_ip": f"10.0.{i % 255}.{i % 7}", "port": 443}),
    ("usb-monitor", lambda i: {"device_name": f"USB-{i % 9}"}),
    ("file-integrity-monitor", lambda i: {"path": f"C:/data/f{i % 1000}.docx", "action": "write"}),
    ("logon", lambda i: {"logon_type": 2}),
    ("dns-monitor", lambda i: {"domain": f"host{i % 300}.example"}),
]


class _Storage:
    """Minimal storage facade: what EventQueryService needs from PostgresStorage."""

    telemetry_read_backend = "postgres"
    ch = None

    def __init__(self, conn_factory: Callable[[], Any]):
        self._factory = conn_factory

    @contextmanager
    def connection(self):
        with self._factory() as conn:
            yield conn


def _pct(samples: list[float], q: float) -> float:
    s = sorted(samples)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return s[idx]


def _measure(fn: Callable[[], Any], iterations: int, warmup: int = 3) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000)
    return {
        "p50_ms": round(statistics.median(samples), 2),
        "p95_ms": round(_pct(samples, 0.95), 2),
        "max_ms": round(max(samples), 2),
    }


# ----------------------------------------------------------------------------------------------- SQLite


def _seed_sqlite(rows: int) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.executescript(
        """
        CREATE TABLE raw_payloads (payload_id TEXT, received_at TEXT, username TEXT, tenant_id TEXT);
        CREATE INDEX idx_rp_payload ON raw_payloads (payload_id);
        CREATE TABLE collector_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id TEXT, agent_id TEXT, collector TEXT,
            collector_collected_at TEXT, hostname TEXT, status TEXT, payload_json TEXT, tenant_id TEXT,
            ingest_seq INTEGER, event_time TEXT, ingested_at TEXT, username TEXT, severity INTEGER,
            event_action TEXT, process_name TEXT, summary_preview TEXT, file_path TEXT, dest_ip TEXT,
            file_hash TEXT, process_guid TEXT, usb_device_id TEXT
        );
        CREATE INDEX idx_cr_tenant_time ON collector_results (tenant_id, collector_collected_at DESC, id DESC);
        CREATE INDEX idx_cr_tenant_event_time ON collector_results (tenant_id, event_time DESC, id DESC);
        CREATE INDEX idx_cr_tenant_seq ON collector_results (tenant_id, ingest_seq);
        """
    )
    tid = normalize_tenant_id(TENANT)
    now = datetime.now(timezone.utc)
    per_payload = 3
    rp_rows, cr_rows = [], []
    for i in range(rows):
        seq = i // per_payload + 1
        pid = f"bench-{seq}"
        ts = (now - timedelta(seconds=(rows - i) * 0.05)).isoformat()
        cname, mk = COLLECTORS[i % len(COLLECTORS)]
        payload = mk(i)
        status = "warning" if i % 97 == 0 else "success"
        user = f"user{seq % 40}"
        if i % per_payload == 0:
            rp_rows.append((pid, ts, user, tid))
        p = project_collector_row(cname, status, payload, collector_collected_at=ts, username=user, payload_id=pid,
                                  ingested_at=ts)
        cr_rows.append((pid, f"ep-{seq % 25}", cname, ts, f"WIN-{seq % 25}", status, json.dumps(payload), tid, seq,
                        p["event_time"], p["ingested_at"], p["username"], p["severity"], p["event_action"],
                        p["process_name"], p["summary_preview"], p["file_path"], p["dest_ip"], p["file_hash"],
                        p["process_guid"], p["usb_device_id"]))
    conn.executemany("INSERT INTO raw_payloads VALUES (?, ?, ?, ?)", rp_rows)
    conn.executemany(
        "INSERT INTO collector_results (payload_id, agent_id, collector, collector_collected_at, hostname, status, "
        "payload_json, tenant_id, ingest_seq, event_time, ingested_at, username, severity, event_action, "
        "process_name, summary_preview, file_path, dest_ip, file_hash, process_guid, usb_device_id) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        cr_rows,
    )
    conn.commit()
    watermark_tracker._watermark[tid] = rows // per_payload + 1
    return conn


def run_sqlite(rows: int, iterations: int, clients: int = 0, refreshes: int = 20) -> dict[str, Any]:
    t0 = time.perf_counter()
    conn = _seed_sqlite(rows)
    seed_s = time.perf_counter() - t0
    lock = threading.Lock()  # one sqlite3 connection must not be used by two threads at once

    @contextmanager
    def factory():
        with lock:
            yield _SQLiteParamAdapter(conn)

    storage = _Storage(factory)
    out: dict[str, Any] = {"seed_seconds": round(seed_s, 1), **_run_suite(storage, iterations)}
    if clients:
        out["fan_out"] = _run_fan_out(storage, clients, refreshes)
    return out


# --------------------------------------------------------------------------------------------- PostgreSQL


def _seed_postgres(dsn: str, rows: int, batch: int = 100_000) -> None:
    import psycopg2

    tid = normalize_tenant_id(TENANT)
    conn = psycopg2.connect(dsn)
    try:
        with conn.cursor() as cur:
            done = 0
            while done < rows:
                n = min(batch, rows - done)
                cur.execute(
                    """
                    INSERT INTO collector_results (
                        payload_id, agent_id, collector, collector_collected_at, hostname, status, payload_json,
                        tenant_id, ingest_seq, event_time, ingested_at, username, severity, event_action,
                        process_name, summary_preview, dest_ip
                    )
                    SELECT 'bench-' || g, 'ep-' || (g % 25),
                           (ARRAY['process-watcher','network','usb-monitor','file-integrity-monitor','logon',
                                  'dns-monitor'])[1 + g % 6],
                           ts, 'WIN-' || (g % 25), CASE WHEN g % 97 = 0 THEN 'warning' ELSE 'success' END,
                           jsonb_build_object('process_name', 'proc' || (g % 50) || '.exe', 'pid', g % 30000),
                           %s, nextval('insiedr_ingest_seq'), ts, ts, 'user' || (g % 40), 10, 'observe',
                           'proc' || (g % 50) || '.exe', 'Process: proc' || (g % 50) || '.exe',
                           '10.0.' || (g % 255) || '.' || (g % 7)
                    FROM (
                        SELECT g, now() - make_interval(secs => (%s - g) * 0.05) AS ts
                        FROM generate_series(%s, %s) AS g
                    ) s
                    """,
                    (tid, rows, done + 1, done + n),
                )
                conn.commit()
                done += n
                print(f"seeded {done}/{rows}", file=sys.stderr)
            cur.execute("ANALYZE collector_results")
            conn.commit()
    finally:
        conn.close()


def run_postgres(dsn: str, iterations: int, seed: int, clients: int = 0, refreshes: int = 20) -> dict[str, Any]:
    import psycopg2

    if seed:
        _seed_postgres(dsn, seed)
    conn = psycopg2.connect(dsn)
    conn.autocommit = True
    tid = normalize_tenant_id(TENANT)
    with conn.cursor() as cur:
        cur.execute("SELECT COALESCE(MAX(ingest_seq), 0), COUNT(*) FROM collector_results WHERE tenant_id = %s", (tid,))
        max_seq, count = cur.fetchone()
    watermark_tracker._watermark[tid] = int(max_seq)

    lock = threading.Lock()  # one psycopg2 connection; the server itself uses a pool

    @contextmanager
    def factory():
        with lock:
            yield conn

    storage = _Storage(factory)
    out: dict[str, Any] = {"tenant_rows": int(count), **_run_suite(storage, iterations)}
    if clients:
        out["fan_out"] = _run_fan_out(storage, clients, refreshes)
    return out


# ------------------------------------------------------------------------------------------------- Suite


def _run_suite(storage: _Storage, iterations: int) -> dict[str, Any]:
    principal = OperatorPrincipal(actor="bench", roles={"admin"}, tenant_id=normalize_tenant_id(TENANT))
    svc = EventQueryService(storage)
    now = datetime.now(timezone.utc)
    window = {"start": now - timedelta(minutes=15), "end": now + timedelta(minutes=1)}
    plan = compile_search_plan(principal, EventSearchRequest(time_range=window, limit=100))
    plan_filtered = compile_search_plan(
        principal, EventSearchRequest(time_range=window, limit=100, filters={"event_types": ["usb"]})
    )
    tid = normalize_tenant_id(TENANT)
    tail_after = max(0, watermark_tracker.current(tid) - 50)

    def legacy() -> None:
        with storage.connection() as conn:
            cur = conn.cursor()
            is_sqlite = hasattr(cur, "_adapt_sql")
            schema = _collector_results_schema(storage, cur, is_sqlite)
            svc._search_postgres_legacy(cur, is_sqlite, schema, plan, 0, None)

    results = {
        "first_page_legacy": _measure(legacy, iterations),
        "first_page": _measure(lambda: svc._search_postgres(plan, 0, None), iterations),
        "first_page_filtered": _measure(lambda: svc._search_postgres(plan_filtered, 0, None), iterations),
        "tail": _measure(
            lambda: (lqc.live_tail_cache.clear(), svc.tail_events(principal, EventSearchRequest(), tail_after, 200)),
            iterations,
        ),
    }
    sample = svc._search_postgres(plan, 0, None)[0]
    results["first_page_rows"] = len(sample)
    return results


def _run_fan_out(storage: _Storage, clients: int, refreshes: int) -> dict[str, Any]:
    """N dashboards refresh at once after each announced commit; count database queries and request latency."""
    principal = OperatorPrincipal(actor="bench", roles={"admin"}, tenant_id=normalize_tenant_id(TENANT))
    tid = normalize_tenant_id(TENANT)
    svc = EventQueryService(storage)
    counter = {"n": 0}
    count_lock = threading.Lock()
    orig_search, orig_tail = EventQueryService._search_postgres, EventQueryService._tail_uncached

    def counted(fn):
        def wrapper(self, *a, **k):
            with count_lock:
                counter["n"] += 1
            return fn(self, *a, **k)
        return wrapper

    EventQueryService._search_postgres = counted(orig_search)
    EventQueryService._tail_uncached = counted(orig_tail)
    tail_after = max(0, watermark_tracker.current(tid) - 50)

    def one_mode(use_cache: bool) -> dict[str, Any]:
        caches = (lqc.live_search_cache, lqc.live_tail_cache)
        if not use_cache:
            for c in caches:
                c.get_or_compute = lambda key, compute, **kw: (compute(), "miss")  # type: ignore[method-assign]
        lqc.reset_live_caches()
        out: dict[str, Any] = {}
        try:
            for name, call in (
                ("first_page", lambda: svc.search_events(principal, _live_request())),
                ("tail", lambda: svc.tail_events(principal, EventSearchRequest(), tail_after, 200)),
            ):
                latencies: list[float] = []
                busy = {"n": 0}
                counter["n"] = 0
                for _ in range(refreshes):
                    lqc.note_announced_watermark(tid)  # a commit was announced: every dashboard refreshes
                    barrier = threading.Barrier(clients)

                    def worker() -> None:
                        barrier.wait()
                        t0 = time.perf_counter()
                        try:
                            call()
                        except QueryBusyError:
                            # The HDD query scheduler's workload limit: the API answers 429 and the dashboard retries.
                            with count_lock:
                                busy["n"] += 1
                            return
                        lat = (time.perf_counter() - t0) * 1000
                        with count_lock:
                            latencies.append(lat)

                    threads = [threading.Thread(target=worker) for _ in range(clients)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join()
                out[name] = {
                    "db_queries_per_refresh": round(counter["n"] / refreshes, 2),
                    "rejected_busy_429": busy["n"],
                    "requests": clients * refreshes,
                    "p50_ms": round(statistics.median(latencies), 2) if latencies else None,
                    "p95_ms": round(_pct(latencies, 0.95), 2) if latencies else None,
                }
        finally:
            for c in caches:
                c.__dict__.pop("get_or_compute", None)
        return out

    try:
        return {
            "clients": clients,
            "refreshes": refreshes,
            "with_l3_cache": one_mode(True),
            "without_cache": one_mode(False),
        }
    finally:
        EventQueryService._search_postgres, EventQueryService._tail_uncached = orig_search, orig_tail


def _live_request() -> EventSearchRequest:
    end = datetime.now(timezone.utc)
    return EventSearchRequest(time_range={"start": end - timedelta(minutes=15), "end": end}, limit=100)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--backend", choices=("sqlite", "postgres"), default="sqlite")
    parser.add_argument("--rows", type=int, default=200_000, help="sqlite: rows to seed")
    parser.add_argument("--dsn", default=os.environ.get("INSIEDR_TEST_POSTGRES_DSN"))
    parser.add_argument("--seed", type=int, default=0, help="postgres: synthetic rows to insert first")
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--clients", type=int, default=0, help="L3 fan-out: concurrent dashboards per refresh")
    parser.add_argument("--refreshes", type=int, default=20, help="L3 fan-out: refresh rounds")
    args = parser.parse_args(argv)
    random.seed(7)

    if args.backend == "postgres":
        if not args.dsn:
            print("PostgreSQL DSN missing (--dsn or INSIEDR_TEST_POSTGRES_DSN); nothing measured.", file=sys.stderr)
            return 2
        out = {"backend": "postgres",
               **run_postgres(args.dsn, args.iterations, args.seed, args.clients, args.refreshes)}
    else:
        out = {"backend": "sqlite", "rows": args.rows,
               **run_sqlite(args.rows, args.iterations, args.clients, args.refreshes)}
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
