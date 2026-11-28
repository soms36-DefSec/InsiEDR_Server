"""Export benchmark (audit Phase X): time and peak Python memory for exporting seeded SQLite rows.

    python scripts/bench/export_bench.py --rows 200000

Seeds ``--rows`` projected ``collector_results`` rows into in-memory SQLite (the L1 benchmark's seed), then exports
the whole range to files in a temp directory:

* ``before_job_loop``: the pre-Phase-X ``/api/v1/exports`` job loop (``search_events`` in 250-row pages);
* ``csv`` / ``ndjson`` / ``xlsx`` / ``csv_with_payload``: the Phase X export engine (5,000-row keyset chunks).

Each variant runs twice: once for wall time, once under ``tracemalloc`` for the peak of Python allocations
(SQLite's own page cache is C memory and is not counted). PostgreSQL and ClickHouse are not exercised.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import tempfile
import threading
import time
import tracemalloc
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.bench.query_bench import TENANT, _seed_sqlite, _Storage  # noqa: E402
from server.api.deps import DashboardPrincipal  # noqa: E402
from server.security.tenant_scope import normalize_tenant_id  # noqa: E402
from server.services import export_engine as engine  # noqa: E402
from server.services import live_query_cache as lqc  # noqa: E402
from server.services.event_query_service import EventQueryService  # noqa: E402
from server.services.filter_compiler import EventSearchRequest  # noqa: E402
from server.storage.postgres_storage import _SQLiteParamAdapter  # noqa: E402

OP = DashboardPrincipal(actor="bench", tenant_id=normalize_tenant_id(TENANT))


def _request(rows: int) -> EventSearchRequest:
    now = datetime.now(timezone.utc)
    span = timedelta(seconds=rows * 0.05 + 600)
    return EventSearchRequest(time_range={"start": now - span, "end": now + timedelta(minutes=1)})


def before_job_loop(storage: Any, req: EventSearchRequest, dest: Path, max_rows: int) -> int:
    """The pre-Phase-X _run_export_job loop, verbatim in behaviour (250-row search_events pages)."""
    service = EventQueryService(storage)
    cursor = None
    snapshot = None
    written = 0
    with dest.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(engine.EXPORT_COLUMNS[:14])
        while written < max_rows:
            page_req = req.model_copy(update={"limit": min(250, max_rows - written), "cursor": cursor,
                                              "snapshot": snapshot})
            res = service.search_events(OP, page_req)
            items = res["items"]
            if not items:
                break
            for it in items:
                writer.writerow([it.get(c) or "" for c in engine.EXPORT_COLUMNS[:14]])
                written += 1
            snapshot = res["pagination"]["snapshot"]
            cursor = res["pagination"]["next_cursor"]
            if not res["pagination"]["has_more"] or not cursor:
                break
    return written


def engine_export(storage: Any, req: EventSearchRequest, dest: Path, max_rows: int, fmt: str,
                  include_payload: bool = False) -> int:
    plan = engine.plan_export(OP, req)
    stats = engine.ExportStats()
    chunks = engine.iter_export_chunks(storage, OP, plan, max_rows=max_rows, include_payload=include_payload,
                                       stats=stats)
    if fmt == "xlsx":
        engine.write_xlsx(chunks, dest, include_payload=include_payload)
    else:
        writer = engine.iter_csv if fmt == "csv" else engine.iter_ndjson
        with dest.open("w", encoding="utf-8", newline="") as fh:
            for text in writer(chunks, include_payload=include_payload):
                fh.write(text)
    return stats.rows


def _run(fn: Callable[[], int]) -> dict[str, Any]:
    lqc.reset_live_caches()
    t0 = time.perf_counter()
    rows = fn()
    seconds = time.perf_counter() - t0
    lqc.reset_live_caches()
    tracemalloc.start()
    tracemalloc.reset_peak()
    fn()
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"rows": rows, "seconds": round(seconds, 2), "rows_per_second": int(rows / seconds) if seconds else None,
            "peak_python_mb": round(peak / (1024 * 1024), 1)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rows", type=int, default=200_000)
    ap.add_argument("--skip-before", action="store_true", help="skip the slow pre-Phase-X loop")
    args = ap.parse_args()

    t0 = time.perf_counter()
    conn = _seed_sqlite(args.rows)
    seed_s = time.perf_counter() - t0
    lock = threading.Lock()

    @contextmanager
    def factory():
        with lock:
            yield _SQLiteParamAdapter(conn)

    storage = _Storage(factory)
    req = _request(args.rows)
    out: dict[str, Any] = {"rows_seeded": args.rows, "seed_seconds": round(seed_s, 1),
                           "chunk_rows": engine.chunk_rows(), "results": {}}
    with tempfile.TemporaryDirectory(prefix="insiedr-export-bench-") as tmp:
        root = Path(tmp)
        variants: dict[str, Callable[[], int]] = {}
        if not args.skip_before:
            variants["before_job_loop_csv"] = lambda: before_job_loop(storage, req, root / "before.csv", args.rows)
        variants["csv"] = lambda: engine_export(storage, req, root / "out.csv", args.rows, "csv")
        variants["ndjson"] = lambda: engine_export(storage, req, root / "out.ndjson", args.rows, "ndjson")
        variants["csv_with_payload"] = lambda: engine_export(storage, req, root / "outp.csv", args.rows, "csv", True)
        cap = min(args.rows, engine.xlsx_max_rows())
        variants[f"xlsx_{cap}"] = lambda: engine_export(storage, req, root / "out.xlsx", cap, "xlsx")
        for name, fn in variants.items():
            res = _run(fn)
            files = {"before_job_loop_csv": "before.csv", "csv": "out.csv", "ndjson": "out.ndjson",
                     "csv_with_payload": "outp.csv"}
            fname = files.get(name, "out.xlsx")
            res["file_mb"] = round((root / fname).stat().st_size / (1024 * 1024), 1)
            out["results"][name] = res
            print(name, res, flush=True)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
