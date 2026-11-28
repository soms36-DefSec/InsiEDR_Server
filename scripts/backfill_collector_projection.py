"""Backfill the migration 023 projected columns on old collector_results rows (audit Phase L1).

New rows get event_time, ingested_at, username, severity, event_action, process_name and summary_preview at insert
time. Rows written before migration 023 have them NULL. This script fills them in small batches with a pause
between batches so the HDD on the SASTRA VM is not saturated.

* Resumable: it only ever selects rows with ``event_time IS NULL`` (partial index
  idx_collector_results_event_time_pending), so stopping it and running it again carries on where it stopped.
* Safe to run while the server ingests: each batch is its own short transaction and only touches NULL rows.
* Until it finishes, the Log Explorer search uses ``COALESCE(event_time, collector_collected_at)`` (correct, but it
  cannot use the new index). The server re-checks once a minute and switches to the fast path by itself.

Usage on the VM (inside the backend container, which has INSIEDR_DATABASE_DSN set):
    docker compose exec backend python scripts/backfill_collector_projection.py --status
    docker compose exec backend python scripts/backfill_collector_projection.py
    docker compose exec backend python scripts/backfill_collector_projection.py --batch-size 2000 --sleep 1.0

For a very large table, print SQL that pre-creates the migration 023 indexes per partition with CONCURRENTLY
(run it with psql before deploying, so the migration's plain CREATE INDEX IF NOT EXISTS becomes a no-op):
    python scripts/backfill_collector_projection.py --print-concurrent-index-sql
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.storage.telemetry_projection import project_collector_row  # noqa: E402

logger = logging.getLogger("insiedr.backfill_projection")

DEFAULT_BATCH_SIZE = 5000
DEFAULT_SLEEP_S = 0.5


def _is_sqlite(conn: Any) -> bool:
    return conn.__class__.__module__.startswith("sqlite3")


def _ph(conn: Any) -> str:
    return "?" if _is_sqlite(conn) else "%s"


def pending_count(conn: Any) -> int:
    cur = conn.cursor()
    try:
        cur.execute("SELECT COUNT(*) FROM collector_results WHERE event_time IS NULL")
        row = cur.fetchone()
        return int(row[0] or 0) if row else 0
    finally:
        cur.close()


def _load_payload_meta(conn: Any, payload_ids: list[str]) -> dict[str, tuple[Any, Any]]:
    """payload_id -> (username, received_at) from raw_payloads (absent table or rows are tolerated)."""
    if not payload_ids:
        return {}
    ph = _ph(conn)
    cur = conn.cursor()
    out: dict[str, tuple[Any, Any]] = {}
    try:
        for start in range(0, len(payload_ids), 1000):
            chunk = payload_ids[start:start + 1000]
            cur.execute(
                f"SELECT payload_id, username, received_at FROM raw_payloads "
                f"WHERE payload_id IN ({','.join(ph for _ in chunk)})",
                tuple(chunk),
            )
            for pid, username, received_at in cur.fetchall():
                out.setdefault(str(pid), (username, received_at))
    except Exception as exc:  # raw_payloads missing in minimal schemas
        logger.warning("raw_payloads lookup failed (%s); username left empty for this batch", exc)
        try:
            conn.rollback()
        except Exception:
            pass
    finally:
        cur.close()
    return out


def _as_param(value: Any, sqlite: bool) -> Any:
    if sqlite and isinstance(value, datetime):
        return value.isoformat()
    return value


def backfill_batch(conn: Any, batch_size: int = DEFAULT_BATCH_SIZE, after_id: int = 0) -> tuple[int, int]:
    """Fill one batch. Returns (rows_updated, last_id_seen); (0, after_id) when nothing is left."""
    sqlite = _is_sqlite(conn)
    ph = _ph(conn)
    cur = conn.cursor()
    try:
        cur.execute(
            f"SELECT id, collector_collected_at, collector, status, payload_id, payload_json "
            f"FROM collector_results WHERE event_time IS NULL AND id > {ph} ORDER BY id LIMIT {ph}",
            (after_id, int(batch_size)),
        )
        rows = cur.fetchall()
    finally:
        cur.close()
    if not rows:
        return 0, after_id

    meta = _load_payload_meta(conn, sorted({str(r[4]) for r in rows if r[4] is not None}))
    now = datetime.now(timezone.utc)
    with_time: list[tuple[Any, ...]] = []
    without_time: list[tuple[Any, ...]] = []
    for row_id, cca, collector, status, payload_id, payload_json in rows:
        payload: Any = payload_json
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except Exception:
                payload = {}
        username, received_at = meta.get(str(payload_id), (None, None))
        proj = project_collector_row(
            collector,
            status,
            payload or {},
            collector_collected_at=cca,
            received_at=received_at,
            username=username,
            payload_id=str(payload_id or ""),
            # The real ingest time of old rows is unknown; raw_payloads.received_at is the closest record.
            ingested_at=received_at or now,
        )
        values = (
            _as_param(proj["event_time"], sqlite),
            _as_param(proj["ingested_at"], sqlite),
            proj["username"],
            proj["severity"],
            proj["event_action"],
            proj["process_name"],
            proj["summary_preview"],
            proj["file_path"],
            proj["dest_ip"],
            proj["file_hash"],
            proj["process_guid"],
            proj["usb_device_id"],
            row_id,
        )
        if cca is None:
            without_time.append(values)
        else:
            with_time.append(values + (cca,))

    set_sql = (
        f"UPDATE collector_results SET event_time = {ph}, ingested_at = {ph}, username = {ph}, severity = {ph}, "
        f"event_action = {ph}, process_name = {ph}, summary_preview = {ph}, file_path = {ph}, dest_ip = {ph}, "
        f"file_hash = {ph}, process_guid = {ph}, usb_device_id = {ph} "
    )
    # The partition key in the WHERE clause lets PostgreSQL prune to one partition per statement.
    upd_with = set_sql + f"WHERE id = {ph} AND collector_collected_at = {ph} AND event_time IS NULL"
    upd_without = set_sql + f"WHERE id = {ph} AND collector_collected_at IS NULL AND event_time IS NULL"
    cur = conn.cursor()
    try:
        if sqlite:
            if with_time:
                cur.executemany(upd_with, with_time)
            if without_time:
                cur.executemany(upd_without, without_time)
        else:
            from psycopg2.extras import execute_batch

            if with_time:
                execute_batch(cur, upd_with, with_time, page_size=500)
            if without_time:
                execute_batch(cur, upd_without, without_time, page_size=500)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
    return len(rows), int(rows[-1][0])


def backfill(
    conn: Any,
    *,
    batch_size: int = DEFAULT_BATCH_SIZE,
    sleep_s: float = DEFAULT_SLEEP_S,
    max_batches: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    """Run batches until no NULL rows remain (or max_batches). Returns the number of rows updated."""
    total = 0
    batches = 0
    last_id = 0
    while max_batches is None or batches < max_batches:
        updated, last_id = backfill_batch(conn, batch_size=batch_size, after_id=last_id)
        if updated == 0:
            break
        total += updated
        batches += 1
        logger.info("batch %d: %d rows (total %d, last id %d)", batches, updated, total, last_id)
        if updated < batch_size:
            break
        if sleep_s > 0:
            sleep_fn(sleep_s)
    return total


def concurrent_index_sql(conn: Any) -> list[str]:
    """SQL to pre-build the migration 023 indexes per partition without blocking ingest (PostgreSQL only)."""
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT c.relname FROM pg_inherits i
            JOIN pg_class c ON c.oid = i.inhrelid
            JOIN pg_class p ON p.oid = i.inhparent
            WHERE p.relname = 'collector_results' ORDER BY c.relname
            """
        )
        parts = [r[0] for r in cur.fetchall()]
    finally:
        cur.close()
    cols = (
        "event_time TIMESTAMPTZ", "ingested_at TIMESTAMPTZ", "username TEXT", "severity SMALLINT",
        "event_action TEXT", "process_name TEXT", "summary_preview VARCHAR(240)", "file_path VARCHAR(1024)",
        "dest_ip VARCHAR(128)", "file_hash VARCHAR(128)", "process_guid VARCHAR(128)", "usb_device_id VARCHAR(256)",
    )
    stmts = [f"ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS {c};" for c in cols]
    indexes = (
        ("idx_collector_results_tenant_event_time_id", "(tenant_id, event_time DESC, id DESC)", ""),
        ("idx_collector_results_event_time_pending", "(id)", " WHERE event_time IS NULL"),
    )
    for name, spec, where in indexes:
        stmts.append(f"CREATE INDEX IF NOT EXISTS {name} ON ONLY collector_results {spec}{where};")
        for part in parts:
            child = f"{part}_{name.removeprefix('idx_collector_results_')}"[:63]
            stmts.append(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {child} ON {part} {spec}{where};")
            stmts.append(f"ALTER INDEX {name} ATTACH PARTITION {child};")
    return stmts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dsn", help="PostgreSQL DSN (default: INSIEDR_DATABASE_DSN)")
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    parser.add_argument("--sleep", type=float, default=DEFAULT_SLEEP_S, help="seconds to pause between batches")
    parser.add_argument("--max-batches", type=int, default=None)
    parser.add_argument("--status", action="store_true", help="print the number of rows still to backfill")
    parser.add_argument("--print-concurrent-index-sql", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    dsn = args.dsn
    if not dsn:
        from server.config import config

        dsn = config.database_dsn
    if not dsn:
        logger.error("No DSN: pass --dsn or set INSIEDR_DATABASE_DSN")
        return 2

    import psycopg2

    conn = psycopg2.connect(dsn)
    try:
        if args.print_concurrent_index_sql:
            print("\n".join(concurrent_index_sql(conn)))
            return 0
        if args.status:
            print(f"rows pending backfill: {pending_count(conn)}")
            return 0
        started = time.monotonic()
        total = backfill(conn, batch_size=args.batch_size, sleep_s=args.sleep, max_batches=args.max_batches)
        logger.info("done: %d rows in %.1fs; %d still pending", total, time.monotonic() - started, pending_count(conn))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
