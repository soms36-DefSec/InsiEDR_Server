"""Contiguous committed ingestion watermark tracker per tenant."""
from __future__ import annotations

import threading
from contextlib import closing
from typing import Any

from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id


class ContiguousWatermarkTracker:
    """Tracks in-flight sequence numbers so published watermarks never advance past uncommitted holes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_fallback: dict[str, int] = {}
        self._inflight: dict[str, set[int]] = {}
        self._committed: dict[str, set[int]] = {}
        self._watermark: dict[str, int] = {}

    def begin_sequence(self, tenant_id: str, seq: int | None = None) -> int:
        tid = normalize_tenant_id(tenant_id)
        with self._lock:
            if seq is None or seq <= 0:
                current = max(
                    self._next_fallback.get(tid, 0),
                    self._watermark.get(tid, 0),
                )
                seq = current + 1
                self._next_fallback[tid] = seq
            else:
                self._next_fallback[tid] = max(self._next_fallback.get(tid, 0), seq)
            self._inflight.setdefault(tid, set()).add(seq)
            return seq

    def commit_sequence(self, tenant_id: str, seq: int) -> int:
        tid = normalize_tenant_id(tenant_id)
        with self._lock:
            inflight = self._inflight.setdefault(tid, set())
            inflight.discard(seq)
            committed = self._committed.setdefault(tid, set())
            committed.add(seq)
            wm = self._watermark.get(tid, 0)
            if seq <= wm:
                committed.discard(seq)
                return wm
            min_inflight = min(inflight) if inflight else None
            # Advance watermark continuously while next integer is committed and below min_inflight
            while (wm + 1) in committed and (min_inflight is None or (wm + 1) < min_inflight):
                wm += 1
                committed.discard(wm)
            # If no prior inflight holes exist and committed only has sequences beyond a gap
            # from an earlier process run, advance cleanly up to min_inflight - 1 or max committed.
            if not inflight and committed:
                max_committed = max(committed)
                if max_committed > wm:
                    wm = max_committed
                    committed.clear()
            elif min_inflight is not None and committed:
                eligible = [s for s in committed if s < min_inflight]
                if eligible:
                    wm = max(wm, max(eligible))
                    for s in eligible:
                        committed.discard(s)
            self._watermark[tid] = wm
            return wm

    def abort_sequence(self, tenant_id: str, seq: int) -> int:
        tid = normalize_tenant_id(tenant_id)
        with self._lock:
            inflight = self._inflight.setdefault(tid, set())
            inflight.discard(seq)
            committed = self._committed.setdefault(tid, set())
            wm = self._watermark.get(tid, 0)
            min_inflight = min(inflight) if inflight else None
            if not inflight and committed:
                wm = max(wm, max(committed))
                committed.clear()
            elif min_inflight is not None and committed:
                eligible = [s for s in committed if s < min_inflight]
                if eligible:
                    wm = max(wm, max(eligible))
                    for s in eligible:
                        committed.discard(s)
            self._watermark[tid] = wm
            return wm

    def current(self, tenant_id: str) -> int:
        tid = normalize_tenant_id(tenant_id)
        with self._lock:
            return self._watermark.get(tid, 0)


watermark_tracker = ContiguousWatermarkTracker()


def resolve_pg_handle(storage: Any) -> Any:
    """Resolve the underlying Postgres/SQLite storage handle without auto-creating Mock child attrs."""
    if storage is None:
        return None
    if hasattr(storage, "__dict__") and "pg" in vars(storage):
        pg = vars(storage).get("pg")
        return pg if pg is not None else storage
    if getattr(type(storage), "pg", None) is not None:
        return getattr(storage, "pg", storage)
    return storage


def read_tenant_watermark(storage: Any, tenant_id: str) -> dict[str, Any]:
    """Read authoritative committed and replicated sequence watermarks for a tenant."""
    tid = normalize_tenant_id(tenant_id)
    committed_seq = watermark_tracker.current(tid)
    replicated_seq = 0
    backend = getattr(storage, "telemetry_read_backend", "postgres") if storage is not None else "none"

    pg = resolve_pg_handle(storage)
    if pg is not None and callable(getattr(pg, "connection", None)):
        try:
            with pg.connection() as conn, closing(conn.cursor()) as cur:
                try:
                    cur.execute(
                        "SELECT committed_seq, replicated_seq FROM soc_ingest_watermarks WHERE tenant_id = %s",
                        (tid,),
                    )
                    row = cur.fetchone()
                    if row:
                        committed_seq = max(committed_seq, int(row[0] or 0))
                        replicated_seq = max(replicated_seq, int(row[1] or 0))
                except Exception:
                    conn.rollback()
                if committed_seq == 0:
                    try:
                        cur.execute(
                            "SELECT COALESCE(MAX(ingest_seq), 0) FROM collector_results WHERE tenant_id = %s",
                            (tid,),
                        )
                        r = cur.fetchone()
                        if r and r[0]:
                            committed_seq = int(r[0])
                    except Exception:
                        conn.rollback()
        except Exception:
            pass

    if backend == "clickhouse":
        ch = getattr(storage, "ch", None)
        if replicated_seq == 0 and ch is not None and getattr(ch, "is_connected", lambda: False)():
            try:
                res = ch._query(
                    "SELECT max(ingest_seq) FROM telemetry_events WHERE tenant_id = %(tenant_id)s",
                    {"tenant_id": tid},
                )
                if res and getattr(res, "result_rows", None):
                    replicated_seq = int(res.result_rows[0][0] or 0)
            except Exception:
                pass
        effective_seq = replicated_seq if replicated_seq > 0 else committed_seq
    else:
        effective_seq = committed_seq

    return {
        "tenant_id": tid,
        "watermark": f"commit-{effective_seq}",
        "ingest_seq": effective_seq,
        "committed_seq": committed_seq,
        "replicated_seq": replicated_seq,
        "backend": backend,
    }


def compute_contiguous_replicated_seq(pg: Any, tenant_id: str = DEFAULT_TENANT_ID) -> int:
    """Compute contiguous replicated watermark from clickhouse_outbox for a tenant."""
    tid = normalize_tenant_id(tenant_id)
    if pg is None or not callable(getattr(pg, "connection", None)):
        return 0
    try:
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                SELECT
                    (SELECT MIN(ingest_seq) FROM clickhouse_outbox
                     WHERE tenant_id = %s AND status IN ('pending', 'processing') AND ingest_seq > 0),
                    (SELECT COALESCE(MAX(ingest_seq), 0) FROM clickhouse_outbox
                     WHERE tenant_id = %s AND status = 'completed' AND ingest_seq > 0)
                """,
                (tid, tid),
            )
            row = cur.fetchone()
            if not row:
                return 0
            min_pending, max_completed = row[0], int(row[1] or 0)
            if min_pending is not None:
                return max(0, int(min_pending) - 1)
            return max_completed
    except Exception:
        return 0
