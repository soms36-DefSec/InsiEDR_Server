"""PostgreSQL operational schema repository and heartbeat coalescer."""
from __future__ import annotations

import logging
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

logger = logging.getLogger("insiedr.storage.operational")

ALERT_STATUSES = frozenset({"new", "triaged", "investigating", "resolved", "false_positive"})
ACTIVE_ALERT_STATUSES = ("new", "triaged", "investigating")


def coerce_uuid(namespace: str, value: str | uuid.UUID | None) -> str:
    """Return a canonical UUID string, deterministically deriving UUIDv5 for non-UUID IDs."""
    if isinstance(value, uuid.UUID):
        return str(value)
    raw = str(value or "").strip()
    if raw:
        try:
            return str(uuid.UUID(raw))
        except ValueError:
            return str(uuid.uuid5(uuid.NAMESPACE_OID, f"insiedr:{namespace}:{raw}"))
    return str(uuid.uuid5(uuid.NAMESPACE_OID, f"insiedr:{namespace}:default"))


DEFAULT_TENANT_UUID = coerce_uuid("tenant", "default")


def _utc_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, str) and value.strip():
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def _max_dt(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if a >= b else b


class HeartbeatCoalescer:
    """Coalesce rapid per-endpoint heartbeats in memory before flushing in one batch."""

    def __init__(
        self,
        flush_fn: Callable[[list[dict[str, Any]]], int],
        *,
        flush_interval: float = 2.0,
        max_pending: int = 500,
    ) -> None:
        if flush_interval <= 0 or max_pending <= 0:
            raise ValueError("flush_interval and max_pending must be positive")
        self._flush_fn = flush_fn
        self.flush_interval = flush_interval
        self.max_pending = max_pending
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._pending: dict[tuple[str, str], dict[str, Any]] = {}
        self._running = False
        self._thread: threading.Thread | None = None
        self.total_received = 0
        self.total_flushed = 0

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._running = True
            self._thread = threading.Thread(
                target=self._run_loop, name="insiedr-heartbeat-coalescer", daemon=True
            )
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> int:
        with self._lock:
            self._running = False
            self._cond.notify_all()
        if self._thread:
            self._thread.join(timeout)
        return self.flush()

    def submit(
        self,
        *,
        endpoint_id: str | uuid.UUID,
        tenant_id: str | uuid.UUID | None = None,
        agent_id: str | None = None,
        hostname: str,
        agent_version: str | None = None,
        os_version: str | None = None,
        last_seen: Any = None,
        last_event_time: Any = None,
        status: str = "active",
    ) -> int:
        """Record an endpoint heartbeat, overwriting any older pending entry for the same endpoint."""
        ep_uuid = coerce_uuid("endpoint", endpoint_id)
        ten_uuid = coerce_uuid("tenant", tenant_id) if tenant_id else DEFAULT_TENANT_UUID
        seen_dt = _utc_dt(last_seen)
        evt_dt = _utc_dt(last_event_time) if last_event_time is not None else None
        key = (ten_uuid, ep_uuid)

        should_flush = False
        with self._lock:
            self.total_received += 1
            existing = self._pending.get(key)
            if existing:
                existing["hostname"] = hostname or existing["hostname"]
                existing["agent_id"] = agent_id or existing["agent_id"]
                existing["agent_version"] = agent_version or existing["agent_version"]
                existing["os_version"] = os_version or existing["os_version"]
                existing["last_seen"] = _max_dt(existing["last_seen"], seen_dt)
                existing["last_event_time"] = _max_dt(existing["last_event_time"], evt_dt)
                existing["status"] = status or existing["status"]
            else:
                self._pending[key] = {
                    "endpoint_id": ep_uuid,
                    "tenant_id": ten_uuid,
                    "agent_id": agent_id or ep_uuid,
                    "hostname": hostname or "unknown",
                    "agent_version": agent_version,
                    "os_version": os_version,
                    "last_seen": seen_dt,
                    "last_event_time": evt_dt,
                    "status": status or "unknown",
                }
            if len(self._pending) >= self.max_pending:
                should_flush = True
                self._cond.notify_all()

        if should_flush:
            return self.flush()
        return 0

    def flush(self) -> int:
        with self._lock:
            if not self._pending:
                return 0
            batch = list(self._pending.values())
            self._pending.clear()
        try:
            written = self._flush_fn(batch)
            with self._lock:
                self.total_flushed += written
            return written
        except Exception:
            # Re-queue failed updates unless a newer observation already arrived.
            with self._lock:
                for row in batch:
                    key = (row["tenant_id"], row["endpoint_id"])
                    if key not in self._pending:
                        self._pending[key] = row
            raise

    def _run_loop(self) -> None:
        while True:
            with self._lock:
                if not self._running:
                    break
                self._cond.wait(timeout=self.flush_interval)
                if not self._running:
                    break
            try:
                self.flush()
            except Exception as exc:
                logger.warning("Coalesced heartbeat flush failed: %s", exc)


class OperationalRepository:
    """Repository for endpoints, alerts, investigation cases, and archive manifests."""

    def __init__(self, pg_storage: Any) -> None:
        self.pg = pg_storage

    @property
    def _is_sqlite(self) -> bool:
        return bool(getattr(self.pg, "_is_sqlite", False))

    def ensure_sqlite_schema(self) -> None:
        """Create SQLite-compatible equivalents of migration 018 for unit tests and local SQLite runs."""
        if not self._is_sqlite:
            return
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            statements = [
                """
                CREATE TABLE IF NOT EXISTS endpoints (
                    endpoint_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT UNIQUE,
                    hostname TEXT NOT NULL,
                    agent_version TEXT,
                    os_version TEXT,
                    last_seen TIMESTAMP,
                    last_event_time TIMESTAMP,
                    status TEXT NOT NULL DEFAULT 'unknown',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_endpoints_tenant_seen ON endpoints (tenant_id, last_seen DESC)",
                """
                CREATE TABLE IF NOT EXISTS detection_alerts (
                    alert_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL REFERENCES endpoints(endpoint_id),
                    source_event_id TEXT,
                    rule_id TEXT NOT NULL,
                    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 100),
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new'
                        CHECK (status IN ('new', 'triaged', 'investigating', 'resolved', 'false_positive')),
                    detected_at TIMESTAMP NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_alerts_active
                    ON detection_alerts (tenant_id, detected_at DESC, alert_id DESC)
                    WHERE status IN ('new', 'triaged', 'investigating')
                """,
                """
                CREATE TABLE IF NOT EXISTS investigation_cases (
                    case_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    assigned_to TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS case_events (
                    case_id TEXT NOT NULL REFERENCES investigation_cases(case_id),
                    event_id TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    event_time TIMESTAMP NOT NULL,
                    PRIMARY KEY (case_id, event_id)
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS archive_manifests (
                    batch_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    window_start TIMESTAMP NOT NULL,
                    window_end TIMESTAMP NOT NULL,
                    object_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    compressed_bytes INTEGER NOT NULL,
                    raw_bytes INTEGER NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0,
                    retention_eligible INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    verified_at TIMESTAMP
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_archive_manifests_window ON archive_manifests (tenant_id, window_start, window_end)",
                """
                CREATE TABLE IF NOT EXISTS soc_saved_views (
                    view_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    analyst_id TEXT NOT NULL,
                    view_name TEXT NOT NULL,
                    filters TEXT NOT NULL DEFAULT '{}',
                    columns TEXT NOT NULL DEFAULT '[]',
                    sort_config TEXT NOT NULL DEFAULT '{}',
                    time_config TEXT NOT NULL DEFAULT '{}',
                    is_shared INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS soc_ingest_watermarks (
                    tenant_id TEXT PRIMARY KEY,
                    committed_seq INTEGER NOT NULL DEFAULT 0,
                    replicated_seq INTEGER NOT NULL DEFAULT 0,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS soc_exports (
                    export_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    status TEXT NOT NULL,
                    format TEXT NOT NULL,
                    filters_json TEXT NOT NULL DEFAULT '{}',
                    row_count INTEGER NOT NULL DEFAULT 0,
                    file_path TEXT,
                    error_message TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS soc_alert_triage (
                    alert_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    assignee TEXT,
                    note TEXT,
                    updated_by TEXT,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (tenant_id, alert_id)
                )
                """,
            ]
            for stmt in statements:
                cur.execute(stmt)
            conn.commit()

    def upsert_endpoints_batch(self, records: Iterable[Mapping[str, Any]]) -> int:
        rows = list(records)
        if not rows:
            return 0

        params = [
            (
                coerce_uuid("endpoint", r["endpoint_id"]),
                coerce_uuid("tenant", r.get("tenant_id")) if r.get("tenant_id") else DEFAULT_TENANT_UUID,
                str(r.get("agent_id") or r["endpoint_id"]),
                str(r.get("hostname") or "unknown"),
                r.get("agent_version"),
                r.get("os_version"),
                _utc_dt(r.get("last_seen")).isoformat() if self._is_sqlite else _utc_dt(r.get("last_seen")),
                (
                    _utc_dt(r["last_event_time"]).isoformat()
                    if (self._is_sqlite and r.get("last_event_time") is not None)
                    else (_utc_dt(r["last_event_time"]) if r.get("last_event_time") is not None else None)
                ),
                str(r.get("status") or "unknown"),
            )
            for r in rows
        ]

        if self._is_sqlite:
            sql = """
                INSERT INTO endpoints (
                    endpoint_id, tenant_id, agent_id, hostname, agent_version,
                    os_version, last_seen, last_event_time, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (endpoint_id) DO UPDATE SET
                    agent_id = COALESCE(excluded.agent_id, endpoints.agent_id),
                    hostname = COALESCE(NULLIF(excluded.hostname, ''), endpoints.hostname),
                    agent_version = COALESCE(excluded.agent_version, endpoints.agent_version),
                    os_version = COALESCE(excluded.os_version, endpoints.os_version),
                    last_seen = CASE
                        WHEN endpoints.last_seen IS NULL THEN excluded.last_seen
                        WHEN excluded.last_seen > endpoints.last_seen THEN excluded.last_seen
                        ELSE endpoints.last_seen
                    END,
                    last_event_time = CASE
                        WHEN excluded.last_event_time IS NULL THEN endpoints.last_event_time
                        WHEN endpoints.last_event_time IS NULL THEN excluded.last_event_time
                        WHEN excluded.last_event_time > endpoints.last_event_time THEN excluded.last_event_time
                        ELSE endpoints.last_event_time
                    END,
                    status = excluded.status
            """
        else:
            sql = """
                INSERT INTO endpoints (
                    endpoint_id, tenant_id, agent_id, hostname, agent_version,
                    os_version, last_seen, last_event_time, status
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (endpoint_id) DO UPDATE SET
                    agent_id = COALESCE(EXCLUDED.agent_id, endpoints.agent_id),
                    hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), endpoints.hostname),
                    agent_version = COALESCE(EXCLUDED.agent_version, endpoints.agent_version),
                    os_version = COALESCE(EXCLUDED.os_version, endpoints.os_version),
                    last_seen = GREATEST(endpoints.last_seen, EXCLUDED.last_seen),
                    last_event_time = COALESCE(
                        GREATEST(endpoints.last_event_time, EXCLUDED.last_event_time),
                        EXCLUDED.last_event_time,
                        endpoints.last_event_time
                    ),
                    status = EXCLUDED.status
            """

        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            if self._is_sqlite:
                cur.executemany(sql, params)
            else:
                from psycopg2.extras import execute_batch
                execute_batch(cur, sql, params, page_size=250)
            conn.commit()
        return len(params)

    def create_detection_alert(
        self,
        *,
        tenant_id: str | uuid.UUID,
        endpoint_id: str | uuid.UUID,
        rule_id: str,
        severity: int,
        title: str,
        source_event_id: str | uuid.UUID | None = None,
        detected_at: Any = None,
        status: str = "new",
        alert_id: str | uuid.UUID | None = None,
    ) -> str:
        if status not in ALERT_STATUSES:
            raise ValueError(f"Unsupported alert status: {status}")
        if not 0 <= int(severity) <= 100:
            raise ValueError("severity must be between 0 and 100")

        aid = coerce_uuid("alert", alert_id) if alert_id else str(uuid.uuid4())
        ten_uuid = coerce_uuid("tenant", tenant_id)
        ep_uuid = coerce_uuid("endpoint", endpoint_id)
        src_uuid = coerce_uuid("event", source_event_id) if source_event_id else None
        det_dt = _utc_dt(detected_at)

        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                INSERT INTO detection_alerts (
                    alert_id, tenant_id, endpoint_id, source_event_id,
                    rule_id, severity, title, status, detected_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    aid,
                    ten_uuid,
                    ep_uuid,
                    src_uuid,
                    rule_id,
                    int(severity),
                    title,
                    status,
                    det_dt.isoformat() if self._is_sqlite else det_dt,
                ),
            )
            conn.commit()
        return aid

    def list_active_alerts(
        self,
        tenant_id: str | uuid.UUID,
        *,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        ten_uuid = coerce_uuid("tenant", tenant_id)
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                SELECT alert_id, tenant_id, endpoint_id, source_event_id,
                       rule_id, severity, title, status, detected_at, created_at, updated_at
                FROM detection_alerts
                WHERE tenant_id = %s
                  AND status IN ('new', 'triaged', 'investigating')
                ORDER BY detected_at DESC, alert_id DESC
                LIMIT %s
                """,
                (ten_uuid, int(limit)),
            )
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def update_alert_status(
        self,
        *,
        tenant_id: str | uuid.UUID,
        alert_id: str | uuid.UUID,
        status: str,
    ) -> bool:
        if status not in ALERT_STATUSES:
            raise ValueError(f"Unsupported alert status: {status}")
        ten_uuid = coerce_uuid("tenant", tenant_id)
        aid = coerce_uuid("alert", alert_id)
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                UPDATE detection_alerts
                SET status = %s, updated_at = CURRENT_TIMESTAMP
                WHERE tenant_id = %s AND alert_id = %s
                """,
                (status, ten_uuid, aid),
            )
            updated = cur.rowcount > 0
            conn.commit()
            return updated

    def create_case(
        self,
        *,
        tenant_id: str | uuid.UUID,
        title: str,
        status: str = "open",
        assigned_to: str | uuid.UUID | None = None,
        case_id: str | uuid.UUID | None = None,
    ) -> str:
        cid = coerce_uuid("case", case_id) if case_id else str(uuid.uuid4())
        ten_uuid = coerce_uuid("tenant", tenant_id)
        assignee = coerce_uuid("user", assigned_to) if assigned_to else None
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                INSERT INTO investigation_cases (case_id, tenant_id, title, status, assigned_to)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (cid, ten_uuid, title, status, assignee),
            )
            conn.commit()
        return cid

    def attach_case_event(
        self,
        *,
        tenant_id: str | uuid.UUID,
        case_id: str | uuid.UUID,
        event_id: str | uuid.UUID,
        endpoint_id: str | uuid.UUID,
        event_time: Any,
    ) -> bool:
        ten_uuid = coerce_uuid("tenant", tenant_id)
        cid = coerce_uuid("case", case_id)
        eid = coerce_uuid("event", event_id)
        ep_uuid = coerce_uuid("endpoint", endpoint_id)
        evt_dt = _utc_dt(event_time)

        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                "SELECT 1 FROM investigation_cases WHERE case_id = %s AND tenant_id = %s",
                (cid, ten_uuid),
            )
            if not cur.fetchone():
                return False
            cur.execute(
                """
                INSERT INTO case_events (case_id, event_id, endpoint_id, event_time)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (case_id, event_id) DO NOTHING
                """,
                (cid, eid, ep_uuid, evt_dt.isoformat() if self._is_sqlite else evt_dt),
            )
            conn.commit()
            return True

    def get_case_events(
        self,
        *,
        tenant_id: str | uuid.UUID,
        case_id: str | uuid.UUID,
        ch_reader: Any = None,
    ) -> list[dict[str, Any]]:
        """Fetch case event pointers from PostgreSQL and optionally hydrate details from ClickHouse."""
        ten_uuid = coerce_uuid("tenant", tenant_id)
        cid = coerce_uuid("case", case_id)
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                SELECT ce.case_id, ce.event_id, ce.endpoint_id, ce.event_time
                FROM case_events ce
                JOIN investigation_cases ic ON ic.case_id = ce.case_id
                WHERE ic.tenant_id = %s AND ce.case_id = %s
                ORDER BY ce.event_time ASC, ce.event_id ASC
                """,
                (ten_uuid, cid),
            )
            cols = [c[0] for c in cur.description]
            refs = [dict(zip(cols, row)) for row in cur.fetchall()]

        if ch_reader is None or not refs:
            return refs

        enriched: list[dict[str, Any]] = []
        for ref in refs:
            evt_dt = _utc_dt(ref["event_time"])
            detail = ch_reader.get_event(
                tenant_id=ten_uuid,
                endpoint_id=str(ref["endpoint_id"]),
                event_id=str(ref["event_id"]),
                start_time=evt_dt.replace(microsecond=0),
                end_time=evt_dt,
                expand_window_seconds=1,
            )
            merged = dict(ref)
            if detail:
                merged["detail"] = detail
            enriched.append(merged)
        return enriched

    def record_archive_manifest(
        self,
        *,
        batch_id: str,
        tenant_id: str | uuid.UUID,
        window_start: Any,
        window_end: Any,
        object_path: str,
        sha256: str,
        event_count: int,
        compressed_bytes: int,
        raw_bytes: int,
        verified: bool = False,
        retention_eligible: bool = False,
    ) -> None:
        ten_uuid = coerce_uuid("tenant", tenant_id)
        ws = _utc_dt(window_start)
        we = _utc_dt(window_end)
        ver_val = (1 if verified else 0) if self._is_sqlite else bool(verified)
        ret_val = (1 if retention_eligible else 0) if self._is_sqlite else bool(retention_eligible)
        ver_at = _utc_dt(None) if verified else None

        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                INSERT INTO archive_manifests (
                    batch_id, tenant_id, window_start, window_end, object_path,
                    sha256, event_count, compressed_bytes, raw_bytes,
                    verified, retention_eligible, verified_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (batch_id) DO UPDATE SET
                    sha256 = EXCLUDED.sha256,
                    event_count = EXCLUDED.event_count,
                    compressed_bytes = EXCLUDED.compressed_bytes,
                    raw_bytes = EXCLUDED.raw_bytes,
                    verified = EXCLUDED.verified,
                    retention_eligible = EXCLUDED.retention_eligible,
                    verified_at = COALESCE(EXCLUDED.verified_at, archive_manifests.verified_at)
                """,
                (
                    batch_id,
                    ten_uuid,
                    ws.isoformat() if self._is_sqlite else ws,
                    we.isoformat() if self._is_sqlite else we,
                    object_path,
                    sha256,
                    int(event_count),
                    int(compressed_bytes),
                    int(raw_bytes),
                    ver_val,
                    ret_val,
                    ver_at.isoformat() if (self._is_sqlite and ver_at) else ver_at,
                ),
            )
            conn.commit()

    def mark_archive_verified(
        self,
        *,
        batch_id: str,
        retention_eligible: bool = True,
    ) -> bool:
        ver_val = 1 if self._is_sqlite else True
        ret_val = (1 if retention_eligible else 0) if self._is_sqlite else bool(retention_eligible)
        now_dt = _utc_dt(None)
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                UPDATE archive_manifests
                SET verified = %s,
                    retention_eligible = %s,
                    verified_at = COALESCE(verified_at, %s)
                WHERE batch_id = %s
                """,
                (
                    ver_val,
                    ret_val,
                    now_dt.isoformat() if self._is_sqlite else now_dt,
                    batch_id,
                ),
            )
            updated = cur.rowcount > 0
            conn.commit()
            return updated

    def list_archive_manifests(
        self,
        *,
        tenant_id: str | uuid.UUID | None = None,
        verified_only: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = %s")
            params.append(coerce_uuid("tenant", tenant_id))
        if verified_only:
            clauses.append("verified = %s")
            params.append(1 if self._is_sqlite else True)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                f"""
                SELECT batch_id, tenant_id, window_start, window_end, object_path,
                       sha256, event_count, compressed_bytes, raw_bytes,
                       verified, retention_eligible, created_at, verified_at
                FROM archive_manifests{where}
                ORDER BY window_start DESC, batch_id DESC
                LIMIT %s
                """,
                tuple(params),
            )
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def list_endpoints(
        self,
        *,
        tenant_id: str | uuid.UUID,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        ten_uuid = coerce_uuid("tenant", tenant_id)
        with self.pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute(
                """
                SELECT endpoint_id, tenant_id, agent_id, hostname, agent_version,
                       os_version, last_seen, last_event_time, status, created_at
                FROM endpoints
                WHERE tenant_id = %s
                ORDER BY last_seen DESC NULLS LAST, endpoint_id ASC
                LIMIT %s
                """,
                (ten_uuid, int(limit)),
            )
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
