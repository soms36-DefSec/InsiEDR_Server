"""Bounded PostgreSQL retention, serialized across API workers (audit L4 + E4).

Periods come from the unified retention policy (``server/storage/retention_policy.py``).

* Partitioned telemetry (``raw_payloads``, ``collector_results``, weekly partitions): retention **drops whole
  partitions** once the partition's upper bound is past the cutoff. There is no ``DELETE`` on these parents; the
  only rows deleted one by one are strays in the ``DEFAULT`` partition. A row therefore lives up to 7 days past its
  period (the rest of its week).
* ``collector_results`` partitions whose week ended more than ``brin_after_days`` ago get a BRIN index on
  ``event_time`` and "cold" autovacuum settings; current and future partitions get "hot" settings.
* ``collector_results.payload_json`` is kept for the hot window only: older partitions are walked in id order
  (bounded batches, progress in ``retention_progress``) and the column is set to NULL. The projected columns
  (migration 023) keep the Log Explorer rows complete.
* Unpartitioned tables (risk events, anomalies, model outputs, features, model scores) are trimmed with bounded
  ``DELETE`` batches; the command audit log is never deleted automatically.

Each drop/delete/update commits independently. Default-partition relocation and attach are atomic and capped; an
oversized conflict is reported, never partly hidden.
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from psycopg2 import sql
from psycopg2.extras import Json

from server.storage.outbox import OutboxRepository
from server.storage.retention_policy import RetentionPolicy

log = logging.getLogger('insiedr.maintenance')
LOCK_ID = 8472911
#: Partitioned parent -> partition key. Kept for callers that import it; periods live in the retention policy.
PARENTS = {'raw_payloads': 'received_at', 'collector_results': 'collector_collected_at'}

#: Per-partition autovacuum settings (L4). Hot partitions take inserts and must keep fresh statistics and a fresh
#: visibility map; cold partitions are append-complete, so autovacuum visits them rarely and slowly (HDD).
HOT_AUTOVACUUM = {
    'autovacuum_vacuum_scale_factor': '0.05',
    'autovacuum_analyze_scale_factor': '0.02',
    'autovacuum_vacuum_insert_scale_factor': '0.05',
}
COLD_AUTOVACUUM = {
    'autovacuum_vacuum_scale_factor': '0.2',
    'autovacuum_analyze_scale_factor': '0.1',
    'autovacuum_vacuum_insert_scale_factor': '0.5',
    'autovacuum_vacuum_cost_delay': '10',
}
BRIN_PAGES_PER_RANGE = 32
BRIN_STATEMENT_TIMEOUT = '300s'
_SAFE_PREDICATE = re.compile(r"^[A-Za-z0-9_(),.'<>= ]+$")


def partition_end(bound):
    """Use catalog bounds, not naming conventions, when deciding to drop data."""
    match = re.search(r"TO\s*\('([^']+)'\)", bound)
    if not match:
        return None
    try:
        value = datetime.fromisoformat(match[1])
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    except ValueError:
        return None


def _limits(cur, statement_timeout=None):
    if statement_timeout is None:
        statement_timeout = os.environ.get('INSIEDR_MAINTENANCE_STATEMENT_TIMEOUT', '120s')
    cur.execute("SET LOCAL lock_timeout = '1s'")
    cur.execute(sql.SQL('SET LOCAL statement_timeout = {}').format(sql.Literal(statement_timeout)))


def _ident(table):
    return sql.Identifier(*table) if isinstance(table, tuple) else sql.Identifier(table)


def delete_batch(conn, table, column, cutoff, batch_size=5000, predicate=None):
    """ctid is only unique within a relation: include tableoid for partitions.

    ``table`` is a name or a (schema, name) tuple. ``predicate`` is a trusted, policy-defined SQL condition.
    """
    extra = sql.SQL('')
    if predicate:
        if not _SAFE_PREDICATE.fullmatch(predicate):
            raise ValueError('Unsafe retention predicate')
        extra = sql.SQL(' AND ') + sql.SQL(predicate)
    with conn.cursor() as cur:
        _limits(cur)
        cur.execute(sql.SQL('''WITH expired AS (
            SELECT tableoid, ctid FROM {} WHERE {} < %s{}
            ORDER BY {} LIMIT %s FOR UPDATE SKIP LOCKED
            ) DELETE FROM {} d USING expired e
              WHERE d.tableoid = e.tableoid AND d.ctid = e.ctid''').format(
                  _ident(table), sql.Identifier(column), extra, sql.Identifier(column),
                  _ident(table)), (cutoff, batch_size))
        count = cur.rowcount
    conn.commit()
    return count


def partitions(conn, parent):
    with conn.cursor() as cur:
        cur.execute('''SELECT n.nspname, c.relname, pg_get_expr(c.relpartbound, c.oid)
            FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE i.inhparent = to_regclass(%s)''', (parent,))
        result = cur.fetchall()
    conn.commit()
    return result


def expired_partitions(children, cutoff):
    """Partitions whose whole range ends at or before ``cutoff`` (DEFAULT and open-ended ranges never qualify)."""
    out = []
    for schema, child, bound in children:
        upper = partition_end(bound or '')
        if upper is not None and upper <= cutoff:
            out.append((schema, child, upper))
    return out


def create_partition(conn, parent, column, start, move_limit=5000):
    end = start + timedelta(days=7)
    name = f'{parent}_w_{start:%Y_%m_%d}'
    children = partitions(conn, parent)
    if any(child == name for _, child, _ in children):
        return True
    defaults = [(schema, child) for schema, child, bound in children if bound == 'DEFAULT']
    if not children:
        return True  # Nonpartitioned test/legacy table.
    try:
        with conn.cursor() as cur:
            _limits(cur)
            # Serialize routing and partition DDL while preserving visibility.
            cur.execute(sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE').format(sql.Identifier(parent)))
            if defaults:
                default = sql.Identifier(*defaults[0])
                cur.execute(sql.SQL('SELECT 1 FROM {} WHERE {} >= %s AND {} < %s LIMIT %s').format(
                    default, sql.Identifier(column), sql.Identifier(column)), (start, end, move_limit + 1))
                if len(cur.fetchall()) > move_limit:
                    conn.rollback()
                    return False
            cur.execute(sql.SQL('CREATE TABLE {} (LIKE {} INCLUDING DEFAULTS INCLUDING CONSTRAINTS)').format(
                sql.Identifier(name), sql.Identifier(parent)))
            if defaults:
                cur.execute(sql.SQL('''WITH moved AS (
                    DELETE FROM {} WHERE {} >= %s AND {} < %s RETURNING *
                    ) INSERT INTO {} SELECT * FROM moved''').format(
                        default, sql.Identifier(column), sql.Identifier(column), sql.Identifier(name)), (start, end))
            cur.execute(sql.SQL('ALTER TABLE {} ATTACH PARTITION {} FOR VALUES FROM (%s) TO (%s)').format(
                sql.Identifier(parent), sql.Identifier(name)), (start, end))
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise


def _reloptions(conn, schema, child):
    with conn.cursor() as cur:
        cur.execute('''SELECT c.reloptions FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s AND c.relname = %s''', (schema, child))
        row = cur.fetchone()
    conn.commit()
    options = {}
    for item in (row[0] if row and row[0] else []):
        key, _, value = str(item).partition('=')
        options[key] = value
    return options


def tune_autovacuum(conn, schema, child, settings):
    """Apply per-partition autovacuum settings when they differ. SHARE UPDATE EXCLUSIVE: reads/writes continue."""
    current = _reloptions(conn, schema, child)
    if all(current.get(k) == v for k, v in settings.items()):
        return False
    assignments = sql.SQL(', ').join(
        sql.SQL('{} = {}').format(sql.SQL(k), sql.SQL(v)) for k, v in sorted(settings.items()))
    with conn.cursor() as cur:
        _limits(cur)
        cur.execute(sql.SQL('ALTER TABLE {} SET ({})').format(sql.Identifier(schema, child), assignments))
    conn.commit()
    return True


def brin_index_name(child):
    return f'{child}_event_time_brin'[:63]


def ensure_brin(conn, schema, child):
    """BRIN on event_time for a cold partition. Builds with one sequential scan and locks only this partition
    against writes (old partitions rarely receive any); reads continue."""
    name = brin_index_name(child)
    with conn.cursor() as cur:
        cur.execute('''SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s AND c.relname = %s''', (schema, name))
        exists = cur.fetchone() is not None
    conn.commit()
    if exists:
        return False
    with conn.cursor() as cur:
        _limits(cur, BRIN_STATEMENT_TIMEOUT)
        cur.execute(sql.SQL('CREATE INDEX IF NOT EXISTS {} ON {} USING brin (event_time) '
                            'WITH (pages_per_range = {})').format(
            sql.Identifier(name), sql.Identifier(schema, child), sql.Literal(BRIN_PAGES_PER_RANGE)))
    conn.commit()
    return True


def _has_column(conn, table, column):
    with conn.cursor() as cur:
        cur.execute('''SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(%s)
            AND attname = %s AND NOT attisdropped''', (table, column))
        found = cur.fetchone() is not None
    conn.commit()
    return found


def _exists(conn, table):
    with conn.cursor() as cur:
        cur.execute('SELECT to_regclass(%s) IS NOT NULL', (table,))
        found = bool(cur.fetchone()[0])
    conn.commit()
    return found


def strip_payload_batch(conn, schema, child, batch_size=5000):
    """NULL ``payload_json`` for the next ``batch_size`` ids of one cold partition. Returns (rows updated, more).

    Walks the partition's primary key (id, collector_collected_at) from the last recorded id, so each batch reads
    only new index pages; progress survives restarts in ``retention_progress``.
    """
    relation = f'{schema}.{child}'
    with conn.cursor() as cur:
        _limits(cur, '60s')
        cur.execute('''SELECT last_id FROM retention_progress WHERE relation = %s AND task = 'payload_json' ''',
                    (relation,))
        row = cur.fetchone()
        last_id = int(row[0]) if row else 0
        cur.execute(sql.SQL('SELECT MAX(id), COUNT(*) FROM (SELECT id FROM {} WHERE id > %s '
                            'ORDER BY id LIMIT %s) s').format(sql.Identifier(schema, child)),
                    (last_id, batch_size))
        upper, seen = cur.fetchone()
        updated = 0
        if upper is not None:
            cur.execute(sql.SQL('UPDATE {} SET payload_json = NULL WHERE id > %s AND id <= %s '
                                'AND payload_json IS NOT NULL').format(sql.Identifier(schema, child)),
                        (last_id, upper))
            updated = cur.rowcount
            last_id = int(upper)
        more = int(seen or 0) >= batch_size
        cur.execute('''INSERT INTO retention_progress (relation, task, last_id, done, updated_at)
            VALUES (%s, 'payload_json', %s, %s, NOW())
            ON CONFLICT (relation, task) DO UPDATE SET last_id = EXCLUDED.last_id, done = EXCLUDED.done,
                updated_at = NOW()''', (relation, last_id, not more))
    conn.commit()
    return updated, more


def _forget_progress(conn, schema, child):
    try:
        with conn.cursor() as cur:
            cur.execute('DELETE FROM retention_progress WHERE relation = %s', (f'{schema}.{child}',))
        conn.commit()
    except Exception:
        conn.rollback()


class MaintenanceWorker:
    def __init__(self, storage, interval_seconds=3600, batch_size=5000,
                 max_batches=1000, batch_pause=0.05, max_run_seconds=120, policy=None):
        if min(interval_seconds, batch_size, max_batches, max_run_seconds) <= 0 or batch_pause < 0:
            raise ValueError('Invalid maintenance limits')
        self.storage, self.interval_seconds = storage, interval_seconds
        self.batch_size, self.max_batches = batch_size, max_batches
        self.batch_pause, self.max_run_seconds = batch_pause, max_run_seconds
        self.outbox_retention_hours = int(os.environ.get('INSIEDR_OUTBOX_RETENTION_HOURS', '24'))
        if self.outbox_retention_hours < 1:
            raise ValueError('Outbox retention must be positive')
        self._policy = policy
        self._stop = threading.Event()
        self._thread = None

    @property
    def policy(self) -> RetentionPolicy:
        return self._policy or RetentionPolicy.from_env()

    def start(self):
        self._thread = threading.Thread(target=self._loop, name='insiedr-maintenance', daemon=True)
        self._thread.start()

    def stop(self, timeout=5):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def is_running(self):
        return bool(self._thread and self._thread.is_alive())

    def _loop(self):
        while not self._stop.wait(60):
            try:
                self.run_once()
            except Exception:
                log.exception('Maintenance failed; inspect maintenance_runs and retry after repair')

    def run_once(self, force=False):
        details = {'deleted': {}, 'dropped': [], 'deferred_partitions': [], 'errors': [],
                   'brin_created': [], 'autovacuum_tuned': [], 'payload_json_stripped': {}, 'skipped_tables': []}
        began = time.monotonic()

        def expired():
            return self._stop.is_set() or time.monotonic() - began >= self.max_run_seconds

        with self.storage.connection() as conn:
            with conn.cursor() as cur:
                cur.execute('SELECT pg_try_advisory_lock(%s)', (LOCK_ID,))
                acquired = cur.fetchone()[0]
            conn.commit()
            if not acquired:
                return {'status': 'busy'}
            try:
                with conn.cursor() as cur:
                    cur.execute('''SELECT finished_at > NOW() - %s * INTERVAL '1 second'
                        FROM maintenance_runs WHERE name = 'retention' ''', (self.interval_seconds,))
                    recent = cur.fetchone()
                    if not force and recent and recent[0]:
                        conn.commit()
                        return {'status': 'not_due'}
                    cur.execute('''INSERT INTO maintenance_runs(name, started_at, status)
                        VALUES ('retention', NOW(), 'running') ON CONFLICT (name)
                        DO UPDATE SET started_at = NOW(), status = 'running' ''')
                conn.commit()
                policy = self.policy
                details['policy'] = {'raw_payloads_pg_days': policy.raw_payloads_pg_days,
                                     'telemetry_pg_days': policy.telemetry_pg_days,
                                     'payload_json_pg_days': policy.payload_json_pg_days,
                                     'risk_events_days': policy.risk_events_days,
                                     'critical_risk_days': policy.critical_risk_days}
                now = datetime.now(timezone.utc)
                live = {}
                for parent, (column, days) in policy.pg_partitioned().items():
                    live[parent] = self._partition_retention(conn, parent, column, now - timedelta(days=days),
                                                             now, details, expired)
                self._partition_upkeep(conn, policy, now, live, details, expired)
                self._row_retention(conn, policy, now, live, details, expired)
                self._strip_payload_json(conn, policy, now, live.get('collector_results') or [], details, expired)
                details['time_budget_exhausted'] = expired()
                status = ('degraded' if details['errors'] or details['deferred_partitions'] or expired()
                          or details.get('tables_with_backlog') else 'ok')
                with conn.cursor() as cur:
                    cur.execute('''UPDATE maintenance_runs SET finished_at = NOW(), status = %s,
                        details_json = %s WHERE name = 'retention' ''', (status, Json(details)))
                conn.commit()
                log.log(logging.WARNING if status != 'ok' else logging.INFO, 'Retention %s: %s', status, details)
                return {'status': status, **details}
            except Exception as exc:
                conn.rollback()
                with conn.cursor() as cur:
                    cur.execute('''UPDATE maintenance_runs SET finished_at = NOW(), status = 'failed',
                        details_json = %s WHERE name = 'retention' ''',
                        (Json({'error': type(exc).__name__}),))
                conn.commit()
                raise
            finally:
                conn.rollback()
                with conn.cursor() as cur:
                    cur.execute('SELECT pg_advisory_unlock(%s)', (LOCK_ID,))
                conn.commit()

    # ------------------------------------------------------------------ partitioned telemetry
    def _partition_retention(self, conn, parent, column, cutoff, now, details, expired):
        """Drop expired partitions, clear expired strays from DEFAULT, pre-create the next weeks.

        Returns the surviving (schema, child, bound) partitions.
        """
        children = partitions(conn, parent)
        doomed = {(s, c) for s, c, _ in expired_partitions(children, cutoff)}
        for schema, child in sorted(doomed):
            if expired():
                break
            try:
                with conn.cursor() as cur:
                    _limits(cur)
                    cur.execute(sql.SQL('DROP TABLE {}').format(sql.Identifier(schema, child)))
                conn.commit()
                details['dropped'].append(child)
                _forget_progress(conn, schema, child)
            except Exception as exc:
                conn.rollback()
                details['errors'].append(f'drop {child}: {type(exc).__name__}')
        dropped = set(details['dropped'])
        survivors = [(s, c, b) for s, c, b in children if c not in dropped]
        # Rows outside every weekly range land in DEFAULT; that is the only place retention deletes row by row.
        for schema, child, bound in survivors:
            if bound != 'DEFAULT':
                continue
            for _ in range(self.max_batches):
                if expired():
                    break
                try:
                    count = delete_batch(conn, (schema, child), column, cutoff, self.batch_size)
                except Exception as exc:
                    conn.rollback()
                    details['errors'].append(f'delete {child}: {type(exc).__name__}')
                    break
                details['deleted'][child] = details['deleted'].get(child, 0) + count
                if count < self.batch_size:
                    break
                self._stop.wait(self.batch_pause)
        monday = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
        for i in range(5):
            if expired():
                break
            start = monday + timedelta(weeks=i)
            try:
                if not create_partition(conn, parent, column, start, self.batch_size):
                    details['deferred_partitions'].append(f'{parent}:{start.date()}')
            except Exception as exc:
                details['errors'].append(f'partition {parent}: {type(exc).__name__}')
        return survivors

    def _partition_upkeep(self, conn, policy, now, live, details, expired):
        """Per-partition autovacuum settings for both parents; BRIN(event_time) on cold collector_results weeks."""
        cold_before = now - timedelta(days=policy.brin_after_days)
        brin_ok = None
        for parent, children in live.items():
            for schema, child, bound in children:
                if expired():
                    return
                upper = partition_end(bound or '')
                cold = upper is not None and upper <= cold_before
                try:
                    if tune_autovacuum(conn, schema, child, COLD_AUTOVACUUM if cold else HOT_AUTOVACUUM):
                        details['autovacuum_tuned'].append(child)
                except Exception as exc:
                    conn.rollback()
                    details['errors'].append(f'autovacuum {child}: {type(exc).__name__}')
                if parent != 'collector_results' or not cold:
                    continue
                if brin_ok is None:
                    brin_ok = _has_column(conn, 'collector_results', 'event_time')
                if not brin_ok:
                    continue
                try:
                    if ensure_brin(conn, schema, child):
                        details['brin_created'].append(child)
                except Exception as exc:
                    conn.rollback()
                    details['errors'].append(f'brin {child}: {type(exc).__name__}')

    # ------------------------------------------------------------------ unpartitioned tables
    def _row_retention(self, conn, policy, now, live, details, expired):
        tables = []
        for table, column, days, predicate in policy.pg_row_tables():
            if not _exists(conn, table):
                if table not in details['skipped_tables']:
                    details['skipped_tables'].append(table)
                continue
            tables.append((table, column, now - timedelta(days=days), predicate))
        # Round-robin to prevent one large backlog starving other tables.
        active = list(tables)
        for _ in range(self.max_batches):
            cycle_deleted = 0
            next_active = []
            for item in active:
                table, column, threshold, predicate = item
                if expired():
                    next_active.extend(i for i in active if i not in next_active)
                    break
                try:
                    count = delete_batch(conn, table, column, threshold, self.batch_size, predicate)
                    cycle_deleted += count
                    details['deleted'][table] = details['deleted'].get(table, 0) + count
                except Exception as exc:
                    conn.rollback()
                    details['errors'].append(f'delete {table}: {type(exc).__name__}')
                    count = 0
                if count:
                    self._stop.wait(self.batch_pause)
                if count == self.batch_size:
                    next_active.append(item)
            active = next_active
            if expired():
                break
            purged = OutboxRepository(self.storage).purge(
                retention_hours=self.outbox_retention_hours, batch_size=self.batch_size)
            details['deleted']['completed_outbox'] = details['deleted'].get('completed_outbox', 0) + purged
            if cycle_deleted + purged == 0:
                break
        details['tables_with_backlog'] = sorted({t for t, _, _, _ in active})

    # ------------------------------------------------------------------ payload_json hot window
    def _strip_payload_json(self, conn, policy, now, children, details, expired):
        """Lowest priority: uses whatever time budget is left, in bounded batches with a pause."""
        cutoff = now - timedelta(days=policy.payload_json_pg_days)
        targets = [(s, c, u) for s, c, u in expired_partitions(children, cutoff)]
        if not targets or expired():
            return
        if not _exists(conn, 'retention_progress'):
            details['skipped_tables'].append('retention_progress')
            return
        for schema, child, _ in sorted(targets, key=lambda t: t[2]):
            for _ in range(self.max_batches):
                if expired():
                    return
                try:
                    updated, more = strip_payload_batch(conn, schema, child, self.batch_size)
                except Exception as exc:
                    conn.rollback()
                    details['errors'].append(f'payload_json {child}: {type(exc).__name__}')
                    break
                if updated:
                    details['payload_json_stripped'][child] = (
                        details['payload_json_stripped'].get(child, 0) + updated)
                    self._stop.wait(self.batch_pause)
                if not more:
                    break
