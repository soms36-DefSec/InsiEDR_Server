"""Leased at-least-once replication with synchronous batch acknowledgements.

Ambiguous network failures can replay rows; read-side deduplication remains
required with the legacy MergeTree schema.

Head-of-line blocking (audit F13): when a claimed batch fails with an error that is not transient, the batch is
bisected so healthy rows still complete. A single row that keeps failing with a *data* error (bad value, type
mismatch, unsupported target) is quarantined after ``quarantine_after`` attempts. Transient errors (connection,
timeout, memory or disk pressure, "unavailable") release the whole claim with a backoff and never quarantine.
Errors that cannot be classified are bisected and retried, but never quarantined: only a recognised data error
moves a row aside.
"""
from __future__ import annotations

import logging
import os
import random
import re
import socket
import threading
import time
import uuid

from server.storage.outbox import OutboxRepository

logger = logging.getLogger('insiedr.storage.reconciler')

TRANSIENT, DATA, UNKNOWN = 'transient', 'data', 'unknown'

# ClickHouse server error codes. Transient: the same insert can succeed later without changing the row.
_TRANSIENT_CH_CODES = frozenset({
    3,     # UNEXPECTED_END_OF_FILE
    159,   # TIMEOUT_EXCEEDED
    164,   # READONLY
    202,   # TOO_MANY_SIMULTANEOUS_QUERIES
    209,   # SOCKET_TIMEOUT
    210,   # NETWORK_ERROR
    236,   # ABORTED
    241,   # MEMORY_LIMIT_EXCEEDED
    242,   # TABLE_IS_READ_ONLY
    243,   # NOT_ENOUGH_SPACE
    252,   # TOO_MANY_PARTS
    285,   # TOO_FEW_LIVE_REPLICAS
    319,   # UNKNOWN_STATUS_OF_INSERT
    394,   # QUERY_WAS_CANCELLED
    425,   # SYSTEM_ERROR
    439,   # CANNOT_SCHEDULE_TASK
    1000,  # POCO_EXCEPTION (network layer)
})
# Data errors: the row itself is wrong; retrying the same bytes fails the same way.
_DATA_CH_CODES = frozenset({
    6,     # CANNOT_PARSE_TEXT
    16,    # NO_SUCH_COLUMN_IN_TABLE
    26,    # CANNOT_PARSE_QUOTED_STRING
    27,    # CANNOT_PARSE_INPUT_ASSERTION_FAILED
    36,    # BAD_ARGUMENTS
    38,    # CANNOT_PARSE_DATE
    41,    # CANNOT_PARSE_DATETIME
    43,    # ILLEGAL_TYPE_OF_ARGUMENT
    53,    # TYPE_MISMATCH
    69,    # ARGUMENT_OUT_OF_BOUND
    70,    # CANNOT_CONVERT_TYPE
    72,    # CANNOT_PARSE_NUMBER
    117,   # INCORRECT_DATA
    130,   # CANNOT_READ_ARRAY_FROM_TEXT
    131,   # TOO_LARGE_STRING_SIZE
    321,   # VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE
    349,   # CANNOT_INSERT_NULL_IN_ORDINARY_COLUMN
    376,   # CANNOT_PARSE_UUID
    377,   # ILLEGAL_SYNTAX_FOR_DATA_TYPE
})
_CODE_RE = re.compile(r'\bCode:\s*(\d+)')
_TRANSIENT_NAMES = frozenset({
    'OperationalError', 'InterfaceError', 'ConnectTimeout', 'ReadTimeout', 'ConnectTimeoutError',
    'ReadTimeoutError', 'NewConnectionError', 'MaxRetryError', 'ProtocolError',
})
_TRANSIENT_TEXT = ('unavailable', 'timed out', 'timeout', 'connection', 'too many parts', 'memory limit',
                   'not enough space', 'disk busy', 'temporarily', 'broken pipe', 'reset by peer')


def classify_replication_error(exc: BaseException) -> str:
    """Return ``transient`` (retry the whole claim later), ``data`` (the row is bad) or ``unknown``.

    Only ``data`` errors may quarantine a row. Connection, timeout, memory and disk errors are always transient,
    whatever the attempt count.
    """
    match = _CODE_RE.search(str(exc))
    if match:
        code = int(match.group(1))
        if code in _TRANSIENT_CH_CODES:
            return TRANSIENT
        if code in _DATA_CH_CODES:
            return DATA
    if isinstance(exc, (ConnectionError, TimeoutError, socket.timeout, OSError, MemoryError)):
        return TRANSIENT
    if type(exc).__name__ in _TRANSIENT_NAMES:
        return TRANSIENT
    text = str(exc).lower()
    if any(marker in text for marker in _TRANSIENT_TEXT):
        return TRANSIENT
    if isinstance(exc, (ValueError, TypeError, KeyError, OverflowError)) or \
            type(exc).__name__ in ('DataError', 'ProgrammingError'):
        return DATA
    return UNKNOWN


class OutboxLeaseLost(RuntimeError):
    """The claim's lease was lost or shutdown was requested: stop touching this claim."""


class ReplicationStats:
    """Process-wide replication counters, rendered on /internal/metrics (F13)."""

    def __init__(self):
        self._lock = threading.Lock()
        self.reset()

    def reset(self):
        with self._lock:
            self.completed = 0
            self.quarantined = 0
            self.bisected_batches = 0
            self.bisect_inserts = 0
            self.failures = {TRANSIENT: 0, DATA: 0, UNKNOWN: 0}
            self.last_quarantine_at = None
            self.last_quarantine_error = None

    def add(self, **counts):
        with self._lock:
            for key, value in counts.items():
                setattr(self, key, getattr(self, key) + value)

    def failure(self, kind):
        with self._lock:
            self.failures[kind] = self.failures.get(kind, 0) + 1

    def quarantine(self, count, reason):
        with self._lock:
            self.quarantined += count
            self.last_quarantine_at = time.time()
            self.last_quarantine_error = reason[:200]

    def snapshot(self):
        with self._lock:
            return {'completed': self.completed, 'quarantined': self.quarantined,
                    'bisected_batches': self.bisected_batches, 'bisect_inserts': self.bisect_inserts,
                    'failures': dict(self.failures), 'last_quarantine_at': self.last_quarantine_at,
                    'last_quarantine_error': self.last_quarantine_error}


replication_stats = ReplicationStats()


def render_replication_metrics() -> str:
    snap = replication_stats.snapshot()
    lines = [
        '# HELP insiedr_replication_rows_completed_total Outbox rows confirmed in ClickHouse by this process.',
        '# TYPE insiedr_replication_rows_completed_total counter',
        f"insiedr_replication_rows_completed_total {snap['completed']}",
        '# HELP insiedr_replication_quarantined_total Outbox rows moved to clickhouse_outbox_quarantine (F13).',
        '# TYPE insiedr_replication_quarantined_total counter',
        f"insiedr_replication_quarantined_total {snap['quarantined']}",
        '# HELP insiedr_replication_bisected_batches_total Claimed batches split to isolate failing rows.',
        '# TYPE insiedr_replication_bisected_batches_total counter',
        f"insiedr_replication_bisected_batches_total {snap['bisected_batches']}",
        '# HELP insiedr_replication_bisect_inserts_total Extra inserts spent isolating failing rows.',
        '# TYPE insiedr_replication_bisect_inserts_total counter',
        f"insiedr_replication_bisect_inserts_total {snap['bisect_inserts']}",
        '# HELP insiedr_replication_failures_total Failed replication inserts by error class.',
        '# TYPE insiedr_replication_failures_total counter',
    ]
    for kind, count in sorted(snap['failures'].items()):
        lines.append(f'insiedr_replication_failures_total{{class="{kind}"}} {count}')
    return '\n'.join(lines) + '\n'


def _backoff(rows):
    attempts = max((int(r.get('attempts') or 1) for r in rows), default=1)
    return min(300, 2 ** min(attempts, 8)) * random.uniform(0.8, 1.2)


class ReplicationReconciler:
    def __init__(self, postgres_storage, clickhouse_storage, poll_interval=5.0,
                 batch_size=128, purge_every_n_cycles=100, max_batch_size=1024,
                 max_batch_bytes=8 * 1024 * 1024, lease_seconds=120,
                 outbox_retention_hours=24, outbox=None, quarantine_after=None,
                 max_bisect_inserts=None):
        if quarantine_after is None:
            quarantine_after = int(os.environ.get('INSIEDR_OUTBOX_QUARANTINE_AFTER', '5'))
        if max_bisect_inserts is None:
            max_bisect_inserts = int(os.environ.get('INSIEDR_OUTBOX_MAX_BISECT_INSERTS', '32'))
        if min(poll_interval, batch_size, purge_every_n_cycles, max_batch_bytes,
               lease_seconds, outbox_retention_hours, quarantine_after,
               max_bisect_inserts) <= 0 or max_batch_size < batch_size:
            raise ValueError('Invalid reconciler limits')
        self.pg, self.ch = postgres_storage, clickhouse_storage
        self.outbox = outbox if outbox is not None else OutboxRepository(self.pg)
        self.poll_interval, self.batch_size = poll_interval, batch_size
        self.max_batch_size, self.max_batch_bytes = max_batch_size, max_batch_bytes
        self.lease_seconds = lease_seconds
        self.outbox_retention_hours = outbox_retention_hours
        self.purge_every_n_cycles = purge_every_n_cycles
        self.quarantine_after = quarantine_after
        # Every bisection step is one more synchronous insert (one more ClickHouse part); cap them so a batch
        # full of bad rows cannot turn one cycle into hundreds of tiny inserts on the HDD.
        self.max_bisect_inserts = max_bisect_inserts
        self._claim_size = batch_size
        self._stop_event = threading.Event()
        self._thread = None
        self._cycle_count = 0
        self._running = False
        self.last_success_at = None
        self.last_error = None
        self.total_completed = 0
        self.total_quarantined = 0

    def is_running(self):
        return bool(self._thread and self._thread.is_alive())

    def start(self):
        if self.is_running():
            return
        self._running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name='insiedr-ch-reconciler', daemon=True)
        self._thread.start()

    def stop(self, timeout=5.0):
        self._running = False
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout)
        if self.is_running():
            logger.warning('Reconciler still finishing an insert; unfinished claims remain recoverable')

    def reconcile_once(self):
        if self.ch is None:
            return 0
        if not self.ch.is_connected():
            self.ch._init_connection()
            if not self.ch.is_connected():
                raise RuntimeError('ClickHouse is unavailable')
            self.ch.ensure_schema()
            self.ch.batcher.start()
        token = uuid.uuid4().hex
        pending = self.outbox.claim(token, self._claim_size, self.lease_seconds, self.max_batch_bytes)
        if not pending:
            self._claim_size = self.batch_size
            return 0
        heartbeat_stop, lost = threading.Event(), threading.Event()

        def keep_lease():
            while not heartbeat_stop.wait(self.lease_seconds / 3):
                try:
                    if self.outbox.renew(token, self.lease_seconds) != len(pending):
                        lost.set()
                        return
                except Exception:
                    lost.set()
                    logger.exception('Outbox lease renewal failed')
                    return

        def check_lease():
            if lost.is_set() or self._stop_event.is_set():
                raise OutboxLeaseLost('Outbox ownership lost or shutdown requested')

        heartbeat = threading.Thread(target=keep_lease, name='outbox-lease', daemon=True)
        heartbeat.start()
        started = time.monotonic()
        try:
            try:
                self.ch.replicate_outbox_batch(pending, before_insert=check_lease,
                                               max_bytes=self.max_batch_bytes)
                good, bad, untried, abort = pending, [], [], None
            except OutboxLeaseLost:
                raise
            except Exception as exc:
                kind = classify_replication_error(exc)
                replication_stats.failure(kind)
                if kind == TRANSIENT:
                    raise
                good, bad, untried, abort = self._bisect(pending, exc, check_lease)
            completed = 0
            if good:
                check_lease()
                completed = self.outbox.complete(token, [r['outbox_id'] for r in good])
                if completed != len(good):
                    raise RuntimeError('Outbox completion rejected an expired or replaced claim')
                self.total_completed += completed
                replication_stats.add(completed=completed)
                self.last_success_at = time.time()
                self._advance_replicated_watermarks(good)
            if bad or untried or abort is not None:
                self._settle_failures(token, bad, untried, abort)
                self._claim_size = self.batch_size
                if abort is not None:
                    raise abort
                return completed
            self.last_error = None
            if len(pending) == self._claim_size and time.monotonic() - started < self.poll_interval:
                self._claim_size = min(self.max_batch_size, self._claim_size * 2)
            else:
                self._claim_size = max(self.batch_size, self._claim_size // 2)
            return completed
        except Exception as exc:
            self.last_error = type(exc).__name__
            # A transient failure cannot tell a poison record from an HDD/network outage, so the whole claim stays
            # pending (released with backoff) and nothing is quarantined. Rows this claim already completed or
            # settled are no longer held by the token, so the release does not touch them.
            self.outbox.release(token, exc, _backoff(pending))
            self._claim_size = self.batch_size
            raise
        finally:
            heartbeat_stop.set()
            heartbeat.join(timeout=5)

    def _bisect(self, pending, first_error, check_lease):
        """Split a failed claim until the failing rows are isolated (F13).

        Returns ``(good, bad, untried, abort)``: rows that were inserted, ``(row, error)`` pairs for single rows
        that failed, rows left untried because the insert budget ran out, and the transient or lease error that
        stopped the search (``None`` when it finished). Only segments known to fail are split, so one poison row in
        a batch of n costs about 2*log2(n) extra inserts.
        """
        replication_stats.add(bisected_batches=1)
        good, bad, untried = [], [], []
        stack = [(list(pending), first_error)]
        inserts = 0
        while stack:
            segment, error = stack.pop()
            if len(segment) == 1:
                bad.append((segment[0], error))
                continue
            middle = len(segment) // 2
            for half in (segment[:middle], segment[middle:]):
                if inserts >= self.max_bisect_inserts:
                    untried.extend(half)
                    continue
                inserts += 1
                replication_stats.add(bisect_inserts=1)
                try:
                    self.ch.replicate_outbox_batch(half, before_insert=check_lease,
                                                   max_bytes=self.max_batch_bytes)
                    good.extend(half)
                except Exception as exc:
                    kind = classify_replication_error(exc)
                    if not isinstance(exc, OutboxLeaseLost):
                        replication_stats.failure(kind)
                    if isinstance(exc, OutboxLeaseLost) or kind == TRANSIENT:
                        # An outage looks like every segment failing: stop, keep what succeeded, return the rest.
                        done = {r['outbox_id'] for r in good}
                        remaining = [r for r in pending if r['outbox_id'] not in done]
                        return good, [], remaining, exc
                    stack.append((half, exc))
        logger.warning('Replication batch of %d rows bisected with %d inserts: %d ok, %d failing, %d deferred',
                       len(pending), inserts, len(good), len(bad), len(untried))
        return good, bad, untried, None

    def _settle_failures(self, token, bad, untried, abort):
        """Quarantine rows that keep failing with a data error; release everything else with a backoff."""
        if abort is not None:
            rows = [r for r, _ in bad] + list(untried)
            self.outbox.release(token, abort, _backoff(rows), ids=[r['outbox_id'] for r in rows])
            self.last_error = type(abort).__name__
            return
        for row, error in bad:
            attempts = int(row.get('attempts') or 1)
            if classify_replication_error(error) == DATA and attempts >= self.quarantine_after:
                reason = f'{type(error).__name__}: {error}'
                moved = self.outbox.quarantine(token, [row['outbox_id']], reason)
                if moved:
                    self.total_quarantined += moved
                    replication_stats.quarantine(moved, reason)
                    logger.error('Quarantined outbox row %s (%s) after %d attempts: %s',
                                 row['outbox_id'], row.get('target_table'), attempts, reason[:500])
                    continue
            self.outbox.release(token, error, _backoff([row]), ids=[row['outbox_id']])
        if untried:
            # Not known to be bad; a fresh claim retries them right away.
            self.outbox.release(token, 'deferred after bisection', 0, ids=[r['outbox_id'] for r in untried])
        if bad:
            self.last_error = type(bad[0][1]).__name__

    def _advance_replicated_watermarks(self, pending: list[dict]) -> None:
        """Advance contiguous ClickHouse replicated watermarks per tenant after outbox ack."""
        if self.pg is None or not callable(getattr(self.pg, 'connection', None)):
            return
        try:
            from contextlib import closing
            from server.storage.watermark import compute_contiguous_replicated_seq
            from server.security.tenant_scope import DEFAULT_TENANT_ID, normalize_tenant_id

            tenants = set()
            for r in pending:
                val = r.get('record_json') or {}
                tid = r.get('tenant_id') or (val.get('_tenant_id') if isinstance(val, dict) else None)
                tenants.add(normalize_tenant_id(tid) if tid else DEFAULT_TENANT_ID)
            for tid in tenants:
                seq = compute_contiguous_replicated_seq(self.pg, tid)
                if seq > 0:
                    with self.pg.connection() as conn, closing(conn.cursor()) as cur:
                        cur.execute(
                            """
                            INSERT INTO soc_ingest_watermarks (tenant_id, committed_seq, replicated_seq, updated_at)
                            VALUES (%s, %s, %s, CURRENT_TIMESTAMP)
                            ON CONFLICT (tenant_id) DO UPDATE SET
                                replicated_seq = GREATEST(soc_ingest_watermarks.replicated_seq, EXCLUDED.replicated_seq),
                                updated_at = CURRENT_TIMESTAMP
                            """,
                            (tid, seq, seq),
                        )
                        conn.commit()
        except Exception:
            pass

    def _run_loop(self):
        fail_open = os.environ.get('INSIEDR_REPLICATION_REDIS_REQUIRED', 'false').lower() not in ('1', 'true', 'yes')
        while not self._stop_event.is_set():
            requested = self._claim_size
            try:
                from server.api.snapshots import workload_slot
                with workload_slot('replication', fail_open=fail_open) as allowed:
                    if not allowed:
                        self._stop_event.wait(self.poll_interval)
                        continue
                    count = self.reconcile_once()
                self._cycle_count += 1
                if self._cycle_count % self.purge_every_n_cycles == 0:
                    self.outbox.purge(self.outbox_retention_hours)
                # Even catch-up yields disk time; no unbounded tight insert loop.
                self._stop_event.wait(self.poll_interval if count < requested else 0.25)
            except Exception as exc:
                self.last_error = type(exc).__name__
                logger.exception('Replication cycle failed; uncompleted records remain recoverable')
                self._stop_event.wait(self.poll_interval)
