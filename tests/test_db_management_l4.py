"""Audit L4 (database management on the HDD), E4 (unified retention), F12 (risk events PostgreSQL-first) and F13
(reconciler head-of-line blocking).

No real PostgreSQL or ClickHouse runs here: PostgreSQL is SQLite or a scripted fake connection, ClickHouse is a Mock.
"""
from __future__ import annotations

import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from psycopg2 import sql as pgsql

from server.storage import maintenance as mt
from server.storage.clickhouse_migrations import apply_clickhouse_migrations, migration_settings
from server.storage.clickhouse_storage import ClickHouseStorage
from server.storage.migration_runner import split_sql_statements
from server.storage.outbox import OutboxRepository, RISK_EVENT_ID_NAMESPACE, risk_event_replication_row
from server.storage.postgres_storage import PostgresStorage
from server.storage.reconciler import (
    DATA, TRANSIENT, UNKNOWN, ReplicationReconciler, classify_replication_error, render_replication_metrics,
    replication_stats,
)
from server.storage.repositories.threat_repo import ThreatRepository
from server.storage.retention_policy import RetentionPolicy, clickhouse_ttl_statements

ROOT = Path(__file__).resolve().parents[1]
CH_004 = ROOT / 'server' / 'storage' / 'clickhouse_migrations' / '004_retention_policy_ttl.sql'
PG_024 = ROOT / 'server' / 'storage' / 'migrations' / '024_db_management_l4_pg.sql'

EVENT = {
    'payload_id': 'p-1', 'agent_id': 'agent-1', 'username': 'alice', 'risk_score': 72.5,
    'risk_level': 'HIGH', 'correlated_signals_json': {'hostname': 'lab-01', 'signals': ['usb']},
    'summary': 'USB exfil pattern', 'collected_at': '2026-11-28T10:00:00+00:00',
}


# ---------------------------------------------------------------------------------------------------- F12
def _sqlite_storage(tmp_path, outbox=True):
    db = tmp_path / 'f12.db'
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE agents (agent_id TEXT PRIMARY KEY, hostname TEXT);
        CREATE TABLE risk_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id TEXT, agent_id TEXT, username TEXT,
            risk_score REAL, risk_level TEXT, correlated_signals_json TEXT, summary TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
    """)
    if outbox:
        conn.execute("""CREATE TABLE clickhouse_outbox (
            outbox_id INTEGER PRIMARY KEY AUTOINCREMENT, target_table TEXT, record_json TEXT,
            status TEXT, attempts INTEGER, created_at TIMESTAMP)""")
    conn.commit()
    conn.close()
    return PostgresStorage(connection_factory=lambda: sqlite3.connect(db)), db


def test_f12_risk_event_writes_postgres_row_and_outbox_row_together(tmp_path):
    storage, db = _sqlite_storage(tmp_path)
    storage.save_risk_event(EVENT)
    conn = sqlite3.connect(db)
    (rid, level), = conn.execute('SELECT id, risk_level FROM risk_events').fetchall()
    rows = conn.execute('SELECT target_table, record_json, status FROM clickhouse_outbox').fetchall()
    assert len(rows) == 1 and rows[0][0] == 'risk_events' and rows[0][2] == 'pending'
    record = json.loads(rows[0][1])
    assert record['id'] == str(uuid.uuid5(RISK_EVENT_ID_NAMESPACE, f'risk_events:{rid}'))
    assert record['risk_level'] == 'high' and record['payload_id'] == 'p-1'
    assert json.loads(record['correlated_signals_json'])['hostname'] == 'lab-01'
    assert record['created_at'] == '2026-11-28T10:00:00+00:00'
    # The dashboard list reads the same PostgreSQL row.
    listed = storage.list_risk_events(limit=10)
    assert [r['payload_id'] for r in listed] == ['p-1']


def test_f12_sqlite_without_outbox_table_still_persists(tmp_path):
    storage, db = _sqlite_storage(tmp_path, outbox=False)
    storage.save_risk_event(EVENT)
    assert sqlite3.connect(db).execute('SELECT COUNT(*) FROM risk_events').fetchone()[0] == 1


class _PgCursor:
    def __init__(self, log, fail_on=None):
        self.log, self.fail_on, self.rowcount = log, fail_on, 1

    def execute(self, query, params=None):
        text = ' '.join(str(query).split())
        self.log.append(text)
        if self.fail_on and self.fail_on in text:
            raise RuntimeError('outbox insert refused')

    def fetchone(self):
        return (41, datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc))

    def close(self):
        pass


class _PgConn:
    def __init__(self, log, fail_on=None):
        self.log, self.fail_on = log, fail_on

    def cursor(self):
        return _PgCursor(self.log, self.fail_on)

    def commit(self):
        self.log.append('COMMIT')

    def rollback(self):
        self.log.append('ROLLBACK')

    def close(self):
        pass


def test_f12_postgres_path_orders_row_then_outbox_then_one_commit():
    log = []
    storage = PostgresStorage(connection_factory=lambda: _PgConn(log))
    log.clear()
    storage.save_risk_event(EVENT)
    insert_row = next(i for i, q in enumerate(log) if q.startswith('INSERT INTO risk_events'))
    insert_outbox = next(i for i, q in enumerate(log) if q.startswith('INSERT INTO clickhouse_outbox'))
    commit = log.index('COMMIT')
    assert insert_row < insert_outbox < commit
    assert 'RETURNING id, created_at' in log[insert_row]
    assert log.count('COMMIT') == 1


def test_f12_outbox_failure_rolls_back_the_risk_row_on_postgres():
    log = []
    storage = PostgresStorage(connection_factory=lambda: _PgConn(log, fail_on='INSERT INTO clickhouse_outbox'))
    log.clear()
    with pytest.raises(RuntimeError, match='outbox insert refused'):
        storage.save_risk_event(EVENT)
    assert 'COMMIT' not in log and 'ROLLBACK' in log


def test_f12_clickhouse_failure_cannot_skip_postgres(tmp_path):
    storage, db = _sqlite_storage(tmp_path)
    ch = Mock()
    ch.is_connected.return_value = True
    ch.save_risk_event.side_effect = RuntimeError('ClickHouse down')
    ch.list_risk_events.return_value = [{'payload_id': 'stale-from-clickhouse'}]
    repo = ThreatRepository(storage, ch)
    repo.save_risk_event(EVENT)
    ch.save_risk_event.assert_not_called()  # replication goes through the outbox only
    conn = sqlite3.connect(db)
    assert conn.execute('SELECT COUNT(*) FROM risk_events').fetchone()[0] == 1
    assert conn.execute('SELECT COUNT(*) FROM clickhouse_outbox').fetchone()[0] == 1
    # Dashboard and fleet lists come from PostgreSQL, never the (possibly stale) ClickHouse copy.
    assert [r['payload_id'] for r in repo.list_risk_events()] == ['p-1']
    ch.list_risk_events.assert_not_called()


def test_f12_reconciler_replicates_risk_outbox_rows_with_datetimes():
    ch = ClickHouseStorage(client=Mock(), batch_size=10)
    ch.batcher.stop()
    ch._is_connected = True
    row = risk_event_replication_row(41, EVENT, datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc))
    json.dumps(row)  # stored in clickhouse_outbox.record_json
    ch.replicate_outbox_batch([{'outbox_id': 1, 'target_table': 'risk_events', 'record_json': row,
                                'created_at': datetime.now(timezone.utc), 'attempts': 1}])
    call = ch._client.insert.call_args
    assert call.kwargs['table'] == 'risk_events'
    values = dict(zip(call.kwargs['column_names'], call.kwargs['data'][0]))
    assert values['created_at'] == datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
    assert isinstance(values['correlated_signals_json'], str)
    # Same PostgreSQL id -> same ClickHouse id, so a replay is collapsible.
    assert values['id'] == risk_event_replication_row(41, EVENT)['id']


def test_f12_bad_timestamp_in_risk_outbox_is_a_data_error():
    ch = ClickHouseStorage(client=Mock(), batch_size=10)
    ch.batcher.stop()
    row = dict(risk_event_replication_row(1, EVENT), created_at='not-a-date')
    with pytest.raises(ValueError) as info:
        ch.replicate_outbox_batch([{'outbox_id': 1, 'target_table': 'risk_events', 'record_json': row,
                                    'created_at': None, 'attempts': 1}])
    assert classify_replication_error(info.value) == DATA


# ---------------------------------------------------------------------------------------------------- F13
def _rec(i, attempts=1):
    return {'outbox_id': i, 'target_table': 'risk_events', 'attempts': attempts,
            'created_at': datetime(2026, 1, 1, tzinfo=timezone.utc), 'record_json': {'i': i}}


def _repo(records):
    repo = Mock()
    repo.claim.return_value = records
    repo.renew.return_value = len(records)
    repo.complete.side_effect = lambda token, ids: len(ids)
    repo.quarantine.side_effect = lambda token, ids, error: len(ids)
    return repo


def _poison_ch(poison, error=lambda: ValueError('Code: 53. DB::Exception: Type mismatch')):
    ch = Mock()
    calls = []

    def replicate(records, before_insert=None, max_bytes=None):
        calls.append([r['outbox_id'] for r in records])
        if any(r['outbox_id'] in poison for r in records):
            raise error()
    ch.replicate_outbox_batch.side_effect = replicate
    return ch, calls


@pytest.fixture(autouse=True)
def _reset_stats():
    replication_stats.reset()
    yield
    replication_stats.reset()


def test_f13_bisection_completes_healthy_rows_and_releases_the_poison_row():
    records = [_rec(i) for i in range(1, 9)]
    repo, (ch, calls) = _repo(records), _poison_ch({5})
    worker = ReplicationReconciler(None, ch, outbox=repo, quarantine_after=5)
    assert worker.reconcile_once() == 7
    completed = repo.complete.call_args.args[1]
    assert sorted(completed) == [1, 2, 3, 4, 6, 7, 8]
    repo.quarantine.assert_not_called()  # first attempt: retried later, not quarantined
    released = [c for c in repo.release.call_args_list if c.kwargs.get('ids') == [5]]
    assert len(released) == 1 and released[0].args[2] > 0
    # One poison row in 8 costs 2*log2(8) = 6 extra inserts at most.
    assert len(calls) - 1 <= 6
    assert replication_stats.snapshot()['bisected_batches'] == 1


def test_f13_quarantine_after_n_attempts_with_data_error_and_metric():
    records = [_rec(i, attempts=5) for i in range(1, 5)]
    repo, (ch, _) = _repo(records), _poison_ch({3})
    worker = ReplicationReconciler(None, ch, outbox=repo, quarantine_after=5)
    assert worker.reconcile_once() == 3
    repo.quarantine.assert_called_once()
    token, ids, reason = repo.quarantine.call_args.args
    assert ids == [3] and 'Type mismatch' in reason
    assert worker.total_quarantined == 1
    metrics = render_replication_metrics()
    assert 'insiedr_replication_quarantined_total 1' in metrics
    assert 'insiedr_replication_failures_total{class="data"}' in metrics


def test_f13_single_row_claim_is_quarantined_without_bisection():
    repo, (ch, calls) = _repo([_rec(9, attempts=7)]), _poison_ch({9})
    assert ReplicationReconciler(None, ch, outbox=repo, quarantine_after=5).reconcile_once() == 0
    assert calls == [[9]]
    repo.quarantine.assert_called_once()
    repo.complete.assert_not_called()


@pytest.mark.parametrize('error', [
    TimeoutError('disk busy'), ConnectionResetError('reset by peer'), OSError(28, 'No space left on device'),
    RuntimeError('ClickHouse is unavailable'),
    Exception('Code: 241. DB::Exception: Memory limit (total) exceeded'),
    Exception('Code: 252. DB::Exception: Too many parts (300)'),
    Exception('Code: 159. Timeout exceeded: elapsed 30 seconds'),
])
def test_f13_transient_errors_never_quarantine_or_bisect(error):
    records = [_rec(i, attempts=100) for i in range(1, 5)]
    repo, ch = _repo(records), Mock()
    ch.replicate_outbox_batch.side_effect = error
    with pytest.raises(type(error)):
        ReplicationReconciler(None, ch, outbox=repo, quarantine_after=1).reconcile_once()
    assert ch.replicate_outbox_batch.call_count == 1
    repo.quarantine.assert_not_called()
    repo.complete.assert_not_called()
    repo.release.assert_called_once()
    assert 'ids' not in repo.release.call_args.kwargs  # whole claim, with backoff
    assert classify_replication_error(error) == TRANSIENT


def test_f13_transient_error_during_bisection_keeps_progress_and_releases_rest():
    records = [_rec(i, attempts=50) for i in range(1, 9)]
    repo, ch = _repo(records), Mock()
    outcomes = iter([ValueError('bad row'), None, OSError('connection lost')])

    def replicate(batch, before_insert=None, max_bytes=None):
        outcome = next(outcomes)
        if outcome is not None:
            raise outcome
    ch.replicate_outbox_batch.side_effect = replicate
    with pytest.raises(OSError):
        ReplicationReconciler(None, ch, outbox=repo, quarantine_after=1).reconcile_once()
    assert repo.complete.call_args.args[1] == [1, 2, 3, 4]
    repo.quarantine.assert_not_called()
    released = repo.release.call_args_list[0]
    assert released.kwargs['ids'] == [5, 6, 7, 8]


def test_f13_unknown_errors_are_bisected_but_never_quarantined():
    class Weird(Exception):
        pass
    records = [_rec(i, attempts=99) for i in range(1, 5)]
    repo, (ch, _) = _repo(records), _poison_ch({2}, error=lambda: Weird('???'))
    worker = ReplicationReconciler(None, ch, outbox=repo, quarantine_after=1)
    assert worker.reconcile_once() == 3
    assert classify_replication_error(Weird('???')) == UNKNOWN
    repo.quarantine.assert_not_called()


def test_f13_bisection_budget_defers_untried_rows_without_backoff():
    records = [_rec(i) for i in range(1, 17)]
    repo, (ch, calls) = _repo(records), _poison_ch({1, 16})
    worker = ReplicationReconciler(None, ch, outbox=repo, max_bisect_inserts=2)
    worker.reconcile_once()
    assert len(calls) == 3  # the claim + 2 halves
    deferred = [c for c in repo.release.call_args_list if c.args[1] == 'deferred after bisection']
    assert deferred and deferred[0].args[2] == 0
    repo.complete.assert_not_called()


def test_f13_outbox_release_can_target_part_of_a_claim():
    seen = []

    class Cur:
        def execute(self, q, params):
            seen.append((' '.join(q.split()), params))

        def close(self):
            pass

    class Conn:
        def cursor(self):
            return Cur()

        def commit(self):
            pass

    @contextmanager
    def connection():
        yield Conn()

    repo = OutboxRepository(SimpleNamespace(connection=connection))
    repo.release('tok', ValueError('x'), 4, ids=[7, 8])
    repo.release('tok', ValueError('x'), 4)
    repo.release('tok', ValueError('x'), 4, ids=[])  # nothing to do
    assert len(seen) == 2
    assert 'outbox_id = ANY(%s)' in seen[0][0] and seen[0][1][-1] == [7, 8]
    assert 'ANY' not in seen[1][0]


def test_f13_operations_snapshot_raises_quarantine_alert_without_lag(monkeypatch):
    from server.storage import operations

    monkeypatch.setattr(OutboxRepository, 'metrics', lambda self: {
        'quarantined': {'count': 2, 'oldest_age_seconds': 99999.0, 'max_attempts': 5},
        'pending': {'count': 1, 'oldest_age_seconds': 1.0, 'max_attempts': 1}})

    class BrokenPg:
        _is_sqlite = True

        def connection(self):
            raise RuntimeError('no maintenance table in this test')

    snap = operations.operations_snapshot(BrokenPg(), SimpleNamespace())
    assert 'replication_quarantine' in snap['alerts']
    assert 'replication_lag' not in snap['alerts']
    assert 'replication' in snap


# ---------------------------------------------------------------------------------------------------- E4
def test_e4_defaults_match_the_audit_retention_table():
    p = RetentionPolicy()
    assert (p.raw_payloads_pg_days, p.raw_payloads_ch_days, p.raw_payloads_cold_days) == (14, 30, 90)
    assert (p.telemetry_pg_days, p.telemetry_ch_days, p.telemetry_cold_days) == (30, 90, 365)
    assert (p.risk_events_days, p.critical_risk_days, p.alerts_cold_days) == (180, 365, 1095)
    assert (p.model_scores_days, p.model_scores_cold_days) == (365, 1095)
    assert p.command_audit_days == 365 and p.cold_tier_active is False
    rows = {r['key']: r for r in p.describe()['rows']}
    assert rows['command_audit']['delete'] == 'never automatic'
    assert all(r['cold_status'] == 'not active (E5)' for r in rows.values())


def test_e4_env_overrides_aliases_and_clamps(monkeypatch):
    for name in list(__import__('os').environ):
        if name.startswith('INSIEDR_RETENTION_') or name in ('INSIEDR_PAYLOAD_RETENTION_DAYS',
                                                             'INSIEDR_FEATURE_RETENTION_DAYS'):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('INSIEDR_PAYLOAD_RETENTION_DAYS', '10')         # legacy alias -> raw payloads only
    monkeypatch.setenv('INSIEDR_RETENTION_TELEMETRY_PG_DAYS', '7')
    monkeypatch.setenv('INSIEDR_RETENTION_PAYLOAD_JSON_PG_DAYS', '20')  # clamped to the row's 7 days
    monkeypatch.setenv('INSIEDR_RETENTION_RISK_EVENTS_DAYS', '400')     # critical never shorter
    monkeypatch.setenv('INSIEDR_RETENTION_TELEMETRY_CH_DAYS', 'junk')   # ignored
    p = RetentionPolicy.from_env()
    assert p.raw_payloads_pg_days == 10 and p.telemetry_pg_days == 7
    assert p.payload_json_pg_days == 7
    assert p.critical_risk_days == 400 and p.risk_events_days == 400
    assert p.telemetry_ch_days == 90
    assert p.sources['raw_payloads_pg_days'] == 'env' and p.sources['telemetry_ch_days'] == 'default'


def _normalize(statement):
    return re.sub(r'\s+', ' ', statement).strip().rstrip(';')


def test_e4_clickhouse_migration_004_matches_the_policy_config_block():
    text = CH_004.read_text(encoding='utf-8')
    body = '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('--'))
    file_statements = [_normalize(s) for s in split_sql_statements(body) if s.strip()]
    assert file_statements == [_normalize(s) for s in clickhouse_ttl_statements(RetentionPolicy())]
    assert migration_settings(text) == {'materialize_ttl_after_modify': '0'}


def test_e4_config_to_ttl_mapping_follows_custom_policy():
    p = RetentionPolicy(telemetry_ch_days=60, raw_payloads_ch_days=21, risk_events_days=120, critical_risk_days=400)
    ttls = p.clickhouse_ttls()
    assert ttls['telemetry_events'] == 'toDateTime(timestamp) + toIntervalDay(60)'
    assert ttls['telemetry_events_hourly'] == 'hour + toIntervalDay(60)'
    assert ttls['raw_payloads'] == 'toDateTime(received_at) + toIntervalDay(21)'
    assert ttls['risk_events'].startswith('toDateTime(created_at) + toIntervalDay(400), ')
    assert "toIntervalDay(120) WHERE risk_level != 'critical'" in ttls['risk_events']
    assert "WHERE severity != 'critical'" in ttls['anomalies']
    statements = clickhouse_ttl_statements(p)
    assert 'ALTER TABLE telemetry_events MODIFY TTL toDateTime(timestamp) + toIntervalDay(60)' in statements
    assert 'ALTER TABLE risk_events MODIFY SETTING ttl_only_drop_parts = 1' not in statements
    from server.storage import clickhouse_tiering
    assert clickhouse_tiering.TABLE_RULES['telemetry_events'] == ('timestamp', RetentionPolicy.from_env().telemetry_ch_days)


def test_e4_clickhouse_runner_sends_materialize_ttl_off_with_every_004_statement():
    sent = []
    applied = ['003_telemetry_events_time_order.sql']

    class Client:
        def command(self, statement, settings=None):
            sent.append((statement, settings))

        def query(self, statement, parameters=None, settings=None):
            return SimpleNamespace(result_rows=[[n] for n in applied])

        def insert(self, *, table, data, column_names):
            applied.append(data[0][0])

    from server.storage.clickhouse_migrations import ENDPOINT_EVENTS_MIGRATIONS
    assert apply_clickhouse_migrations(Client(), skip=ENDPOINT_EVENTS_MIGRATIONS) == ['004_retention_policy_ttl.sql']
    alters = [(s, st) for s, st in sent if s.startswith('ALTER TABLE')]
    assert len(alters) == len(clickhouse_ttl_statements())
    assert all(st == {'materialize_ttl_after_modify': '0'} for _, st in alters)


def test_e4_storage_health_reports_policy_and_clickhouse_ttl_drift(monkeypatch):
    from server.api.v1 import system

    expected = RetentionPolicy().clickhouse_ttls()
    rows = [
        ('telemetry_events', 'CREATE TABLE x (a UInt8) ENGINE = ReplacingMergeTree ORDER BY a '
                             f"TTL {expected['telemetry_events']} SETTINGS index_granularity = 8192"),
        ('risk_events', 'CREATE TABLE r (a UInt8) ENGINE = MergeTree ORDER BY a TTL toDateTime(created_at) + '
                        'toIntervalDay(180) SETTINGS index_granularity = 8192'),
    ]
    ch = Mock()
    ch.is_connected.return_value = True
    ch._query.return_value = SimpleNamespace(result_rows=rows)
    for name in ('INSIEDR_RETENTION_TELEMETRY_CH_DAYS', 'INSIEDR_RETENTION_RISK_EVENTS_DAYS',
                 'INSIEDR_RETENTION_CRITICAL_RISK_DAYS'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('INSIEDR_MAINTENANCE_ENABLED', 'true')
    body = system.retention_status(SimpleNamespace(ch=ch), {'retention': {
        'status': 'ok', 'finished_at': None, 'details': {'dropped': ['a', 'b'], 'errors': []}}})
    assert [r['key'] for r in body['rows']] == ['raw_payloads', 'telemetry', 'risk_events', 'model_scores',
                                                'command_audit']
    assert body['cold_tier']['active'] is False
    assert body['maintenance']['enabled'] is True and body['maintenance']['last_dropped_partitions'] == 2
    assert body['clickhouse_ttl']['telemetry_events']['matches'] is True
    assert body['clickhouse_ttl']['risk_events']['matches'] is False  # migration 004 not applied yet
    assert body['clickhouse_ttl']['anomalies']['actual'] is None
    assert 'clickhouse_ttl' not in system.retention_status(SimpleNamespace(ch=None), {})


def test_e4_command_audit_log_is_never_deleted_automatically():
    tables = {t for t, _, _, _ in RetentionPolicy().pg_row_tables()}
    assert 'command_audit_log' not in tables
    assert {'risk_events', 'anomalies', 'model_outputs', 'normalized_features',
            'endpoint_daily_model_scores'} <= tables
    assert not ({'raw_payloads', 'collector_results'} & tables)  # partitioned: partition drops only


# ---------------------------------------------------------------------------------------------------- L4
def _render(obj):
    """Flatten psycopg2 sql.Composed without a database connection."""
    if isinstance(obj, str):
        return obj
    if isinstance(obj, pgsql.Composed):
        return ''.join(_render(part) for part in obj.seq)
    if isinstance(obj, pgsql.SQL):
        return obj.string
    if isinstance(obj, pgsql.Identifier):
        return '.'.join(f'"{s}"' for s in obj.strings)
    if isinstance(obj, pgsql.Literal):
        return repr(obj.wrapped)
    raise TypeError(type(obj))


NOW = datetime.now(timezone.utc)
MONDAY = (NOW - timedelta(days=NOW.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)


def _week(parent, weeks_ago):
    start = MONDAY - timedelta(weeks=weeks_ago)
    end = start + timedelta(days=7)
    return ('public', f'{parent}_w_{start:%Y_%m_%d}',
            f"FOR VALUES FROM ('{start:%Y-%m-%d} 00:00:00+00') TO ('{end:%Y-%m-%d} 00:00:00+00')")


class _MaintCursor:
    def __init__(self, db):
        self.db, self.rowcount, self._result = db, 0, []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass

    def execute(self, query, params=None):
        text = ' '.join(_render(query).split())
        self.db.log.append((text, params))
        self.rowcount, self._result = 0, []
        if 'pg_try_advisory_lock' in text:
            self._result = [(True,)]
        elif 'FROM pg_inherits' in text:
            self._result = list(self.db.children.get(params[0], []))
        elif 'SELECT c.reloptions' in text:
            self._result = [(None,)]
        elif 'FROM pg_attribute' in text:
            self._result = [(1,)]
        elif 'IS NOT NULL' in text and 'to_regclass' in text:
            self._result = [(params[0] in self.db.tables,)]
        elif 'SELECT last_id FROM retention_progress' in text:
            self._result = []
        elif 'SELECT MAX(id), COUNT(*)' in text:
            self._result = [(None, 0)]
        elif text.startswith('SELECT 1 FROM pg_class'):
            self._result = []
        elif 'FROM maintenance_runs' in text:
            self._result = []

    def fetchone(self):
        return self._result[0] if self._result else None

    def fetchall(self):
        return list(self._result)


class _MaintDb:
    def __init__(self, children, tables):
        self.children, self.tables, self.log = children, tables, []

    def cursor(self):
        return _MaintCursor(self)

    def commit(self):
        pass

    def rollback(self):
        pass

    @contextmanager
    def connection(self):
        yield self


def _maintenance_run():
    children = {
        'raw_payloads': [
            ('public', 'raw_payloads_old_data', "FOR VALUES FROM (MINVALUE) TO ('2025-01-06 00:00:00+00')"),
            ('public', 'raw_payloads_default', 'DEFAULT'),
            _week('raw_payloads', 4), _week('raw_payloads', 2), _week('raw_payloads', 1), _week('raw_payloads', 0),
        ],
        'collector_results': [
            ('public', 'collector_results_default', 'DEFAULT'),
            _week('collector_results', 6), _week('collector_results', 3), _week('collector_results', 1),
            _week('collector_results', 0), _week('collector_results', -1),
        ],
    }
    for parent in children:  # future weeks already exist, so create_partition does nothing
        children[parent] += [_week(parent, -i) for i in range(1, 5) if _week(parent, -i) not in children[parent]]
    db = _MaintDb(children, tables={'risk_events', 'anomalies', 'model_outputs', 'normalized_features',
                                    'retention_progress'})
    result = mt.MaintenanceWorker(db, batch_pause=0, policy=RetentionPolicy()).run_once(force=True)
    return db, result


def test_l4_retention_drops_whole_partitions_and_never_deletes_from_parents():
    db, result = _maintenance_run()
    dropped = set(result['dropped'])

    def gone(parent, weeks_ago, days):
        # A week goes only once its whole range (end = Monday weeks_ago + 7 days) is past the cutoff.
        return MONDAY - timedelta(weeks=weeks_ago) + timedelta(days=7) <= NOW - timedelta(days=days)

    assert 'raw_payloads_old_data' in dropped
    for weeks_ago in (4, 2, 1, 0):  # raw_payloads: 14 days
        assert (_week('raw_payloads', weeks_ago)[1] in dropped) == gone('raw_payloads', weeks_ago, 14)
    for weeks_ago in (6, 3, 1, 0):  # collector_results: 30 days
        assert (_week('collector_results', weeks_ago)[1] in dropped) == gone('collector_results', weeks_ago, 30)
    assert _week('raw_payloads', 4)[1] in dropped and _week('collector_results', 6)[1] in dropped
    assert _week('raw_payloads', 1)[1] not in dropped and _week('collector_results', 3)[1] not in dropped
    deletes = [q for q, _ in db.log if q.startswith('WITH expired AS')]
    for parent in ('raw_payloads', 'collector_results'):
        assert not any(f'FROM "{parent}" WHERE' in q for q in deletes), parent
    assert any('FROM "public"."collector_results_default" WHERE' in q for q in deletes)
    assert not any('command_audit' in q for q, _ in db.log)
    assert 'endpoint_daily_model_scores' in result['skipped_tables']
    assert result['status'] == 'ok', result['errors']


def test_l4_risk_retention_keeps_critical_rows_longer():
    db, _ = _maintenance_run()
    risk = [(q, p) for q, p in db.log if q.startswith('WITH expired AS') and '"risk_events"' in q]
    assert len(risk) == 2
    ordinary = next(p for q, p in risk if "<> 'critical'" in q)
    everything = next(p for q, p in risk if "<> 'critical'" not in q)
    assert abs((NOW - ordinary[0]).days - 180) <= 1
    assert abs((NOW - everything[0]).days - 365) <= 1


def test_l4_brin_and_autovacuum_per_partition():
    db, result = _maintenance_run()
    brin = [q for q, _ in db.log if 'USING brin (event_time)' in q]
    cold_week = _week('collector_results', 3)[1]
    assert result['brin_created'] == [cold_week] and len(brin) == 1
    assert 'pages_per_range = 32' in brin[0]
    # Last week (ended < 7 days ago) and the current week stay without BRIN; raw_payloads never gets one.
    assert not any(_week('collector_results', 1)[1] in q for q in brin)
    alters = {q.split('"')[3]: q for q, _ in db.log if q.startswith('ALTER TABLE') and ' SET (' in q}
    assert 'autovacuum_vacuum_cost_delay = 10' in alters[cold_week]
    assert 'autovacuum_vacuum_scale_factor = 0.05' in alters[_week('collector_results', 0)[1]]
    assert 'autovacuum_vacuum_scale_factor = 0.05' in alters[_week('raw_payloads', 0)[1]]
    # Dropped partitions are not tuned.
    assert _week('collector_results', 6)[1] not in alters


def test_l4_payload_json_kept_for_hot_window_only():
    db, _ = _maintenance_run()
    probes = [p for q, p in db.log if q.startswith('SELECT MAX(id), COUNT(*)')]
    walked = {q.split('"')[3] for q, _ in db.log if q.startswith('SELECT MAX(id), COUNT(*)')}
    # 14-day payload_json window: only the surviving collector_results week that ended >14 days ago.
    assert walked == {_week('collector_results', 3)[1]}
    assert probes and probes[0] == (0, 5000)


def test_l4_strip_payload_batch_advances_cursor():
    log = []

    class Cur(_MaintCursor):
        def execute(self, query, params=None):
            text = ' '.join(_render(query).split())
            log.append((text, params))
            self.rowcount, self._result = 0, []
            if 'SELECT last_id' in text:
                self._result = [(100,)]
            elif 'SELECT MAX(id), COUNT(*)' in text:
                self._result = [(150, 2)]
            elif text.startswith('UPDATE'):
                self.rowcount = 2

    class Conn:
        def cursor(self):
            return Cur(None)

        def commit(self):
            pass

    updated, more = mt.strip_payload_batch(Conn(), 'public', 'collector_results_w_2026_10_05', batch_size=2)
    assert (updated, more) == (2, True)
    update = next((q, p) for q, p in log if q.startswith('UPDATE'))
    assert 'SET payload_json = NULL' in update[0] and 'payload_json IS NOT NULL' in update[0]
    assert update[1] == (100, 150)
    progress = next(p for q, p in log if q.startswith('INSERT INTO retention_progress'))
    assert progress == ('public.collector_results_w_2026_10_05', 150, False)


def test_l4_delete_batch_rejects_unsafe_predicates():
    with pytest.raises(ValueError):
        mt.delete_batch(None, 'risk_events', 'created_at', NOW, predicate="1=1; DROP TABLE agents")


def test_l4_postgres_migration_024_is_well_formed():
    text = PG_024.read_text(encoding='utf-8')
    statements = [s for s in split_sql_statements(text) if re.sub(r'--[^\n]*', '', s).strip()]
    bodies = [' '.join(re.sub(r'--[^\n]*', '', s).split()) for s in statements]
    assert bodies[0] == "SET LOCAL lock_timeout = '5s'"
    assert 'DROP INDEX IF EXISTS idx_collector_results_payload_json_part' in bodies
    assert 'DROP INDEX IF EXISTS idx_collector_results_payload_json' in bodies
    assert any(b.startswith('CREATE TABLE IF NOT EXISTS retention_progress') for b in bodies)
    assert not any('CONCURRENTLY' in b for b in bodies)  # the runner wraps each file in one transaction
    assert PG_024.name.endswith('_pg.sql')
    numbers = [p.name[:3] for p in PG_024.parent.glob('*.sql')]
    assert numbers.count('024') == 1 and max(numbers) >= '024'


def test_l4_clickhouse_migration_004_is_well_formed():
    text = CH_004.read_text(encoding='utf-8')
    body = '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('--'))
    statements = [s.strip() for s in split_sql_statements(body) if s.strip()]
    assert statements and all(s.startswith('ALTER TABLE ') for s in statements)
    assert not any(re.search(r'\b(DROP|DELETE|TRUNCATE|MATERIALIZE)\b', s) for s in statements)
    assert sorted(p.name[:3] for p in CH_004.parent.glob('*.sql'))[-1] == '004'


def test_l4_no_server_query_depends_on_the_dropped_gin_index():
    """jsonb_path_ops serves only @>, @? and @@; payload search uses CAST(... AS TEXT) LIKE instead."""
    offenders = []
    for path in (ROOT / 'server').rglob('*.py'):
        text = path.read_text(encoding='utf-8', errors='ignore')
        if re.search(r"payload_json\s*(@>|@\?|@@)|jsonb_path_(exists|match)\s*\(\s*\w*\.?payload_json", text):
            offenders.append(str(path))
    assert offenders == []
