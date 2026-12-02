"""Filter/count correctness uses SQL; timing against real PostgreSQL is separate."""
import json
import sqlite3
from contextlib import contextmanager
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg2.pool import PoolError
from psycopg2.errors import QueryCanceled, LockNotAvailable

from server.api.deps import get_storage
from server.api.errors import register_error_handlers
from server.api.v1 import endpoints as endpoints_v1, events as events_v1, system as system_v1
from server.storage.postgres_storage import PostgresStorage, _SQLiteParamAdapter


@pytest.fixture
def database():
    connection = sqlite3.connect(':memory:', check_same_thread=False)
    connection.executescript('''
        CREATE TABLE raw_payloads (payload_id TEXT PRIMARY KEY, username TEXT, received_at TEXT);
        CREATE TABLE collector_results (id INTEGER PRIMARY KEY, payload_id TEXT, agent_id TEXT,
            collector TEXT, collector_collected_at TEXT, hostname TEXT, status TEXT, payload_json TEXT);
        CREATE TABLE risk_events (id INTEGER PRIMARY KEY, payload_id TEXT, risk_level TEXT,
            summary TEXT, correlated_signals_json TEXT, risk_score REAL, created_at TEXT);
        CREATE TABLE normalized_features (payload_id TEXT, feature_name TEXT,
            feature_value_text TEXT, feature_value_numeric REAL);
    ''')
    for i in range(120):
        connection.execute('INSERT INTO raw_payloads VALUES (?, ?, ?)',
                           (str(i), 'alice' if i % 2 else 'bob', '2026-10-07T12:00:00'))
        connection.execute('INSERT INTO collector_results VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                           (i, str(i), 'agent', 'usb-monitor' if i % 2 else 'file-collector',
                            '2026-10-07T11:00:00', f'HOST-{i}', 'tampered' if i % 3 == 0 else 'success',
                            json.dumps({'path': 'needle%_' if i == 3 else 'other'})))
    # Multiple enrichments must never duplicate a telemetry row or affect totals.
    for i in range(3):
        connection.execute('INSERT INTO risk_events VALUES (?, ?, ?, ?, ?, ?, ?)',
                           (i, '3', 'high', f'risk-{i}', '{}', 50 + i, '2026-10-07T12:00:00'))
    connection.commit()

    @contextmanager
    def checkout():
        yield _SQLiteParamAdapter(connection)

    storage = PostgresStorage.__new__(PostgresStorage)
    storage.connection = checkout
    yield storage, connection
    connection.close()


def test_combined_filters_are_applied_before_pagination_and_count(database):
    storage, _ = database
    filters = dict(collector='device', username='ALICE', status='error', include_enrichment=False)
    first = storage.get_telemetry_page(limit=5, **filters)
    second = storage.get_telemetry_page(limit=5, offset=5, **filters)
    assert first['total'] == second['total'] == 20
    assert len(first['logs']) == len(second['logs']) == 5
    assert not {row['id'] for row in first['logs']} & {row['id'] for row in second['logs']}
    assert all(row['status'] == 'tampered' for row in first['logs'])
    assert [row['id'] for row in first['logs']] == [117, 111, 105, 99, 93]


@pytest.mark.parametrize('term,expected', [('HOST-119', 1), ('needle', 1), ('%', 1), ('_', 1),
                                          ("' OR 1=1 --", 0), ('ALICE', 60)])
def test_keyword_search_is_literal_and_covers_host_user_payload(database, term, expected):
    page = database[0].get_telemetry_page(search=term, include_enrichment=False)
    assert page['total'] == expected


def test_timestamp_fallback_and_empty_result(database):
    storage, conn = database
    conn.execute('UPDATE collector_results SET collector_collected_at = NULL WHERE id = 3')
    page = storage.get_telemetry_page(start_time='2026-10-07T11:30:00', include_enrichment=False)
    assert page['total'] == 1
    assert page['logs'][0]['collected_at'] == '2026-10-07T12:00:00'
    page = storage.get_telemetry_page(end_time='2026-10-06', include_enrichment=False)
    assert page['logs'] == [] and page['total'] == 0


def test_cursor_pages_survive_new_rows_and_cover_null_timestamps_without_count(database):
    storage, conn = database
    conn.execute('UPDATE collector_results SET collector_collected_at = NULL WHERE id IN (0, 1)')
    statements = []
    conn.set_trace_callback(statements.append)
    page = storage.get_telemetry_page(limit=7, include_total=False, include_enrichment=False)
    seen = [row['id'] for row in page['logs']]
    conn.execute("INSERT INTO collector_results VALUES (999, '999', 'agent', 'file', '2026-10-08', 'new', 'success', '{}')")
    while page['has_more']:
        page = storage.get_telemetry_page(limit=7, cursor=page['next_cursor'],
                                          include_total=False, include_enrichment=False)
        assert page['total'] is None
        seen.extend(row['id'] for row in page['logs'])
    assert seen == list(range(119, -1, -1))
    assert page['next_cursor'] is None
    assert not any('COUNT(' in sql.upper() for sql in statements)


def test_metadata_search_does_not_scan_payload_and_cursor_binds_filters(database):
    storage, conn = database
    statements = []
    conn.set_trace_callback(statements.append)
    assert storage.get_telemetry_page(search='needle', search_scope='metadata')['total'] == 0
    assert not any('CAST(cr.payload_json' in sql for sql in statements)
    first = storage.get_telemetry_page(limit=2, search_scope='metadata')
    with pytest.raises(ValueError, match='cursor'):
        storage.get_telemetry_page(cursor=first['next_cursor'], search_scope='payload')
    second = storage.get_telemetry_page(limit=2, cursor=first['next_cursor'], search_scope='metadata')
    assert second['total'] == 120
    assert [row['id'] for row in second['logs']] == [117, 116]


@pytest.mark.parametrize('token', ['!', 'W10=', 'bnVsbA=='])
def test_malformed_cursor_rejected_before_query(database, token):
    with pytest.raises(ValueError, match='cursor'):
        database[0].get_telemetry_page(cursor=token)


def test_legacy_enrichment_uses_latest_risk_without_duplicate_rows(database):
    storage, conn = database
    conn.execute("UPDATE collector_results SET payload_json = '{}' WHERE id = 3")
    conn.execute("INSERT INTO normalized_features VALUES ('3', 'observed', NULL, 42)")
    page = storage.get_telemetry_page(search='HOST-3')
    row = next(row for row in page['logs'] if row['id'] == 3)
    assert page['total'] == 11
    assert row['summary'] == 'risk-2'
    assert row['payload'] == {'observed': '42.0'}
    assert 'received_at' in row


def api_client(storage, monkeypatch):
    monkeypatch.setenv('INSIEDR_OPERATOR_API_KEY', 'queries-op-key')
    app = FastAPI()
    app.include_router(events_v1.router)
    app.include_router(endpoints_v1.router)
    app.include_router(system_v1.router)
    register_error_handlers(app)
    app.dependency_overrides[get_storage] = lambda: storage
    return TestClient(app, headers={'Authorization': 'Bearer queries-op-key'})


@pytest.mark.parametrize('payload', [
    {'limit': 1001},
    {'search_scope': 'invalid'},
    {'search': 'x' * 257},
    {'time_range': {'start': 'nonsense'}},
    {'time_range': {'start': '2026-10-08T00:00:00Z', 'end': '2026-10-07T00:00:00Z'}},
    {'time_range': {'start': '2026-01-01T00:00:00Z', 'end': '2026-10-01T00:00:00Z'}},
])
def test_api_rejects_invalid_or_unbounded_queries(payload, monkeypatch):
    storage = Mock()
    assert api_client(storage, monkeypatch).post('/api/v1/events/search', json=payload).status_code == 422


def test_api_normalizes_date_zones_and_returns_cursor_meta(database, monkeypatch):
    from server.api.cache import api_cache
    api_cache.clear()
    storage, _ = database
    response = api_client(storage, monkeypatch).post('/api/v1/events/search', json={
        'time_range': {'start': '2026-10-01T00:00:00Z', 'end': '2026-10-08T00:00:00Z'},
        'filters': {'statuses': ['error']},
        'search': 'HOST',
        'limit': 5,
    })
    assert response.status_code == 200
    body = response.json()
    assert len(body['items']) == 5
    assert body['pagination']['has_more'] is True
    assert body['pagination']['snapshot'].startswith('snap1.')


def test_api_cursor_validation_and_snapshot_stability(database, monkeypatch):
    from server.api.cache import api_cache
    api_cache.clear()
    storage, _ = database
    client = api_client(storage, monkeypatch)
    r1 = client.post('/api/v1/events/search', json={
        'time_range': {'start': '2026-10-01T00:00:00Z', 'end': '2026-10-08T00:00:00Z'},
        'limit': 3,
    })
    assert r1.status_code == 200
    snap = r1.json()['pagination']['snapshot']
    assert client.post('/api/v1/events/search', json={'cursor': 'bad-cursor', 'snapshot': snap}).status_code == 422


@pytest.mark.parametrize('failure', [PoolError, QueryCanceled, LockNotAvailable])
def test_capacity_and_query_timeouts_are_retryable(failure, monkeypatch):
    from server.api.cache import api_cache
    api_cache.clear()
    storage = Mock()
    storage.pg = storage
    storage.ch = None
    storage.telemetry_read_backend = 'postgres'
    storage.connection.side_effect = failure('internal detail')
    response = api_client(storage, monkeypatch).post('/api/v1/events/search', json={'limit': 5})
    assert response.status_code == 503
    assert response.headers['retry-after'] == '2'
    assert 'internal detail' not in response.text


@pytest.mark.parametrize('route,method', [
    ('/api/v1/events/search', 'POST'),
    ('/api/v1/events/watermark', 'GET'),
    ('/api/v1/endpoints', 'GET'),
    ('/api/v1/system/health', 'GET'),
])
def test_dashboard_reads_need_no_credentials(monkeypatch, route, method):
    # One shared dashboard (F6): no login, even with agent auth enforced.
    monkeypatch.setenv('INSIEDR_AUTH_ENFORCED', 'true')
    app = FastAPI()
    app.include_router(events_v1.router)
    app.include_router(endpoints_v1.router)
    app.include_router(system_v1.router)
    register_error_handlers(app)
    response = TestClient(app).request(method, route)
    assert response.status_code not in (401, 403)


def test_search_forwards_http_cancellation_query_id_to_scheduler(database, monkeypatch):
    from server.api.cache import api_cache
    from server.services.query_scheduler import query_scheduler

    api_cache.clear()
    storage, _ = database
    seen_qids: list[str] = []
    original_admit = query_scheduler.admit

    def spy_admit(workload, **kwargs):
        if kwargs.get('query_id'):
            seen_qids.append(kwargs['query_id'])
        return original_admit(workload, **kwargs)

    monkeypatch.setattr(query_scheduler, 'admit', spy_admit)
    res = api_client(storage, monkeypatch).post('/api/v1/events/search', json={
        'time_range': {'start': '2026-10-01T00:00:00Z', 'end': '2026-10-08T00:00:00Z'},
        'limit': 5,
    })
    assert res.status_code == 200
    assert seen_qids and seen_qids[0].startswith('insiedr-http-')
