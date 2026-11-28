"""Authenticated operational snapshot; no payloads or credentials are returned."""
from __future__ import annotations

import os
import shutil
import time
import threading
import logging
from pathlib import Path

from server.config import config
from server.storage.outbox import OutboxRepository


class OperationsMonitor:
    """Sample once a minute and log alert transitions without log flooding."""
    def __init__(self, storage, app_state):
        self.storage, self.state = storage, app_state
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._run, name='insiedr-operations', daemon=True)
        self._thread.start()

    def stop(self, timeout=20):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def _run(self):
        previous = None
        while not self._stop.wait(60):
            try:
                with self.state.operations_lock:
                    snapshot = operations_snapshot(self.storage, self.state)
                    self.state.operations_snapshot = snapshot
                current = tuple(snapshot['alerts'])
                if current != previous:
                    logging.getLogger('insiedr.operations').log(
                        logging.WARNING if current else logging.INFO, 'Operational alerts: %s', current)
                previous = current
            except Exception:
                logging.getLogger('insiedr.operations').exception('Operational sampling failed')


def operations_snapshot(storage, app_state):
    alerts, result = [], {}
    pg = getattr(storage, 'pg', storage)
    try:
        result['outbox'] = OutboxRepository(pg).metrics()
        # Quarantined rows are parked on purpose; they must not hold the lag alert on forever.
        oldest = max((v['oldest_age_seconds'] for k, v in result['outbox'].items() if k != 'quarantined'),
                     default=0)
        if oldest > float(os.environ.get('INSIEDR_OUTBOX_ALERT_SECONDS', '300')):
            alerts.append('replication_lag')
        # Audit F13: a quarantined row is not replicated until an operator inspects and replays or discards it.
        if int((result['outbox'].get('quarantined') or {}).get('count') or 0):
            alerts.append('replication_quarantine')
        with pg.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT status, started_at, finished_at, details_json FROM maintenance_runs WHERE name = 'retention'")
            row = cur.fetchone()
            result['retention'] = dict(zip(('status', 'started_at', 'finished_at', 'details'), row)) if row else None
        if row and row[0] in ('failed', 'degraded'):
            alerts.append('retention_requires_attention')
        if os.environ.get('INSIEDR_MAINTENANCE_ENABLED', 'false').lower() in ('true', '1', 'yes'):
            interval = float(os.environ.get('INSIEDR_MAINTENANCE_INTERVAL_SECONDS', '3600'))
            if not row or not row[2] or time.time() - row[2].timestamp() > interval * 2:
                alerts.append('retention_overdue')
    except Exception as exc:
        result['database_metrics_error'] = type(exc).__name__
        alerts.append('database_metrics_unavailable')
    try:
        from server.storage.reconciler import replication_stats
        result['replication'] = replication_stats.snapshot()
    except Exception:
        pass
    workers = {}
    for name in ('reconciler', 'maintenance_worker', 'task_queue_worker'):
        worker = getattr(app_state, name, None)
        thread = getattr(worker, '_thread', None)
        workers[name] = {'configured': worker is not None, 'alive': bool(thread and thread.is_alive())}
        if worker is not None and not workers[name]['alive']:
            alerts.append(f'{name}_stopped')
    if getattr(storage, 'ch', None) is not None and not workers['reconciler']['configured']:
        alerts.append('reconciler_missing')
    if not workers['task_queue_worker']['configured']:
        alerts.append('task_worker_missing')
    result['workers'] = workers
    path = Path(config.dlq_dir)
    try:
        probe = path if path.exists() else path.parent
        usage = shutil.disk_usage(probe)
        used = 100 * usage.used / usage.total
        result['local_disk'] = {'used_percent': round(used, 1), 'free_bytes': usage.free,
                                'scope': 'DLQ filesystem only; monitor database volumes on their host'}
        if used >= 75:
            alerts.append('local_disk_critical' if used >= 80 else 'local_disk_warning')
        files, size, truncated = 0, 0, False
        if path.is_dir():
            for entry in path.iterdir():
                if entry.suffix not in ('.jsonl', '.replaying', '.tmp'):
                    continue
                if files >= 10000:
                    truncated = True
                    break
                try:
                    size += entry.stat().st_size
                    files += 1
                except FileNotFoundError:
                    pass  # Concurrent replay.
        result['dlq'] = {'files': files, 'bytes': size, 'truncated': truncated}
        if files:
            alerts.append('dlq_pending')
    except OSError as exc:
        result['disk_metrics_error'] = type(exc).__name__
        alerts.append('disk_metrics_unavailable')

    ch = getattr(storage, 'ch', None)
    if ch is not None and getattr(ch, 'is_connected', lambda: False)() and hasattr(ch, '_query'):
        try:
            parts_res = ch._query(
                "SELECT table, count() AS active_parts, sum(bytes_on_disk) AS bytes_on_disk "
                "FROM system.parts WHERE active AND database = currentDatabase() "
                "GROUP BY table ORDER BY active_parts DESC LIMIT 20"
            )
            parts = [
                {'table': str(r[0]), 'active_parts': int(r[1]), 'bytes_on_disk': int(r[2])}
                for r in (getattr(parts_res, 'result_rows', None) or [])
            ]
            merges_res = ch._query(
                "SELECT count() AS running_merges, max(elapsed) AS max_elapsed FROM system.merges"
            )
            m_row = (getattr(merges_res, 'result_rows', None) or [(0, 0.0)])[0]
            result['clickhouse'] = {
                'active_parts_by_table': parts,
                'max_active_parts': max((p['active_parts'] for p in parts), default=0),
                'running_merges': int(m_row[0] or 0),
                'max_merge_elapsed_seconds': round(float(m_row[1] or 0.0), 2),
            }
            max_parts_limit = int(os.environ.get('INSIEDR_CH_MAX_ACTIVE_PARTS_ALERT', '300'))
            if result['clickhouse']['max_active_parts'] > max_parts_limit:
                alerts.append('clickhouse_parts_high')
        except Exception as exc:
            result['clickhouse_metrics_error'] = type(exc).__name__

    if pg is not None and getattr(pg, '_is_sqlite', None) is False:
        try:
            with pg.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT relname, n_live_tup, n_dead_tup "
                    "FROM pg_stat_user_tables ORDER BY n_dead_tup DESC LIMIT 10"
                )
                tables = [
                    {'table': str(r[0]), 'live_tuples': int(r[1] or 0), 'dead_tuples': int(r[2] or 0)}
                    for r in cur.fetchall()
                ]
                cur.execute("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), '0/0')::bigint")
                wal_row = cur.fetchone()
                result['postgres_health'] = {
                    'top_dead_tuple_tables': tables,
                    'wal_lsn_bytes': int(wal_row[0]) if wal_row and wal_row[0] is not None else None,
                }
        except Exception as exc:
            result['postgres_metrics_error'] = type(exc).__name__

    result.update(ok=not alerts, alerts=alerts, checked_at=time.time())
    return result
