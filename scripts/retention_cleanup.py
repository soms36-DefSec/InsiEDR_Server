"""Run the same bounded, serialized retention used by the server scheduler."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.config import config
from server.storage.postgres_storage import PostgresStorage
from server.storage.maintenance import MaintenanceWorker


def run_retention_cleanup(batch_size=5000, max_run_seconds=120, ensure_indexes=False):
    storage = PostgresStorage(config.database_dsn, minconn=1, maxconn=2)
    try:
        if ensure_indexes:
            storage.ensure_retention_indexes()
        return MaintenanceWorker(storage, batch_size=batch_size,
                                 max_run_seconds=max_run_seconds).run_once(force=True)
    finally:
        storage.close()


def check_clickhouse_health():
    from server.storage.clickhouse_storage import ClickHouseStorage
    ch = ClickHouseStorage(
        host=config.clickhouse_host,
        port=config.clickhouse_port,
        username=config.clickhouse_user,
        password=config.clickhouse_password,
        database=config.clickhouse_db,
        secure=config.clickhouse_secure,
        ca_cert=config.clickhouse_ca_cert,
        dlq_enabled=False,
    )
    try:
        if not ch.is_connected():
            return {'connected': False}
        res = ch._query(
            "SELECT table, count() AS active_parts, sum(bytes_on_disk) AS bytes_on_disk "
            "FROM system.parts WHERE active AND database = currentDatabase() "
            "GROUP BY table ORDER BY active_parts DESC"
        )
        parts = [
            {'table': str(r[0]), 'active_parts': int(r[1]), 'bytes_on_disk': int(r[2])}
            for r in (getattr(res, 'result_rows', None) or [])
        ]
        return {'connected': True, 'active_parts': parts}
    finally:
        ch.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--batch-size', type=int, default=5000)
    parser.add_argument('--max-run-seconds', type=int, default=120)
    parser.add_argument('--ensure-indexes', action='store_true',
                        help='Verify or build concurrent retention indexes before cleanup')
    parser.add_argument('--check-clickhouse', action='store_true',
                        help='Include ClickHouse active parts and bytes_on_disk summary')
    args = parser.parse_args()
    result = run_retention_cleanup(args.batch_size, args.max_run_seconds, args.ensure_indexes)
    if args.check_clickhouse:
        result['clickhouse'] = check_clickhouse_health()
    print(json.dumps(result, default=str))
    sys.exit(0 if result['status'] == 'ok' else 1)
