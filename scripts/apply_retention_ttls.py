"""Re-apply ClickHouse TTLs from the unified retention policy (audit E4).

ClickHouse migration 004 sets the TTLs for the default policy. After changing an INSIEDR_RETENTION_*_CH_DAYS (or
risk/critical) value in .env, run this once so ClickHouse follows the same config block as the PostgreSQL
maintenance worker:

    docker compose exec backend python scripts/apply_retention_ttls.py --dry-run
    docker compose exec backend python scripts/apply_retention_ttls.py

Every ALTER is sent with materialize_ttl_after_modify = 0, so it is metadata-only: existing parts pick the new rule
up at their next merge instead of being rewritten now (HDD-friendly). Tables that do not exist are skipped.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.storage.retention_policy import RetentionPolicy, clickhouse_ttl_statements  # noqa: E402

_TABLE = re.compile(r'^ALTER TABLE (\w+) ')


def apply(client, policy: RetentionPolicy, dry_run: bool = False) -> dict:
    existing = {str(r[0]) for r in client.query(
        'SELECT name FROM system.tables WHERE database = currentDatabase()').result_rows}
    applied, skipped = [], []
    for statement in clickhouse_ttl_statements(policy):
        table = _TABLE.match(statement).group(1)
        if table not in existing:
            skipped.append(table)
            continue
        if not dry_run:
            client.command(statement, settings={'materialize_ttl_after_modify': 0})
        applied.append(statement)
    return {'dry_run': dry_run, 'applied': applied, 'skipped_missing_tables': sorted(set(skipped))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dry-run', action='store_true', help='Print the statements without running them')
    args = parser.parse_args()
    from server.config import config
    from server.storage.clickhouse_storage import ClickHouseStorage

    ch = ClickHouseStorage(host=config.clickhouse_host, port=config.clickhouse_port,
                           username=config.clickhouse_user, password=config.clickhouse_password,
                           database=config.clickhouse_db, secure=config.clickhouse_secure,
                           ca_cert=config.clickhouse_ca_cert, dlq_enabled=False)
    try:
        if not ch.is_connected():
            print(json.dumps({'error': 'ClickHouse is not reachable'}))
            return 1
        print(json.dumps(apply(ch._client, RetentionPolicy.from_env(), args.dry_run), indent=2))
        return 0
    finally:
        ch.close()


if __name__ == '__main__':
    sys.exit(main())
