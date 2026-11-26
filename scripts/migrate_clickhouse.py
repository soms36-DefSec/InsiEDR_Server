"""CLI entrypoint for applying and verifying ClickHouse endpoint_events migrations."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.config import config
from server.storage.clickhouse_migrations import (
    apply_clickhouse_migrations,
    verify_clickhouse_objects,
)
from server.storage.clickhouse_storage import ClickHouseStorage


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default=config.clickhouse_db)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()

    if args.dry_run:
        pending = apply_clickhouse_migrations(None, database=args.database, dry_run=True)
        print(json.dumps({"database": args.database, "dry_run": True, "migrations": pending}))
        return 0

    ch = ClickHouseStorage(
        host=config.clickhouse_host,
        port=config.clickhouse_port,
        username=config.clickhouse_user,
        password=config.clickhouse_password,
        database=args.database,
        secure=config.clickhouse_secure,
        ca_cert=config.clickhouse_ca_cert,
        dlq_enabled=False,
    )
    try:
        if not ch.is_connected():
            print(json.dumps({"ok": False, "error": "ClickHouse unavailable"}))
            return 1
        applied = [] if args.verify_only else apply_clickhouse_migrations(ch._client, database=args.database)
        status = verify_clickhouse_objects(ch._client, database=args.database)
        ok = all(status.values())
        print(json.dumps({"ok": ok, "database": args.database, "applied": applied, "objects": status}))
        return 0 if ok else 1
    finally:
        ch.close()


if __name__ == "__main__":
    raise SystemExit(main())
