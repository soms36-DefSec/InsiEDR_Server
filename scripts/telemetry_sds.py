"""Explicit offline SDS migration and ClickHouse policy activation."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.config import config
from server.storage.archive_objects import objects_from_environment
from server.storage.clickhouse_storage import ClickHouseStorage
from server.storage.clickhouse_tiering import configure_tiering
from server.storage.postgres_storage import PostgresStorage
from server.storage.telemetry_archive import PostgresArchive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("migrate-archive", "tier-clickhouse"))
    parser.add_argument("--offline", action="store_true", help="Confirm all backend writers are stopped")
    parser.add_argument("--apply", action="store_true", help="Confirm backups and authorize the change")
    parser.add_argument("--limit", type=int, default=100, help="Maximum legacy chunks per invocation")
    args = parser.parse_args()
    if not args.offline or not args.apply:
        parser.error("Stop backend writers, verify backups, then pass --offline --apply")
    if not 1 <= args.limit <= 10000:
        parser.error("--limit must be between 1 and 10000")

    if args.operation == "tier-clickhouse":
        ch = ClickHouseStorage(host=config.clickhouse_host, port=config.clickhouse_port,
                               username=config.clickhouse_user, password=config.clickhouse_password,
                               database=config.clickhouse_db, secure=config.clickhouse_secure,
                               ca_cert=config.clickhouse_ca_cert, dlq_enabled=False)
        try:
            if not ch.is_connected():
                raise RuntimeError("ClickHouse is unavailable")
            print(json.dumps({"tiered_tables": configure_tiering(ch._client)}))
        finally:
            ch.close()
        return

    objects = objects_from_environment()
    if objects is None:
        parser.error("migrate-archive requires INSIEDR_ARCHIVE_BACKEND=s3")
    if not config.database_dsn:
        parser.error("migrate-archive requires an explicit PostgreSQL DSN")
    pg = PostgresStorage(config.database_dsn)
    try:
        if pg._is_sqlite:
            raise RuntimeError("SDS migration requires PostgreSQL")
        archive = PostgresArchive(pg, objects=objects)
        archive.ensure_schema()
        count = archive.migrate_legacy(limit=args.limit)
        with pg.connection() as conn, closing(conn.cursor()) as cur:
            cur.execute("SELECT count(*) FROM telemetry_archive_chunks WHERE data IS NOT NULL")
            remaining = cur.fetchone()[0]
        print(json.dumps({"migrated_chunks": count, "remaining_bytea_chunks": remaining}))
    finally:
        pg.close()


if __name__ == "__main__":
    main()
