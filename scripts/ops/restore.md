# InsiEDR restore runbook (E1)

Backups come from `scripts/ops/backup.sh`:

| What | Where | Format |
|---|---|---|
| PostgreSQL (authoritative store) | `$BACKUP_DIR/postgres/insiedr-<UTC>.dump` | `pg_dump -Fc` |
| ClickHouse (analytics copy) | `$INSIEDR_BACKUP_DIR/clickhouse/insiedr_analytics-<UTC>.zip`, `/backups/...` inside the container | ClickHouse `BACKUP` |
| `.env`, TLS certificates, keys | `$BACKUP_DIR/config/insiedr-config-<UTC>.tar.gz` | tar, mode 0600 |

Restore PostgreSQL first. It is the source of truth: the outbox re-replicates rows that ClickHouse is missing.

## One-time setup

1. Mount a second disk (for example at `/mnt/backup`), then set `INSIEDR_BACKUP_DIR=/mnt/backup/insiedr` in `.env`.
2. Run `sudo install -d -o 101 -g 101 /mnt/backup/insiedr/clickhouse` (ClickHouse runs as UID 101).
3. Run `docker compose up -d clickhouse` to pick up the `/backups` mount and `deploy/clickhouse/backups.xml`.
4. Install `deploy/systemd/insiedr-backup.{service,timer}`, or use the cron line in the timer file.

## 1. Stop writers

```sh
docker compose stop nginx backend
```

## 2. PostgreSQL

```sh
DUMP=/mnt/backup/insiedr/postgres/insiedr-<UTC>.dump
docker compose cp "$DUMP" db:/tmp/restore.dump
docker compose exec db sh -c 'dropdb -U "$POSTGRES_USER" --if-exists "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" -j 2 --no-owner /tmp/restore.dump'
docker compose exec db rm -f /tmp/restore.dump
```

To check a dump without touching the live database, restore it into another database with
`createdb ... insiedr_restore_check`.

## 3. ClickHouse

```sh
NAME=insiedr_analytics-<UTC>.zip
docker compose exec clickhouse sh -c 'clickhouse-client --user "${CLICKHOUSE_USER:-default}" --password "$CLICKHOUSE_PASSWORD" \
  --query "DROP DATABASE IF EXISTS ${CLICKHOUSE_DB:-insiedr_analytics} SYNC"'
docker compose exec -e NAME="$NAME" clickhouse sh -c 'clickhouse-client --user "${CLICKHOUSE_USER:-default}" --password "$CLICKHOUSE_PASSWORD" \
  --query "RESTORE DATABASE ${CLICKHOUSE_DB:-insiedr_analytics} FROM File('"'"'/backups/$NAME'"'"')"'
```

If ClickHouse can't be restored, leave the database empty and start the stack. Live data comes back
through the outbox, and older history can be backfilled with `scripts/migrate_pg_to_clickhouse.py`.

## 4. Config (new VM only)

```sh
tar -xzf /mnt/backup/insiedr/config/insiedr-config-<UTC>.tar.gz -C /opt/insiedr
```

## 5. Start and verify

```sh
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1/api/health/live
```

On the Grafana "InsiEDR Pipeline" dashboard, the outbox backlog should drain and the ingest rate should recover.
