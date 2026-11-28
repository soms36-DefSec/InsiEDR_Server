#!/bin/sh
# E1: nightly InsiEDR backup.
#   - PostgreSQL: pg_dump -Fc streamed out of the db container to $BACKUP_DIR/postgres/
#   - ClickHouse: BACKUP DATABASE ... TO File('/backups/...'); compose mounts ${INSIEDR_BACKUP_DIR}/clickhouse
#     at /backups (deploy/clickhouse/backups.xml allows that path)
#   - Config: .env and TLS/key material, mode 0600, to $BACKUP_DIR/config/
# Each kind keeps the newest $KEEP copies. Run from cron or deploy/systemd/insiedr-backup.timer.
#
# Usage: BACKUP_DIR=/mnt/backup/insiedr KEEP=7 sh scripts/ops/backup.sh
# BACKUP_DIR must be on a different disk from the Docker volumes, and should equal INSIEDR_BACKUP_DIR in .env
# so the ClickHouse archives land next to the PostgreSQL dumps. Restore: scripts/ops/restore.md.
set -eu

cd "$(dirname "$0")/../.."

BACKUP_DIR="${BACKUP_DIR:-${INSIEDR_BACKUP_DIR:-}}"
KEEP="${KEEP:-7}"
DC="${DOCKER_COMPOSE:-docker compose}"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

[ -n "$BACKUP_DIR" ] || die "set BACKUP_DIR (a directory on a different disk)"
case "$KEEP" in ''|*[!0-9]*) die "KEEP must be a positive integer";; esac
[ "$KEEP" -ge 1 ] || die "KEEP must be at least 1"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
umask 077
mkdir -p "$BACKUP_DIR/postgres" "$BACKUP_DIR/config"

# Keep the newest $KEEP files matching a glob in a host directory.
rotate_host() {
    dir="$1"; pattern="$2"
    # shellcheck disable=SC2012
    ls -1t "$dir"/$pattern 2>/dev/null | tail -n +"$((KEEP + 1))" | while IFS= read -r old; do
        log "rotate: removing $old"
        rm -f -- "$old"
    done
}

# ---------------------------------------------------------------- PostgreSQL
pg_file="$BACKUP_DIR/postgres/insiedr-$STAMP.dump"
trap 'rm -f -- "$pg_file.partial"' EXIT
log "postgres: pg_dump -Fc -> $pg_file"
$DC exec -T db sh -c 'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc -Z 6' > "$pg_file.partial"
# Reading the archive's table of contents catches a truncated dump.
$DC exec -T db pg_restore --list < "$pg_file.partial" > /dev/null || die "postgres dump failed verification"
mv -- "$pg_file.partial" "$pg_file"
trap - EXIT
log "postgres: done ($(du -h "$pg_file" | cut -f1))"
rotate_host "$BACKUP_DIR/postgres" 'insiedr-*.dump'

# ---------------------------------------------------------------- ClickHouse
ch_name="insiedr_analytics-$STAMP.zip"
$DC exec -T clickhouse test -w /backups \
    || die "clickhouse cannot write /backups; run: install -d -o 101 -g 101 \"\$INSIEDR_BACKUP_DIR/clickhouse\""
log "clickhouse: BACKUP DATABASE -> /backups/$ch_name"
$DC exec -T -e CH_BACKUP_NAME="$ch_name" clickhouse sh -ec '
    db="${CLICKHOUSE_DB:-insiedr_analytics}"
    query=$(printf "BACKUP DATABASE %s TO File(\047/backups/%s\047)" "$db" "$CH_BACKUP_NAME")
    exec clickhouse-client --user "${CLICKHOUSE_USER:-default}" --password "$CLICKHOUSE_PASSWORD" --query "$query"
' > /dev/null
log "clickhouse: done"
$DC exec -T -e KEEP="$KEEP" clickhouse sh -c '
    ls -1t /backups/insiedr_analytics-*.zip 2>/dev/null | tail -n +"$((KEEP + 1))" | while IFS= read -r old; do
        echo "rotate: removing clickhouse:$old"
        rm -f -- "$old"
    done
'

# ---------------------------------------------------------------- Config and keys
set --
for path in .env nginx/certs data/keys keys; do
    [ -e "$path" ] && set -- "$@" "$path"
done
if [ "$#" -gt 0 ]; then
    cfg_file="$BACKUP_DIR/config/insiedr-config-$STAMP.tar.gz"
    tar -czf "$cfg_file" "$@"
    log "config: $* -> $cfg_file"
    rotate_host "$BACKUP_DIR/config" 'insiedr-config-*.tar.gz'
fi

log "backup complete"
