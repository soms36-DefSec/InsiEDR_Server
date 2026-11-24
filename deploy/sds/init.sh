#!/bin/sh
set -eu

: "${SDS_ROOT_USER:?Set SDS_MINIO_ROOT_USER}"
: "${SDS_ROOT_PASSWORD:?Set SDS_MINIO_ROOT_PASSWORD}"
: "${SDS_ARCHIVE_ACCESS_KEY:?Set SDS_ARCHIVE_ACCESS_KEY}"
: "${SDS_ARCHIVE_SECRET_KEY:?Set SDS_ARCHIVE_SECRET_KEY}"
: "${SDS_CLICKHOUSE_ACCESS_KEY:?Set SDS_CLICKHOUSE_ACCESS_KEY}"
: "${SDS_CLICKHOUSE_SECRET_KEY:?Set SDS_CLICKHOUSE_SECRET_KEY}"
[ "$SDS_ROOT_USER" != "$SDS_ARCHIVE_ACCESS_KEY" ]
[ "$SDS_ROOT_USER" != "$SDS_CLICKHOUSE_ACCESS_KEY" ]
[ "$SDS_ARCHIVE_ACCESS_KEY" != "$SDS_CLICKHOUSE_ACCESS_KEY" ]

attempt=0
until mc alias set local http://minio:9000 "$SDS_ROOT_USER" "$SDS_ROOT_PASSWORD" >/dev/null 2>&1 &&
      mc ls local >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 30 ] || { echo "MinIO did not become ready" >&2; exit 1; }
    sleep 2
done
mc mb --ignore-existing local/insiedr-archive local/insiedr-clickhouse
mc admin policy create local insiedr-archive /bootstrap/archive-policy.json
mc admin policy create local insiedr-clickhouse /bootstrap/clickhouse-policy.json
mc admin user add local "$SDS_ARCHIVE_ACCESS_KEY" "$SDS_ARCHIVE_SECRET_KEY" >/dev/null
mc admin user add local "$SDS_CLICKHOUSE_ACCESS_KEY" "$SDS_CLICKHOUSE_SECRET_KEY" >/dev/null
attach_policy() {
    if ! result=$(mc admin policy attach local "$1" --user "$2" 2>&1); then
        case "$result" in
            *"no net effect"*|*"already attached"*) ;;
            *) echo "SDS policy attachment failed for $1" >&2; exit 1 ;;
        esac
    fi
}
attach_policy insiedr-archive "$SDS_ARCHIVE_ACCESS_KEY"
attach_policy insiedr-clickhouse "$SDS_CLICKHOUSE_ACCESS_KEY"
