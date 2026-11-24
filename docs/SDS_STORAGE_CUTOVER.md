# SDS cutover for InsiEDR telemetry

## Storage boundaries

| Data | Destination | Commit boundary |
|---|---|---|
| Live v3 acceptance | Existing encrypted local acceptance journal | The existing journal commit remains the acknowledgement boundary. |
| Active analytics | ClickHouse MergeTree on the existing local `default` volume | ClickHouse keeps its current accepted-part semantics and uses the durable journal and outbox as configured. |
| Older ClickHouse parts | S3 disk on volume `cold` under the `telemetry_sds` policy | Seven-day MOVE TTL. Ordinary SELECTs read both volumes. The v3 source table has no DELETE TTL. Existing legacy DELETE TTL durations are preserved. |
| v3 archive manifest, state, totals and collector indexes | PostgreSQL | Commit the S3 object key and checksum after successful readback. New S3 archive writes leave the legacy `data` column NULL. |
| v3 archive chunk bodies | Separate S3 bucket and prefix | Upload deterministic compressed bytes, read them back, and verify checksum, decompression limits, and record count. |
| Failed archive uploads | Bounded encrypted SQLite queue on a persistent local volume | SQLite FULL commits and authenticated encryption. Failed uploads and full queues stop archival and preserve the ClickHouse source. |

The ClickHouse S3 disk and the v3 archive have different owners and lifecycle rules. ClickHouse disk metadata remains on the existing ClickHouse persistent volume. Back it up consistently with the bucket, and keep identifiers and credentials for each bucket distinct. Production SDS should be a redundant MinIO deployment or Ceph RGW with TLS, redundancy, scoped credentials, monitoring, and provider-managed encryption at rest. The single-node MinIO profile is for local validation and staging rehearsal. Retain the previous runtime dotenv and credentials outside Git.

## 1. Inventory, back up, and rehearse

- Identify the active ingestion plane. This migration targets `telemetry_archive_chunks.data` in the v3 path. PostgreSQL still holds operational metadata and any legacy ingestion tables required by the current deployment. If v3 has never been enabled, follow the existing v3 backfill instructions and retain the verified marker, journal path and persisted journal key before enabling it.
- Back up PostgreSQL and ClickHouse, including ClickHouse's local disk metadata, and verify restoration. Record old archive chunk/day counts, PostgreSQL relation/TOAST size, ClickHouse partition row counts, and free local disk space. Stop **all** backend writers for the migration commands and verify the journal and outbox are in the intended state.
- Give the SDS queue and the acceptance journal persistent storage. Keep the same journal directory, volume, and key for an existing v3 installation. The supplied SDS overlay mounts the default container path and starts one worker. Set `SDS_JOURNAL_VOLUME` to the existing bind mount or approved volume source. Check ownership for UID 10001. Do not start a fresh v3 journal in place of an existing one.
- Set distinct `SDS_ARCHIVE_ACCESS_KEY` / `SDS_ARCHIVE_SECRET_KEY` and `SDS_CLICKHOUSE_ACCESS_KEY` / `SDS_CLICKHOUSE_SECRET_KEY` pairs. Set `INSIEDR_SDS_QUEUE_KEY` to a persistent, independently generated base64-encoded 32-byte key. The queue defaults to 512 MiB of encrypted payload accounting. Reserve additional disk for SQLite rollback journals, file allocation overhead, and the acceptance journal's own headroom.

## 2. Provision buckets, then install the ClickHouse policy

For the local Compose profile, set separate `SDS_MINIO_ROOT_USER` and `SDS_MINIO_ROOT_PASSWORD` credentials. Start the service and run the initializer synchronously. It creates separate buckets and users without publishing either MinIO port.

```sh
docker compose --profile sds up -d minio
docker compose --profile sds run --rm minio-init
```

For external MinIO/Ceph, provision buckets and equivalent scoped policies externally and skip those two commands. Set `SDS_ARCHIVE_ENDPOINT` to the HTTPS service base URL, `SDS_ARCHIVE_BUCKET` to the archive bucket, and `SDS_CLICKHOUSE_ENDPOINT` to the ClickHouse bucket URL including a dedicated prefix and trailing slash. Allow the approved endpoint from the ClickHouse egress network in your firewall. Keep the archive bucket and prefix stable across releases because its object keys are referenced by existing manifests.

Render the overlay without dumping credentials, start the updated ClickHouse instance when ready, and rebuild the backend image that contains the migration tooling.

```sh
docker compose -f docker-compose.yml -f docker-compose.sds.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.sds.yml up -d --no-deps clickhouse
docker compose -f docker-compose.yml -f docker-compose.sds.yml build backend
docker compose -f docker-compose.yml -f docker-compose.sds.yml run --rm --no-deps backend python scripts/telemetry_sds.py tier-clickhouse --offline --apply
```

The policy keeps the original volume name `default` for compatibility when an existing MergeTree table changes policy. Seven-day MOVE TTLs are applied only to the known telemetry tables. The tool refuses custom TTLs or storage policies and disables automatic full-table TTL materialization for the change. After staged verification, let normal background processes schedule moves or move small batches of old parts during a controlled window. Monitor `system.parts` and `system.storage_policies` and compare counts for selected partitions before and after. If v3's table is created only after this step, rerun the tiering command while writers are offline.

## 3. Move existing PostgreSQL archive bodies in batches

```sh
docker compose -f docker-compose.yml -f docker-compose.sds.yml run --rm --no-deps backend python scripts/telemetry_sds.py migrate-archive --offline --apply --limit 100
```

Repeat until `remaining_bytea_chunks` is zero. The command verifies each existing body locally, PUTs and verifies it remotely, then uses a guarded PostgreSQL update to publish its pointer and set the old body to NULL. Existing and new manifests can be read together while a migration is incomplete. Repeating a completed batch does not duplicate manifest rows. Verify day counts, representative historical query ranges and individual events, plus a backup restore that includes both object bodies and PostgreSQL manifests.

```sql
SELECT count(*) FILTER (WHERE data IS NOT NULL) AS legacy_chunks,
       count(*) FILTER (WHERE object_key IS NOT NULL AND data IS NULL) AS s3_chunks,
       count(*) FILTER (WHERE object_key IS NULL AND data IS NULL) AS missing_bodies
FROM telemetry_archive_chunks;

SELECT pg_size_pretty(pg_total_relation_size('telemetry_archive_chunks')) AS archive_relation_size;
```

PostgreSQL may retain already allocated pages after the update. Run normal vacuum/analyze and measure TOAST and relation sizes. Schedule an appropriate table rewrite only if filesystem space must be returned promptly, with backups, lock/space estimates, and an approved maintenance window.

## 4. Start and validate the SDS-backed application

```sh
docker compose -f docker-compose.yml -f docker-compose.sds.yml up -d backend nginx
docker compose -f docker-compose.yml -f docker-compose.sds.yml ps
```

Run v3 only when its existing migration gates are satisfied. Verify agent acceptance, current telemetry, range queries spanning moved ClickHouse parts, historical archive reads, and count/ID equivalence. Exercise the following failures before deploying to production.

1. Disconnect SDS during a chunk PUT and again after PUT but before verification GET. Confirm the source partition remains and the encrypted pending queue becomes visible on the authenticated storage-health endpoint. Reconnect SDS, restart the owner, and verify the retry completes with one manifest per chunk and no new BYTEA bodies.
2. Interrupt a batch migration and resume it. Confirm unconverted chunks remain readable from PostgreSQL and verified chunks are read from SDS. An incomplete archival day remains queryable from its retained ClickHouse source when those parts are accessible.
3. Disconnect SDS after a day is fully archived. Queries that need unavailable historical objects must return a retryable failure. Queries served entirely from healthy hot storage can continue. This design does not mirror already-expired local source data.
4. Exercise retention while SDS is unavailable. PostgreSQL records durable object deletions and the worker retries them. If using bucket versioning or object lock, configure versions and retention to meet your deletion policy. Avoid lifecycle rules that expire live archive bodies or live ClickHouse parts. Reconcile unreferenced objects using backed-up manifests and a grace period, since a crash can leave an object uploaded before its manifest committed.

Monitor local disk headroom, acceptance backlog, pending archive chunks and bytes, archive errors, ClickHouse movement failures, remote read latency and retention backlog. S3 I/O has bounded connection/read timeouts. Retries resume the sealed source day and use the same content-addressed key. Prolonged outages can fill local ClickHouse or journal storage, so size by measured ingest and recovery rates and alert before capacity is exhausted.

## Rollback

Keep the SDS reader and both backend credentials configured after converting any archive rows. A previous image expects PostgreSQL BYTEA bodies and cannot read SDS manifest pointers. For a return to the legacy telemetry plane, use the **current** SDS-aware image and the existing offline `telemetry_v3.py rollback-export` procedure while all objects are available. It verifies legacy export before switching the plane. Do not restore an older database snapshot over newer accepted data. Keep the ClickHouse SDS disk definition until parts have been moved back to a verified larger local tier or recovered from a consistent backup. Verify the destination can retain all required history before changing the storage policy.

References: [ClickHouse S3-backed MergeTree](https://clickhouse.com/docs/integrations/data-ingestion/s3), [Boto3 PutObject](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/put_object.html), [MinIO client](https://github.com/minio/mc).
