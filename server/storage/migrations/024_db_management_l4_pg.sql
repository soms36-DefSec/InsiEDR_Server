-- Migration 024 (PostgreSQL): database management on the HDD (audit L4 + E4).
--
-- 1. Drop the GIN jsonb_path_ops indexes on collector_results.payload_json (migrations 003 and 004).
--    Why it is safe in every read mode, not only INSIEDR_TELEMETRY_READ_BACKEND=auto:
--      * jsonb_path_ops serves only the @>, @? and @@ operators. No server query uses them: payload-scope text search
--        is CAST(payload_json AS TEXT) LIKE/ILIKE (event_query_service.py, telemetry_queries.py), which this index
--        cannot answer. Every payload search was already a scan of the time-pruned partitions.
--      * The index still cost a GIN update for every inserted row (pending-list flushes are random writes on the
--        HDD) and roughly the size of the JSON again on disk.
--    So it is not gated on auto mode: in postgres mode nothing gets slower, and with auto (L2) payload search runs on
--    ClickHouse once replication covers the range. PostgreSQL payload-search fallbacks (replication lagging,
--    ClickHouse down) stay as slow as before: a scan of the matching weekly partitions, capped in auto mode at
--    INSIEDR_PG_FALLBACK_MAX_LIMIT rows / INSIEDR_PG_FALLBACK_TIMEOUT_MS. If a future feature needs JSON
--    containment, recreate the index per partition with CONCURRENTLY (see the audit doc, L4 rollback).
--    Locking: DROP INDEX on a partitioned index takes ACCESS EXCLUSIVE on collector_results and each partition until
--    the transaction commits (it only unlinks files, so it is quick once the lock is granted). CONCURRENTLY is not
--    available for partitioned indexes. lock_timeout makes the migration fail fast instead of queueing behind a
--    long query and blocking ingest; the backend then retries the migration on its next start.
--    idx_collector_results_payload_json (003) normally sits on collector_results_archive since 004 renamed the
--    original table; it is dropped too (it only cost disk).
-- 2. retention_progress: resumable per-partition cursor for the maintenance worker's payload_json hot-window job.
SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS idx_collector_results_payload_json_part;
DROP INDEX IF EXISTS idx_collector_results_payload_json;

CREATE TABLE IF NOT EXISTS retention_progress (
    relation TEXT NOT NULL,
    task TEXT NOT NULL,
    last_id BIGINT NOT NULL DEFAULT 0,
    done BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (relation, task)
);
