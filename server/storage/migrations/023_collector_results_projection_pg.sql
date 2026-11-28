-- Migration 023 (PostgreSQL): projected columns for the join-free live telemetry path (audit Phase L1).
--
-- The Log Explorer used to join raw_payloads and parse payload_json for every row of every live refresh.
-- These columns are computed once at insert time (server/storage/postgres_storage.py, using
-- extract_soc_fields / extract_summary_preview) so the search and /events/tail read collector_results only.
--
-- Cost notes (weekly range partitions + DEFAULT partition, mechanical HDD):
--   * ADD COLUMN without a default is metadata-only: no table rewrite, existing rows read as NULL.
--   * The indexes below are plain CREATE INDEX on the partitioned parent. PostgreSQL cascades them to every
--     partition inside the migration transaction and blocks inserts into collector_results while they build.
--     CREATE INDEX CONCURRENTLY cannot run inside the migration runner's transaction (and is not supported on a
--     partitioned parent at all). At lab scale (well under a few million rows) this takes seconds to a few
--     minutes. For a much larger table, pre-create the indexes per partition with CONCURRENTLY and attach them
--     before deploying (see scripts/backfill_collector_projection.py --help); IF NOT EXISTS then skips them.
--   * (tenant_id, ingest_seq) already exists as idx_collector_results_tenant_seq (migration 019); it serves the
--     tail endpoint and is not duplicated here.
--   * Existing rows are filled by scripts/backfill_collector_projection.py (5,000-row batches with a pause).
--     Until then the search uses COALESCE(event_time, collector_collected_at); see EventQueryService.
SET LOCAL lock_timeout = '5s';

ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS event_time TIMESTAMPTZ;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS ingested_at TIMESTAMPTZ;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS username TEXT;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS severity SMALLINT;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS event_action TEXT;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS process_name TEXT;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS summary_preview VARCHAR(240);
-- Detail fields the Log Explorer table shows (file path, destination IP, hash, ...). Bounded; NULL when absent.
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS file_path VARCHAR(1024);
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS dest_ip VARCHAR(128);
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS file_hash VARCHAR(128);
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS process_guid VARCHAR(128);
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS usb_device_id VARCHAR(256);

-- Safety net for writers other than the main storage path (scripts, older app builds during a rolling
-- restart): event_time is never NULL for new rows.
CREATE OR REPLACE FUNCTION insiedr_collector_results_event_time() RETURNS trigger AS $$
BEGIN
    IF NEW.event_time IS NULL THEN
        NEW.event_time := COALESCE(NEW.collector_collected_at, CURRENT_TIMESTAMP);
    END IF;
    IF NEW.ingested_at IS NULL THEN
        NEW.ingested_at := CURRENT_TIMESTAMP;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_collector_results_event_time ON collector_results;
CREATE TRIGGER trg_collector_results_event_time
    BEFORE INSERT ON collector_results
    FOR EACH ROW EXECUTE FUNCTION insiedr_collector_results_event_time();

-- Main live-search access path: newest first per tenant.
CREATE INDEX IF NOT EXISTS idx_collector_results_tenant_event_time_id
    ON collector_results (tenant_id, event_time DESC, id DESC);

-- Rows still waiting for the backfill. New rows never land here, so once the backfill finishes this index is
-- empty and the "is the projection complete?" probe in EventQueryService costs one index page.
CREATE INDEX IF NOT EXISTS idx_collector_results_event_time_pending
    ON collector_results (id) WHERE event_time IS NULL;
