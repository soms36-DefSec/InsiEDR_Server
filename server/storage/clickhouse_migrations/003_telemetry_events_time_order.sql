-- ClickHouse Migration 003 (audit L2 + the telemetry_events part of E3): time-ordered reads on telemetry_events.
--
-- telemetry_events is sorted by (agent_id, collector_name, timestamp, event_id), which suits one endpoint's history
-- but not "latest events across the fleet" or time-range histograms and facets. This migration adds a PROJECTION
-- sorted by (tenant_id, event_time, event_id) instead of building a new table:
--   * no table swap, no dual write and no INSERT SELECT copy at startup;
--   * new parts get the projection at insert time; old parts keep working (ClickHouse reads them from the main
--     table) until an operator runs MATERIALIZE PROJECTION, one month partition at a time, when the HDD is quiet;
--   * the projection omits raw_payload_json (the bulk of each row), so it costs a fraction of the table's size.
-- Every statement is metadata-only on ClickHouse 24.3: ADD COLUMN with a DEFAULT is computed on read for old
-- parts, codec changes apply to new parts and merges, and nothing here rewrites existing data.

-- Same projected columns as PostgreSQL collector_results (migration 023). event_time/ingested_at are written at
-- replication time by server/storage/telemetry_projection.py; old rows fall back to timestamp/ingest_time.
ALTER TABLE telemetry_events
    ADD COLUMN IF NOT EXISTS event_time DateTime64(3, 'UTC') DEFAULT timestamp CODEC(Delta(8), ZSTD(1));

ALTER TABLE telemetry_events
    ADD COLUMN IF NOT EXISTS ingested_at DateTime64(3, 'UTC') DEFAULT ingest_time CODEC(Delta(8), ZSTD(1));

ALTER TABLE telemetry_events MODIFY COLUMN ingest_time CODEC(Delta(8), ZSTD(1));

ALTER TABLE telemetry_events MODIFY COLUMN ingest_seq CODEC(Delta(8), ZSTD(1));

-- Monthly partitions stay; expired months are dropped whole instead of being rewritten by TTL merges.
ALTER TABLE telemetry_events MODIFY SETTING ttl_only_drop_parts = 1;

ALTER TABLE telemetry_events ADD PROJECTION IF NOT EXISTS p_tenant_time
(
    SELECT
        tenant_id, event_time, event_id, timestamp, payload_id, agent_id, collector_name, ingest_time,
        ingested_at, ingest_seq, hostname, username, status, event_action, severity, process_name, file_path,
        dest_ip, file_hash, process_guid, usb_device_id, correlation_id, summary_preview
    ORDER BY (tenant_id, event_time, event_id)
);

-- Hourly rollup for long-range histograms. 002's events_hourly reads the opt-in endpoint_events table, which the
-- default write path does not fill, so telemetry_events gets its own rollup with the histogram's filter columns.
CREATE TABLE IF NOT EXISTS telemetry_events_hourly
(
    tenant_id LowCardinality(String),
    hour DateTime('UTC') CODEC(Delta(4), ZSTD(1)),
    agent_id String,
    hostname LowCardinality(String),
    collector_name LowCardinality(String),
    status LowCardinality(String),
    severity UInt8,
    event_count UInt64
)
ENGINE = SummingMergeTree(event_count)
PARTITION BY toYYYYMM(hour)
ORDER BY (tenant_id, hour, agent_id, hostname, collector_name, status, severity)
TTL hour + INTERVAL 90 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_telemetry_events_hourly
TO telemetry_events_hourly
AS
SELECT
    tenant_id,
    toStartOfHour(event_time) AS hour,
    agent_id,
    hostname,
    collector_name,
    status,
    severity,
    count() AS event_count
FROM telemetry_events
GROUP BY tenant_id, hour, agent_id, hostname, collector_name, status, severity;

-- The view only sees rows inserted from now on. Hours from the next full hour onwards are complete in the rollup;
-- the query router reads earlier hours from telemetry_events itself, so no backfill (and no double count) is needed.
CREATE TABLE IF NOT EXISTS telemetry_rollup_state
(
    name String,
    valid_from DateTime('UTC'),
    updated_at DateTime('UTC') DEFAULT now()
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY name;

INSERT INTO telemetry_rollup_state (name, valid_from)
SELECT 'telemetry_events_hourly', toStartOfHour(now('UTC')) + INTERVAL 1 HOUR;
