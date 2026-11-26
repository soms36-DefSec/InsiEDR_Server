-- ClickHouse Migration 001: Normalized endpoint_events table
-- Optimized for endpoint-centric SOC investigations on a single HDD.

CREATE TABLE IF NOT EXISTS endpoint_events
(
    tenant_id UUID,
    endpoint_id UUID,
    event_id UUID,

    event_time DateTime64(3, 'UTC'),
    ingest_time DateTime64(3, 'UTC')
        DEFAULT now64(3),

    event_type LowCardinality(String),
    event_action LowCardinality(String),
    severity UInt8,

    user_name String DEFAULT '',
    process_name String DEFAULT '',
    process_id UInt32 DEFAULT 0,
    parent_process_id UInt32 DEFAULT 0,
    process_guid String DEFAULT '',

    file_path String DEFAULT '',
    file_hash_sha256 String DEFAULT '',

    src_ip IPv6 DEFAULT toIPv6('::'),
    dst_ip IPv6 DEFAULT toIPv6('::'),
    dst_port UInt16 DEFAULT 0,

    device_id String DEFAULT '',
    correlation_id String DEFAULT '',

    schema_version UInt16 DEFAULT 1,
    payload_json String DEFAULT '{}'
        CODEC(ZSTD(3)),

    INDEX idx_event_type event_type
        TYPE set(100) GRANULARITY 4,

    INDEX idx_process process_name
        TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(event_time)
ORDER BY
(
    tenant_id,
    endpoint_id,
    event_time,
    event_id
)
TTL toDateTime(event_time) + INTERVAL 7 DAY DELETE
SETTINGS index_granularity = 8192,
         non_replicated_deduplication_window = 10000;
