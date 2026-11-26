-- ClickHouse Migration 002: Hourly event summary table and materialized view

CREATE TABLE IF NOT EXISTS events_hourly
(
    tenant_id UUID,
    endpoint_id UUID,
    hour DateTime('UTC'),
    event_type LowCardinality(String),
    event_count UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY
(
    tenant_id,
    hour,
    endpoint_id,
    event_type
)
TTL hour + INTERVAL 90 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_events_hourly
TO events_hourly
AS
SELECT
    tenant_id,
    endpoint_id,
    toStartOfHour(event_time) AS hour,
    event_type,
    count() AS event_count
FROM endpoint_events
GROUP BY
    tenant_id,
    endpoint_id,
    hour,
    event_type;
