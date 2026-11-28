-- ClickHouse Migration 004 (audit E4 + L4): TTLs follow the unified retention policy.
-- insiedr:settings materialize_ttl_after_modify=0
--
-- The statements below are exactly server.storage.retention_policy.clickhouse_ttl_statements() for the default
-- policy (tests/test_db_management_l4.py checks that they stay in sync). After changing an
-- INSIEDR_RETENTION_*_CH_DAYS value, re-apply with: python scripts/apply_retention_ttls.py
--
-- Cost on the HDD: every statement is metadata-only. The directive above makes the runner send
-- materialize_ttl_after_modify = 0 with each ALTER, so MODIFY TTL does not start a MATERIALIZE TTL mutation that
-- would rewrite every existing part; old parts pick up the new rule at their next merge, and whole expired months
-- are dropped by ttl_only_drop_parts.
--
-- What changes compared with clickhouse_schema.sql:
--   * risk_events and anomalies: critical rows are kept 365 days, everything else 180 days (anomalies used to keep
--     every row 365 days). These two tables keep row-level TTL (their WHERE rule needs it); both are small.
--   * telemetry_events_hourly is restated through the policy (still 90 days).
--   * ttl_only_drop_parts = 1 on every monthly-partitioned telemetry table, as telemetry_events got in 003: a part is
--     removed only when all of its rows have expired, so data can outlive its period by up to one month, and no TTL
--     merge rewrites a half-expired part on the HDD.
--   * The other periods are unchanged (raw payloads 30 days, telemetry 90 days, features 90 days, model outputs
--     180 days); restating them keeps every table on the policy.
-- If the E5 cold tier (scripts using server/storage/clickhouse_tiering.py) had been applied, this migration
-- replaces the "TO VOLUME 'cold'" rules; run configure_tiering again afterwards. E5 is not active at the time of
-- writing.

ALTER TABLE raw_payloads MODIFY TTL toDateTime(received_at) + toIntervalDay(30);
ALTER TABLE collector_results MODIFY TTL toDateTime(collector_collected_at) + toIntervalDay(90);
ALTER TABLE collector_events_v2 MODIFY TTL toDateTime(collector_collected_at) + toIntervalDay(90);
ALTER TABLE telemetry_events MODIFY TTL toDateTime(timestamp) + toIntervalDay(90);
ALTER TABLE process_events MODIFY TTL toDateTime(timestamp) + toIntervalDay(90);
ALTER TABLE network_events MODIFY TTL toDateTime(timestamp) + toIntervalDay(90);
ALTER TABLE normalized_features MODIFY TTL toDateTime(feature_timestamp) + toIntervalDay(90);
ALTER TABLE telemetry_events_hourly MODIFY TTL hour + toIntervalDay(90);
ALTER TABLE model_outputs MODIFY TTL toDateTime(created_at) + toIntervalDay(180);
ALTER TABLE risk_events MODIFY TTL toDateTime(created_at) + toIntervalDay(365), toDateTime(created_at) + toIntervalDay(180) WHERE risk_level != 'critical';
ALTER TABLE anomalies MODIFY TTL toDateTime(created_at) + toIntervalDay(365), toDateTime(created_at) + toIntervalDay(180) WHERE severity != 'critical';
ALTER TABLE raw_payloads MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE collector_results MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE collector_events_v2 MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE telemetry_events MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE process_events MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE network_events MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE normalized_features MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE model_outputs MODIFY SETTING ttl_only_drop_parts = 1;
ALTER TABLE telemetry_events_hourly MODIFY SETTING ttl_only_drop_parts = 1;
