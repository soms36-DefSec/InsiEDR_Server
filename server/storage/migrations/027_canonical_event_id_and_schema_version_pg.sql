-- Migration 027 (PostgreSQL): event identity and version columns on collector_results.
--
-- canonical_event_id equals the ClickHouse row id of the same event, so exports can match and de-duplicate rows
-- across both stores. ADD COLUMN without a default is metadata-only; rows stored earlier read as NULL.
SET LOCAL lock_timeout = '5s';

ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS canonical_event_id TEXT;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS record_schema_version SMALLINT;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS agent_version TEXT;
