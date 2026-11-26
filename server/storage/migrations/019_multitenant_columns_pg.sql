-- Migration 019 (PostgreSQL): Multi-tenant columns, monotonic ingest_seq, and query indexes.
SET LOCAL lock_timeout = '3s';

CREATE SEQUENCE IF NOT EXISTS insiedr_ingest_seq START 1;

ALTER TABLE agents ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40';
ALTER TABLE raw_payloads ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40';
ALTER TABLE raw_payloads ADD COLUMN IF NOT EXISTS ingest_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40';
ALTER TABLE collector_results ADD COLUMN IF NOT EXISTS ingest_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE risk_events ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40';
ALTER TABLE anomalies ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40';
ALTER TABLE clickhouse_outbox ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40';
ALTER TABLE clickhouse_outbox ADD COLUMN IF NOT EXISTS ingest_seq BIGINT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_agents_tenant_seen
    ON agents (tenant_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_collector_results_tenant_time_id
    ON collector_results (tenant_id, collector_collected_at DESC NULLS LAST, id DESC);
CREATE INDEX IF NOT EXISTS idx_collector_results_tenant_seq
    ON collector_results (tenant_id, ingest_seq);
CREATE INDEX IF NOT EXISTS idx_risk_events_tenant_created
    ON risk_events (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_anomalies_tenant_created
    ON anomalies (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_outbox_tenant_seq
    ON clickhouse_outbox (tenant_id, status, ingest_seq);
