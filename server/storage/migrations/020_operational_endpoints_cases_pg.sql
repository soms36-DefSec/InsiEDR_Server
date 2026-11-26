-- Migration 020: Operational endpoint inventory, alerts, investigation cases, and archive manifests.
-- Designed to pair with ClickHouse endpoint_events without duplicating raw telemetry in PostgreSQL.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS endpoints (
    endpoint_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    agent_id TEXT UNIQUE,
    hostname TEXT NOT NULL,
    agent_version TEXT,
    os_version TEXT,
    last_seen TIMESTAMPTZ,
    last_event_time TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'unknown',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_endpoints_tenant_seen
    ON endpoints (tenant_id, last_seen DESC);

CREATE TABLE IF NOT EXISTS detection_alerts (
    alert_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    endpoint_id UUID NOT NULL
        REFERENCES endpoints(endpoint_id),
    source_event_id UUID,
    rule_id TEXT NOT NULL,
    severity SMALLINT NOT NULL
        CHECK (severity BETWEEN 0 AND 100),
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'triaged', 'investigating', 'resolved', 'false_positive')),
    detected_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_alerts_active
    ON detection_alerts (tenant_id, detected_at DESC, alert_id DESC)
    WHERE status IN ('new', 'triaged', 'investigating');

CREATE TABLE IF NOT EXISTS investigation_cases (
    case_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    assigned_to UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_cases_tenant_updated
    ON investigation_cases (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS case_events (
    case_id UUID NOT NULL
        REFERENCES investigation_cases(case_id),
    event_id UUID NOT NULL,
    endpoint_id UUID NOT NULL,
    event_time TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (case_id, event_id)
);

CREATE TABLE IF NOT EXISTS archive_manifests (
    batch_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    object_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    event_count BIGINT NOT NULL,
    compressed_bytes BIGINT NOT NULL,
    raw_bytes BIGINT NOT NULL,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    retention_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_archive_manifests_window
    ON archive_manifests (tenant_id, window_start, window_end);
