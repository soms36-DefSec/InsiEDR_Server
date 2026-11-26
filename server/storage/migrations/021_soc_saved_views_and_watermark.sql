-- Migration 021: SOC Saved Views, Ingest Watermarks, Alert Triage, Exports, and Security Audit Log
-- Compatible with both PostgreSQL 16 and SQLite 3 (for test mode).

CREATE TABLE IF NOT EXISTS soc_saved_views (
    view_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    analyst_id UUID NOT NULL,
    view_name TEXT NOT NULL,
    filters JSONB NOT NULL DEFAULT '{}',
    columns JSONB NOT NULL DEFAULT '[]',
    sort_config JSONB NOT NULL DEFAULT '{}',
    time_config JSONB NOT NULL DEFAULT '{}',
    is_shared BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_saved_views_owner
    ON soc_saved_views (tenant_id, analyst_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS soc_ingest_watermarks (
    tenant_id TEXT PRIMARY KEY,
    committed_seq BIGINT NOT NULL DEFAULT 0,
    replicated_seq BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS soc_audit_log (
    audit_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    roles_json TEXT NOT NULL DEFAULT '[]',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    outcome TEXT NOT NULL,
    ip_address TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_soc_audit_tenant_created
    ON soc_audit_log (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS soc_exports (
    export_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    status TEXT NOT NULL,
    format TEXT NOT NULL,
    filters_json TEXT NOT NULL DEFAULT '{}',
    row_count INTEGER NOT NULL DEFAULT 0,
    file_path TEXT,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_soc_exports_tenant_created
    ON soc_exports (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS soc_alert_triage (
    alert_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    assignee TEXT,
    note TEXT,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, alert_id)
);
