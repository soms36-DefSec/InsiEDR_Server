-- Migration 022: model registry (Phase M2). One row per discovered model folder/name/version.
-- PostgreSQL only (_pg suffix): SQLite test mode keeps discovery results in memory.
-- name/version are '' when the folder or model.json is missing or unreadable.
CREATE TABLE IF NOT EXISTS model_registry (
    id BIGSERIAL PRIMARY KEY,
    model_dir TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    contract_version INTEGER,
    manifest_hash TEXT,
    status TEXT NOT NULL CHECK (status IN ('valid', 'invalid', 'missing')),
    error TEXT,
    package_verified BOOLEAN,
    manifest_json JSONB,
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_run_at TIMESTAMPTZ,
    last_run_status TEXT,
    UNIQUE (model_dir, name, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_model_registry_single_active
    ON model_registry ((TRUE)) WHERE is_active;

CREATE INDEX IF NOT EXISTS idx_model_registry_discovered
    ON model_registry (discovered_at DESC);
