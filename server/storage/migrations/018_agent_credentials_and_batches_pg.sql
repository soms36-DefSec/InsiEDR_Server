-- Migration 018: Per-agent credential registry and batch quarantine ledger
BEGIN;

CREATE TABLE IF NOT EXISTS agent_credentials (
    agent_id TEXT PRIMARY KEY,
    token_hash TEXT UNIQUE NOT NULL,
    hostname TEXT,
    agent_epoch TEXT,
    policy_group TEXT NOT NULL DEFAULT 'default',
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_credentials_active_hash
    ON agent_credentials (token_hash) WHERE revoked = FALSE;

CREATE TABLE IF NOT EXISTS batch_quarantine (
    quarantine_id BIGSERIAL PRIMARY KEY,
    batch_id TEXT NOT NULL,
    endpoint_id TEXT,
    reason TEXT NOT NULL,
    raw_digest TEXT,
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_batch_quarantine_time
    ON batch_quarantine (quarantined_at DESC);

COMMIT;
