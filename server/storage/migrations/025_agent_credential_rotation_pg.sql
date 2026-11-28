-- Migration 025 (PostgreSQL): agent credential rotation columns (audit F5 + F20).
--
-- Migration 018 created agent_credentials without the two columns that keep an agent's previous token valid for a
-- grace period after it rotates. Until now FleetRepository.register_agent_credential added them at request time with
-- CREATE TABLE / ALTER TABLE (F20). That runtime DDL is gone, so the schema must come from migrations alone.
-- Databases where an agent already registered have the columns already; ADD COLUMN IF NOT EXISTS is a no-op there.
--
-- Rollback: not needed (the columns are additive and the previous code also used them). To drop them anyway:
--   ALTER TABLE agent_credentials DROP COLUMN previous_token_hash, DROP COLUMN previous_token_expires_at;
BEGIN;

ALTER TABLE agent_credentials ADD COLUMN IF NOT EXISTS previous_token_hash TEXT;
ALTER TABLE agent_credentials ADD COLUMN IF NOT EXISTS previous_token_expires_at TIMESTAMPTZ;

COMMIT;
