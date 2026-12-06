-- MCQUEENLINK TUNNEL — Phase 7 Migration 007 (Down)

BEGIN;

DROP TRIGGER IF EXISTS trg_audit_events_immutable ON audit_events;
DROP FUNCTION IF EXISTS prevent_audit_events_mutation();

DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS rate_limit_rules;
DROP TABLE IF EXISTS ip_rules;
DROP TABLE IF EXISTS access_policy_events;
DROP TABLE IF EXISTS access_policies;

ALTER TABLE refresh_sessions
    DROP COLUMN IF EXISTS last_used_at;

DROP INDEX IF EXISTS idx_api_tokens_org_revoked;

ALTER TABLE api_tokens
    DROP COLUMN IF EXISTS created_by_email;

COMMIT;
