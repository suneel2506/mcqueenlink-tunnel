-- MCQUEENLINK TUNNEL — Phase 2 Migration 002 (Down / Rollback)
-- Safely reverts auth token tables, session table, and user verification columns.

DROP TABLE IF EXISTS password_reset_tokens;
DROP TABLE IF EXISTS email_verification_tokens;
DROP TABLE IF EXISTS refresh_sessions;

DROP INDEX IF EXISTS idx_users_email_lower;

ALTER TABLE users
    DROP COLUMN IF EXISTS terms_accepted_at,
    DROP COLUMN IF EXISTS email_verified_at;

UPDATE organizations
SET plan = 'Self-Hosted Community'
WHERE plan IN ('Free Public Platform', 'Free Community Workspace');

ALTER TABLE organizations
    DROP CONSTRAINT IF EXISTS organizations_plan_check;

ALTER TABLE organizations
    ADD CONSTRAINT organizations_plan_check
    CHECK (plan IN ('Self-Hosted Community', 'Team Operations', 'Enterprise Relay'));

ALTER TABLE organizations
    ALTER COLUMN plan SET DEFAULT 'Self-Hosted Community';
