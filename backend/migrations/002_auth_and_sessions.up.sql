-- MCQUEENLINK TUNNEL — Phase 2 Migration 002 (Up)
-- Adds customer authentication fields, email verification tokens, password reset tokens,
-- refresh token rotation sessions, case-insensitive email uniqueness, and free public workspace plans.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(email));

ALTER TABLE organizations
    DROP CONSTRAINT IF EXISTS organizations_plan_check;

ALTER TABLE organizations
    ADD CONSTRAINT organizations_plan_check
    CHECK (plan IN (
        'Free Public Platform',
        'Free Community Workspace',
        'Self-Hosted Community',
        'Team Operations',
        'Enterprise Relay'
    ));

ALTER TABLE organizations
    ALTER COLUMN plan SET DEFAULT 'Free Public Platform';

-- ---------------------------------------------------------------------------
-- 1. Refresh Token Rotation Sessions
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS refresh_sessions (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id   TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    user_agent  TEXT NOT NULL DEFAULT '',
    ip_address  TEXT NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ NOT NULL,
    rotated_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_refresh_sessions_user ON refresh_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_sessions_family ON refresh_sessions (family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_sessions_expires ON refresh_sessions (expires_at);

-- ---------------------------------------------------------------------------
-- 2. Single-Use Email Verification Tokens (SHA-256 hashed at rest)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_email_verify_tokens_user ON email_verification_tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_email_verify_tokens_expires ON email_verification_tokens (expires_at);

-- ---------------------------------------------------------------------------
-- 3. Single-Use Password Reset Tokens (SHA-256 hashed at rest)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user ON password_reset_tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires ON password_reset_tokens (expires_at);
