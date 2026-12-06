-- MCQUEENLINK TUNNEL — Phase 5 PostgreSQL Migration (Up)
-- Target: PostgreSQL 16+
-- Adds connector enrollment credentials (single-use hashed tokens), heartbeat tracking,
-- credential rotation & revocation timestamps, OS classification, and connector_events history.

BEGIN;

-- 1. Extend connectors table with Phase 5 enrollment, heartbeat, OS, and revocation columns
ALTER TABLE connectors
    ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS os TEXT NOT NULL DEFAULT 'Linux',
    ADD COLUMN IF NOT EXISTS arch TEXT NOT NULL DEFAULT 'amd64',
    ADD COLUMN IF NOT EXISTS hostname TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS token_prefix TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS credential_issued_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS credential_rotated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS revoked_reason TEXT NOT NULL DEFAULT '';

-- Backfill OS and registered_at from existing platform & created_at values
UPDATE connectors
SET
    os = CASE
        WHEN platform ILIKE 'Windows%' THEN 'Windows'
        ELSE 'Linux'
    END,
    arch = CASE
        WHEN platform ILIKE '%arm64%' THEN 'arm64'
        ELSE 'amd64'
    END,
    registered_at = COALESCE(created_at, NOW()),
    last_heartbeat_at = CASE
        WHEN status = 'Online' AND last_seen_at IS NOT NULL THEN last_seen_at
        ELSE last_heartbeat_at
    END;

-- Expand status check constraint to support Phase 5 statuses (Pending, Online, Offline, Revoked, Error)
-- while preserving legacy statuses (Degraded, Connecting) for backward compatibility.
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_status_check;
ALTER TABLE connectors
    ALTER COLUMN status SET DEFAULT 'Pending',
    ADD CONSTRAINT connectors_status_check
        CHECK (status IN ('Pending', 'Online', 'Offline', 'Revoked', 'Error', 'Degraded', 'Connecting'));

-- Expand platform check constraint to support Windows and Linux selections alongside architecture labels
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_platform_check;
ALTER TABLE connectors
    ADD CONSTRAINT connectors_platform_check
        CHECK (platform IN (
            'Windows',
            'Linux',
            'Windows (amd64)',
            'Debian Linux (amd64)',
            'Debian Linux (arm64)',
            'Linux (amd64)',
            'Linux (arm64)'
        ));

ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_os_check;
ALTER TABLE connectors
    ADD CONSTRAINT connectors_os_check
        CHECK (os IN ('Windows', 'Linux'));

CREATE UNIQUE INDEX IF NOT EXISTS idx_connectors_org_name_lower
    ON connectors (organization_id, LOWER(name));

CREATE INDEX IF NOT EXISTS idx_connectors_org_os_status
    ON connectors (organization_id, os, status);

CREATE INDEX IF NOT EXISTS idx_connectors_credential_hash
    ON connectors (credential_hash)
    WHERE credential_hash <> '';

-- 2. Single-use, expiring, revocable connector enrollment tokens (stored strictly as SHA-256 hashes)
CREATE TABLE IF NOT EXISTS connector_enrollments (
    id                 TEXT PRIMARY KEY,
    organization_id    TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    connector_id       TEXT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    token_prefix       TEXT NOT NULL,
    token_hash         TEXT NOT NULL UNIQUE,
    expires_at         TIMESTAMPTZ NOT NULL,
    used_at            TIMESTAMPTZ,
    revoked_at         TIMESTAMPTZ,
    created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_by_email   TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connector_enrollments_org_connector
    ON connector_enrollments (organization_id, connector_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_connector_enrollments_token_hash
    ON connector_enrollments (token_hash);

-- 3. Organization-scoped connector activity & lifecycle event log
CREATE TABLE IF NOT EXISTS connector_events (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    connector_id    TEXT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    actor_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
    actor_email     TEXT NOT NULL DEFAULT '',
    actor_role      TEXT NOT NULL DEFAULT '',
    event_type      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'Pending',
    message         TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connector_events_org_connector_created
    ON connector_events (organization_id, connector_id, created_at DESC);

COMMIT;
