-- MCQUEENLINK TUNNEL — Phase 3 Migration 003 (Up)
-- Adds organization metadata (description, avatar_url, is_personal, owner_user_id),
-- membership status & joined_at tracking, and hashed single-use organization invitations.

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS avatar_url TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS is_personal BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_organizations_owner ON organizations (owner_user_id);

-- Backfill owner_user_id for any pre-existing organizations using their earliest admin member.
UPDATE organizations o
SET owner_user_id = (
    SELECT m.user_id
    FROM memberships m
    WHERE m.organization_id = o.id
      AND m.role IN ('Organization Admin', 'Super Admin')
    ORDER BY m.created_at ASC
    LIMIT 1
)
WHERE o.owner_user_id IS NULL;

ALTER TABLE memberships
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'Active'
        CHECK (status IN ('Active', 'Invited', 'Suspended')),
    ADD COLUMN IF NOT EXISTS joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS idx_memberships_org_role ON memberships (organization_id, role);
CREATE INDEX IF NOT EXISTS idx_memberships_org_status ON memberships (organization_id, status);

-- ---------------------------------------------------------------------------
-- Organization Invitations (single-use, expiring, SHA-256 hashed tokens)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS organization_invitations (
    id                  TEXT PRIMARY KEY,
    organization_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email               TEXT NOT NULL,
    role                TEXT NOT NULL
        CHECK (role IN ('Organization Admin', 'Developer', 'Viewer')),
    status              TEXT NOT NULL DEFAULT 'Pending'
        CHECK (status IN ('Pending', 'Accepted', 'Rejected', 'Revoked', 'Expired')),
    token_hash          TEXT NOT NULL UNIQUE,
    invited_by_user_id  TEXT REFERENCES users(id) ON DELETE SET NULL,
    invited_by_email    TEXT NOT NULL DEFAULT '',
    expires_at          TIMESTAMPTZ NOT NULL,
    accepted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    responded_at        TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_org_invitations_org_status
    ON organization_invitations (organization_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_org_invitations_email_lower
    ON organization_invitations (LOWER(email), status);

CREATE INDEX IF NOT EXISTS idx_org_invitations_expires
    ON organization_invitations (expires_at);

-- Enforce at most one active pending invitation per normalized email inside an organization.
CREATE UNIQUE INDEX IF NOT EXISTS uq_org_invitations_pending_email
    ON organization_invitations (organization_id, LOWER(email))
    WHERE status = 'Pending';
