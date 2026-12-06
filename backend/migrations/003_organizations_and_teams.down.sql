-- MCQUEENLINK TUNNEL — Phase 3 Migration 003 (Down / Rollback)
-- Safely reverts organization_invitations table and Phase 3 organization/membership columns.

DROP INDEX IF EXISTS uq_org_invitations_pending_email;
DROP INDEX IF EXISTS idx_org_invitations_expires;
DROP INDEX IF EXISTS idx_org_invitations_email_lower;
DROP INDEX IF EXISTS idx_org_invitations_org_status;
DROP TABLE IF EXISTS organization_invitations;

DROP INDEX IF EXISTS idx_memberships_org_status;
DROP INDEX IF EXISTS idx_memberships_org_role;
ALTER TABLE memberships
    DROP COLUMN IF EXISTS joined_at,
    DROP COLUMN IF EXISTS status;

DROP INDEX IF EXISTS idx_organizations_owner;
ALTER TABLE organizations
    DROP COLUMN IF EXISTS owner_user_id,
    DROP COLUMN IF EXISTS is_personal,
    DROP COLUMN IF EXISTS avatar_url,
    DROP COLUMN IF EXISTS description;
