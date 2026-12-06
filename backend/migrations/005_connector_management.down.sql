-- MCQUEENLINK TUNNEL — Phase 5 PostgreSQL Migration (Down)

BEGIN;

DROP TABLE IF EXISTS connector_events;
DROP TABLE IF EXISTS connector_enrollments;

DROP INDEX IF EXISTS idx_connectors_credential_hash;
DROP INDEX IF EXISTS idx_connectors_org_os_status;
DROP INDEX IF EXISTS idx_connectors_org_name_lower;

ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_os_check;
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_platform_check;
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_status_check;

UPDATE connectors
SET status = 'Connecting'
WHERE status IN ('Pending', 'Revoked', 'Error');

UPDATE connectors
SET platform = CASE
    WHEN platform = 'Windows' THEN 'Windows (amd64)'
    WHEN platform IN ('Linux', 'Linux (amd64)') THEN 'Debian Linux (amd64)'
    WHEN platform = 'Linux (arm64)' THEN 'Debian Linux (arm64)'
    ELSE platform
END;

ALTER TABLE connectors
    ALTER COLUMN status SET DEFAULT 'Connecting',
    ADD CONSTRAINT connectors_status_check
        CHECK (status IN ('Online', 'Degraded', 'Offline', 'Connecting')),
    ADD CONSTRAINT connectors_platform_check
        CHECK (platform IN ('Debian Linux (amd64)', 'Debian Linux (arm64)', 'Windows (amd64)'));

ALTER TABLE connectors
    DROP COLUMN IF EXISTS revoked_reason,
    DROP COLUMN IF EXISTS revoked_at,
    DROP COLUMN IF EXISTS credential_rotated_at,
    DROP COLUMN IF EXISTS credential_issued_at,
    DROP COLUMN IF EXISTS registered_at,
    DROP COLUMN IF EXISTS last_heartbeat_at,
    DROP COLUMN IF EXISTS token_prefix,
    DROP COLUMN IF EXISTS hostname,
    DROP COLUMN IF EXISTS arch,
    DROP COLUMN IF EXISTS os,
    DROP COLUMN IF EXISTS description;

COMMIT;
