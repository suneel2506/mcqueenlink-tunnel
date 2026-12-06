-- MCQUEENLINK TUNNEL — Phase 6 PostgreSQL Migration (Down)

BEGIN;

DROP TABLE IF EXISTS domain_events;
DROP TABLE IF EXISTS certificate_key_references;
DROP TABLE IF EXISTS certificates;
DROP TABLE IF EXISTS tunnel_hostnames;
DROP TABLE IF EXISTS dns_records;
DROP TABLE IF EXISTS domain_verification_challenges;

DROP INDEX IF EXISTS idx_domains_name_lower;
DROP INDEX IF EXISTS idx_domains_org_status;
DROP INDEX IF EXISTS idx_domains_unique_verified_name;

ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_certificate_status_check;
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_status_check;
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_provider_mode_check;

UPDATE domains
SET status = CASE
    WHEN status = 'Verified' THEN 'Verified (Demo)'
    WHEN status IN ('Active', 'DNS Misconfigured', 'Disabled') THEN 'Pending Verification'
    ELSE status
END;

UPDATE domains
SET certificate_status = CASE
    WHEN certificate_status IN ('Not Configured', 'Pending', 'Failed', 'Expired', 'Active') THEN 'Not Provisioned'
    WHEN certificate_status = 'Renewal Required' THEN 'Expiring Soon'
    WHEN certificate_status = 'Issued' THEN 'Issued (Simulated)'
    ELSE certificate_status
END;

ALTER TABLE domains
    ADD CONSTRAINT domains_status_check
        CHECK (status IN ('Verified', 'Verified (Demo)', 'Pending Verification', 'Error')),
    ADD CONSTRAINT domains_certificate_status_check
        CHECK (certificate_status IN ('Issued', 'Issued (Simulated)', 'Pending DNS', 'Expiring Soon', 'Not Provisioned'));

ALTER TABLE domains
    DROP COLUMN IF EXISTS ownership_locked_at,
    DROP COLUMN IF EXISTS last_verification_error,
    DROP COLUMN IF EXISTS last_checked_at,
    DROP COLUMN IF EXISTS verified_at,
    DROP COLUMN IF EXISTS dns_status_detail,
    DROP COLUMN IF EXISTS dns_configured,
    DROP COLUMN IF EXISTS provider_mode;

COMMIT;
