-- MCQUEENLINK TUNNEL — Phase 6 PostgreSQL Migration (Up)
-- Target: PostgreSQL 16+
-- Adds Domain Ownership Verification (DNS TXT challenges), DNS Record Configuration,
-- Tunnel Hostname Associations, Certificate Metadata (with zero plaintext private keys),
-- and Domain Activity History with strict tenant isolation and takeover protection.

BEGIN;

-- 1. Extend domains table with Phase 6 ownership, verification, DNS & provider fields
ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS provider_mode TEXT NOT NULL DEFAULT 'manual',
    ADD COLUMN IF NOT EXISTS dns_configured BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS dns_status_detail TEXT NOT NULL DEFAULT 'Awaiting DNS TXT ownership verification and CNAME setup.',
    ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_checked_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_verification_error TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ownership_locked_at TIMESTAMPTZ;

ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_provider_mode_check;
ALTER TABLE domains
    ADD CONSTRAINT domains_provider_mode_check
    CHECK (provider_mode IN ('manual', 'provider_configured'));

ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_status_check;
ALTER TABLE domains
    ADD CONSTRAINT domains_status_check
    CHECK (status IN (
        'Pending Verification',
        'Verified',
        'DNS Misconfigured',
        'Active',
        'Disabled',
        'Error',
        'Verified (Demo)'
    ));

ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_certificate_status_check;
ALTER TABLE domains
    ADD CONSTRAINT domains_certificate_status_check
    CHECK (certificate_status IN (
        'Not Configured',
        'Pending',
        'Issued',
        'Active',
        'Renewal Required',
        'Expired',
        'Failed',
        'Issued (Simulated)',
        'Pending DNS',
        'Expiring Soon',
        'Not Provisioned'
    ));

-- Normalize legacy Phase 1 default labels safely where applicable
UPDATE domains
SET
    certificate_status = CASE
        WHEN certificate_status IN ('Not Provisioned', 'Pending DNS') THEN 'Not Configured'
        ELSE certificate_status
    END,
    dns_provider = CASE
        WHEN dns_provider = 'Manual / Pending Phase 6 API' THEN 'Manual Customer DNS'
        ELSE dns_provider
    END;

-- Prevent unauthorized domain claiming / takeover across organizations:
-- Only one organization can own a domain in Verified, Active, or DNS Misconfigured state.
CREATE UNIQUE INDEX IF NOT EXISTS idx_domains_unique_verified_name
    ON domains (LOWER(domain_name))
    WHERE status IN ('Verified', 'Active', 'DNS Misconfigured');

CREATE INDEX IF NOT EXISTS idx_domains_org_status
    ON domains (organization_id, status);

CREATE INDEX IF NOT EXISTS idx_domains_name_lower
    ON domains (LOWER(domain_name));

-- 2. Cryptographically random, expiring, rate-limited DNS TXT verification challenges
CREATE TABLE IF NOT EXISTS domain_verification_challenges (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id       TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    record_name     TEXT NOT NULL,
    record_type     TEXT NOT NULL DEFAULT 'TXT' CHECK (record_type = 'TXT'),
    challenge_value TEXT NOT NULL,
    challenge_hash  TEXT NOT NULL UNIQUE,
    expires_at      TIMESTAMPTZ NOT NULL,
    attempt_count   INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts    INTEGER NOT NULL DEFAULT 25 CHECK (max_attempts > 0),
    last_attempt_at TIMESTAMPTZ,
    last_error      TEXT NOT NULL DEFAULT '',
    verified_at     TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_domain_challenges_org_domain
    ON domain_verification_challenges (organization_id, domain_id, created_at DESC);

-- 3. DNS Record Configurations (customer instruction vs provider-managed separation)
CREATE TABLE IF NOT EXISTS dns_records (
    id                TEXT PRIMARY KEY,
    organization_id   TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id         TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    record_type       TEXT NOT NULL CHECK (record_type IN ('A', 'AAAA', 'CNAME', 'TXT', 'MX', 'SRV')),
    name              TEXT NOT NULL,
    content           TEXT NOT NULL,
    ttl               INTEGER NOT NULL DEFAULT 300 CHECK (ttl >= 60 AND ttl <= 86400),
    priority          INTEGER CHECK (priority IS NULL OR (priority >= 0 AND priority <= 65535)),
    proxied           BOOLEAN NOT NULL DEFAULT FALSE,
    managed_by        TEXT NOT NULL DEFAULT 'customer_instruction'
        CHECK (managed_by IN ('customer_instruction', 'provider_managed')),
    validation_status TEXT NOT NULL DEFAULT 'Pending Check'
        CHECK (validation_status IN ('Pending Check', 'Valid', 'Mismatch', 'Unconfigured', 'Provider Required')),
    validation_detail TEXT NOT NULL DEFAULT '',
    last_checked_at   TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (domain_id, record_type, name, content)
);

CREATE INDEX IF NOT EXISTS idx_dns_records_org_domain
    ON dns_records (organization_id, domain_id, created_at DESC);

-- 4. Tunnel Hostname Associations enforcing backend hostname uniqueness & verified-domain binding
CREATE TABLE IF NOT EXISTS tunnel_hostnames (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tunnel_id       TEXT NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
    domain_id       TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    subdomain       TEXT NOT NULL,
    hostname        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'Pending DNS'
        CHECK (status IN ('Pending DNS', 'Configured', 'Active', 'DNS Misconfigured', 'Disabled')),
    is_primary      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tunnel_hostnames_unique_lower
    ON tunnel_hostnames (LOWER(hostname));

CREATE INDEX IF NOT EXISTS idx_tunnel_hostnames_org_tunnel
    ON tunnel_hostnames (organization_id, tunnel_id);

CREATE INDEX IF NOT EXISTS idx_tunnel_hostnames_org_domain
    ON tunnel_hostnames (organization_id, domain_id);

-- 5. TLS Certificate Metadata (NO plaintext private keys stored in database metadata tables)
CREATE TABLE IF NOT EXISTS certificates (
    id                  TEXT PRIMARY KEY,
    organization_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id           TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    hostname            TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'Not Configured'
        CHECK (status IN ('Not Configured', 'Pending', 'Issued', 'Active', 'Renewal Required', 'Expired', 'Failed')),
    provider            TEXT NOT NULL DEFAULT 'ACME Unconfigured',
    issuer              TEXT NOT NULL DEFAULT 'Not configured',
    subject_common_name TEXT NOT NULL DEFAULT '',
    san_domains         TEXT[] NOT NULL DEFAULT '{}',
    serial_number       TEXT NOT NULL DEFAULT '',
    renewal_status      TEXT NOT NULL DEFAULT 'ACME Provider Configuration Required',
    last_error          TEXT NOT NULL DEFAULT '',
    issued_at           TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ,
    last_checked_at     TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_certificates_org_domain
    ON certificates (organization_id, domain_id, created_at DESC);

-- Separate opaque external KMS/HSM reference table (never contains plaintext private keys or API secrets)
CREATE TABLE IF NOT EXISTS certificate_key_references (
    certificate_id   TEXT PRIMARY KEY REFERENCES certificates(id) ON DELETE CASCADE,
    key_backend      TEXT NOT NULL DEFAULT 'external-kms-unconfigured',
    key_reference_id TEXT NOT NULL,
    algorithm        TEXT NOT NULL DEFAULT 'ECDSA-P256',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Domain Activity History
CREATE TABLE IF NOT EXISTS domain_events (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain_id       TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    actor_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
    actor_email     TEXT NOT NULL DEFAULT '',
    actor_role      TEXT NOT NULL DEFAULT '',
    event_type      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'Pending Verification',
    message         TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_domain_events_org_domain_created
    ON domain_events (organization_id, domain_id, created_at DESC);

COMMIT;
