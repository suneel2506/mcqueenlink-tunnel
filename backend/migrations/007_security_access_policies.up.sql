-- MCQUEENLINK TUNNEL — Phase 7 Migration 007 (Up)
-- Security & Access Policies: access policies, policy events, IP access rules,
-- rate limit rules, security events, session activity timestamps, token creator attribution,
-- and append-only immutability trigger on audit_events.

BEGIN;

ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS created_by_email TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_api_tokens_org_revoked
    ON api_tokens (organization_id, revoked_at);

ALTER TABLE refresh_sessions
    ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS access_policies (
    id                      TEXT PRIMARY KEY,
    organization_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tunnel_id               TEXT REFERENCES tunnels(id) ON DELETE SET NULL,
    name                    TEXT NOT NULL,
    description             TEXT NOT NULL DEFAULT '',
    target_hostname         TEXT NOT NULL DEFAULT '',
    auth_mode               TEXT NOT NULL DEFAULT 'authenticated'
        CHECK (auth_mode IN ('public', 'authenticated', 'token', 'idp_unavailable')),
    action                  TEXT NOT NULL DEFAULT 'require_auth'
        CHECK (action IN ('allow', 'deny', 'require_auth')),
    allowed_identities      TEXT[] NOT NULL DEFAULT '{}',
    require_org_membership  BOOLEAN NOT NULL DEFAULT TRUE,
    ip_allow_cidrs          TEXT[] NOT NULL DEFAULT '{}',
    ip_deny_cidrs           TEXT[] NOT NULL DEFAULT '{}',
    priority                INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 1 AND priority <= 10000),
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    created_by_user_id      TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_by_email        TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, name)
);

CREATE INDEX IF NOT EXISTS idx_access_policies_org_priority
    ON access_policies (organization_id, enabled, priority);

CREATE INDEX IF NOT EXISTS idx_access_policies_tunnel
    ON access_policies (tunnel_id);

CREATE TABLE IF NOT EXISTS access_policy_events (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    policy_id       TEXT NOT NULL REFERENCES access_policies(id) ON DELETE CASCADE,
    actor_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
    actor_email     TEXT NOT NULL DEFAULT '',
    event_type      TEXT NOT NULL,
    message         TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_access_policy_events_policy_created
    ON access_policy_events (policy_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ip_rules (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cidr            TEXT NOT NULL,
    ip_version      INTEGER NOT NULL DEFAULT 4 CHECK (ip_version IN (4, 6)),
    mode            TEXT NOT NULL CHECK (mode IN ('Allowlist', 'Blocklist')),
    description     TEXT NOT NULL DEFAULT '',
    sort_order      INTEGER NOT NULL DEFAULT 100,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, cidr, mode)
);

CREATE INDEX IF NOT EXISTS idx_ip_rules_org_mode_order
    ON ip_rules (organization_id, mode, sort_order);

CREATE TABLE IF NOT EXISTS rate_limit_rules (
    id                  TEXT PRIMARY KEY,
    organization_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tunnel_id           TEXT REFERENCES tunnels(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    scope               TEXT NOT NULL DEFAULT 'per_ip' CHECK (scope IN ('per_ip', 'per_tunnel')),
    path_pattern        TEXT NOT NULL DEFAULT '/*',
    requests_per_minute INTEGER NOT NULL CHECK (requests_per_minute >= 1 AND requests_per_minute <= 100000),
    window_sec          INTEGER NOT NULL DEFAULT 60 CHECK (window_sec >= 1 AND window_sec <= 86400),
    burst               INTEGER NOT NULL DEFAULT 20 CHECK (burst >= 1 AND burst <= 100000),
    action              TEXT NOT NULL DEFAULT 'block_429' CHECK (action IN ('block_429', 'log_only')),
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, name)
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_rules_org_enabled
    ON rate_limit_rules (organization_id, enabled);

CREATE TABLE IF NOT EXISTS security_events (
    id               TEXT PRIMARY KEY,
    organization_id  TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    actor_id         TEXT REFERENCES users(id) ON DELETE SET NULL,
    actor_email      TEXT NOT NULL DEFAULT '',
    category         TEXT NOT NULL CHECK (category IN ('auth', 'policy', 'ip_rule', 'rate_limit', 'api_token', 'session', 'idp')),
    severity         TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    event_type       TEXT NOT NULL,
    source_ip        TEXT NOT NULL DEFAULT '',
    target           TEXT NOT NULL DEFAULT '',
    outcome          TEXT NOT NULL DEFAULT '',
    enforcement_mode TEXT NOT NULL DEFAULT 'enforced' CHECK (enforcement_mode IN ('enforced', 'configured', 'simulated', 'unavailable')),
    message          TEXT NOT NULL,
    metadata         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_org_created
    ON security_events (organization_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_actor_created
    ON security_events (actor_id, created_at DESC);

-- Append-only enforcement for audit_events:
-- Blocks all UPDATEs and all direct DELETEs, while still allowing PostgreSQL
-- ON DELETE CASCADE triggered when a parent organization row is deleted.
CREATE OR REPLACE FUNCTION prevent_audit_events_mutation()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'audit_events table is append-only and cannot be updated';
    END IF;
    IF TG_OP = 'DELETE' AND pg_trigger_depth() = 0 THEN
        RAISE EXCEPTION 'audit_events table is append-only and cannot be deleted directly';
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_events_immutable ON audit_events;
CREATE TRIGGER trg_audit_events_immutable
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_events_mutation();

COMMIT;
