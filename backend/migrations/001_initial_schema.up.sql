-- MCQUEENLINK TUNNEL — Migration 001: Initial Control Plane Schema
-- Compatible with PostgreSQL 15/16+ on Debian Linux

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Active'
        CHECK (status IN ('Active', 'Invited', 'Suspended')),
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_active_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL DEFAULT 'Self-Hosted Community'
        CHECK (plan IN ('Self-Hosted Community', 'Team Operations', 'Enterprise Relay')),
    region TEXT NOT NULL DEFAULT 'Debian Home Server (Local)',
    status TEXT NOT NULL DEFAULT 'Active'
        CHECK (status IN ('Active', 'Suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS memberships (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role TEXT NOT NULL
        CHECK (role IN ('Super Admin', 'Organization Admin', 'Developer', 'Viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, organization_id)
);

CREATE INDEX IF NOT EXISTS idx_memberships_org_id ON memberships (organization_id);
CREATE INDEX IF NOT EXISTS idx_memberships_user_id ON memberships (user_id);

CREATE TABLE IF NOT EXISTS connectors (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    platform TEXT NOT NULL
        CHECK (platform IN ('Debian Linux (amd64)', 'Debian Linux (arm64)', 'Windows (amd64)')),
    version TEXT NOT NULL DEFAULT '0.2.0-dev',
    transport TEXT NOT NULL DEFAULT 'QUIC / TLS 1.3',
    status TEXT NOT NULL DEFAULT 'Offline'
        CHECK (status IN ('Online', 'Degraded', 'Offline', 'Connecting')),
    ip_address TEXT NOT NULL DEFAULT '',
    public_key_id TEXT NOT NULL,
    credential_hash TEXT NOT NULL DEFAULT '',
    cpu_percent INTEGER NOT NULL DEFAULT 0 CHECK (cpu_percent >= 0 AND cpu_percent <= 100),
    memory_mb INTEGER NOT NULL DEFAULT 0 CHECK (memory_mb >= 0),
    uptime_label TEXT NOT NULL DEFAULT 'Pending agent',
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, name),
    UNIQUE (organization_id, public_key_id)
);

CREATE INDEX IF NOT EXISTS idx_connectors_org_status ON connectors (organization_id, status);

CREATE TABLE IF NOT EXISTS tunnels (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    connector_id TEXT REFERENCES connectors(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    local_origin TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'HTTP/HTTPS'
        CHECK (protocol IN ('HTTP/HTTPS', 'TCP')),
    status TEXT NOT NULL DEFAULT 'Disconnected'
        CHECK (status IN ('Connected', 'Disconnected', 'Connecting', 'Error', 'Disabled')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    requests_24h BIGINT NOT NULL DEFAULT 0 CHECK (requests_24h >= 0),
    bandwidth_gb DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (bandwidth_gb >= 0),
    error_rate DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (error_rate >= 0 AND error_rate <= 100),
    latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    last_heartbeat_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, hostname)
);

CREATE INDEX IF NOT EXISTS idx_tunnels_org_status ON tunnels (organization_id, status);
CREATE INDEX IF NOT EXISTS idx_tunnels_org_created ON tunnels (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tunnels_connector ON tunnels (connector_id);

CREATE TABLE IF NOT EXISTS routes (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tunnel_id TEXT NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    path_prefix TEXT NOT NULL DEFAULT '/',
    origin_address TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tunnel_id, hostname, path_prefix)
);

CREATE INDEX IF NOT EXISTS idx_routes_tunnel_id ON routes (tunnel_id);
CREATE INDEX IF NOT EXISTS idx_routes_org_hostname ON routes (organization_id, hostname);

CREATE TABLE IF NOT EXISTS domains (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending Verification'
        CHECK (status IN ('Verified', 'Verified (Demo)', 'Pending Verification', 'Error')),
    verification_token TEXT NOT NULL,
    certificate_status TEXT NOT NULL DEFAULT 'Pending DNS'
        CHECK (certificate_status IN ('Issued', 'Issued (Simulated)', 'Pending DNS', 'Expiring Soon', 'Not Provisioned')),
    certificate_expiry TEXT NOT NULL DEFAULT 'Not issued',
    dns_provider TEXT NOT NULL DEFAULT 'Manual / Pending Phase 6 API',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, domain_name)
);

CREATE INDEX IF NOT EXISTS idx_domains_org_id ON domains (organization_id);

CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL DEFAULT '{}',
    expires_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_org_id ON api_tokens (organization_id);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user_id ON api_tokens (user_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    actor_email TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_org_created ON audit_events (organization_id, created_at DESC);

CREATE TABLE IF NOT EXISTS structured_logs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tunnel_id TEXT REFERENCES tunnels(id) ON DELETE SET NULL,
    level TEXT NOT NULL CHECK (level IN ('INFO', 'WARN', 'ERROR', 'DEBUG')),
    component TEXT NOT NULL CHECK (component IN ('control-api', 'quic-transport', 'connector-agent', 'http-ingress', 'auth')),
    correlation_id TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_structured_logs_org_created ON structured_logs (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_structured_logs_tunnel_id ON structured_logs (tunnel_id);
