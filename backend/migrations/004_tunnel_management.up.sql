-- MCQUEENLINK TUNNEL — Phase 4 Migration (004 Up)
-- Extends tunnels with structured local-service configuration, hostname/DNS readiness,
-- honest desired vs observed connection states, lifecycle timestamps, and tunnel_events history.

BEGIN;

-- 1. Extend tunnels table with Phase 4 tunnel management columns
ALTER TABLE tunnels
    ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS service_address TEXT NOT NULL DEFAULT '127.0.0.1',
    ADD COLUMN IF NOT EXISTS service_port INTEGER NOT NULL DEFAULT 80,
    ADD COLUMN IF NOT EXISTS service_path TEXT NOT NULL DEFAULT '/',
    ADD COLUMN IF NOT EXISTS domain_id TEXT REFERENCES domains(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS subdomain TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dns_readiness_status TEXT NOT NULL DEFAULT 'Pending DNS',
    ADD COLUMN IF NOT EXISTS desired_state TEXT NOT NULL DEFAULT 'running',
    ADD COLUMN IF NOT EXISTS observed_state TEXT NOT NULL DEFAULT 'Configured',
    ADD COLUMN IF NOT EXISTS last_connected_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS stopped_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS restarted_at TIMESTAMPTZ;

-- 2. Backfill existing tunnel rows with honest state & parsed service defaults
UPDATE tunnels
SET
    desired_state = CASE
        WHEN enabled = TRUE THEN 'running'
        ELSE 'stopped'
    END,
    observed_state = CASE
        WHEN enabled = FALSE THEN 'Offline'
        WHEN connector_id IS NULL OR connector_id = '' THEN 'Waiting for connector'
        ELSE 'Pending'
    END,
    subdomain = CASE
        WHEN subdomain = '' AND position('.' IN hostname) > 1 THEN split_part(hostname, '.', 1)
        ELSE subdomain
    END
WHERE desired_state = 'running' AND observed_state = 'Configured';

-- 3. Expand protocol constraint to support HTTP, HTTPS, WebSocket (preserving legacy HTTP/HTTPS & TCP)
ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_protocol_check;
ALTER TABLE tunnels
    ADD CONSTRAINT tunnels_protocol_check
    CHECK (protocol IN ('HTTP', 'HTTPS', 'WebSocket', 'HTTP/HTTPS', 'TCP'));

-- 4. Add Phase 4 integrity constraints on tunnels
ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_service_port_check;
ALTER TABLE tunnels
    ADD CONSTRAINT tunnels_service_port_check
    CHECK (service_port >= 1 AND service_port <= 65535);

ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_desired_state_check;
ALTER TABLE tunnels
    ADD CONSTRAINT tunnels_desired_state_check
    CHECK (desired_state IN ('running', 'stopped'));

ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_observed_state_check;
ALTER TABLE tunnels
    ADD CONSTRAINT tunnels_observed_state_check
    CHECK (observed_state IN ('Configured', 'Waiting for connector', 'Pending', 'Offline'));

ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_dns_readiness_check;
ALTER TABLE tunnels
    ADD CONSTRAINT tunnels_dns_readiness_check
    CHECK (dns_readiness_status IN ('Pending DNS', 'Domain Verified (Pending Relay)', 'Unconfigured'));

CREATE INDEX IF NOT EXISTS idx_tunnels_org_desired_observed
    ON tunnels (organization_id, desired_state, observed_state);

CREATE INDEX IF NOT EXISTS idx_tunnels_org_domain
    ON tunnels (organization_id, domain_id);

-- 5. Create tunnel_events table for organization-scoped tunnel lifecycle and configuration history
CREATE TABLE IF NOT EXISTS tunnel_events (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tunnel_id       TEXT NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
    actor_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
    actor_email     TEXT NOT NULL,
    actor_role      TEXT NOT NULL,
    event_type      TEXT NOT NULL CHECK (event_type IN (
                        'tunnel.created',
                        'tunnel.updated',
                        'tunnel.hostname_updated',
                        'tunnel.connector_changed',
                        'tunnel.start_requested',
                        'tunnel.stop_requested',
                        'tunnel.restart_requested',
                        'tunnel.deleted'
                    )),
    desired_state   TEXT NOT NULL CHECK (desired_state IN ('running', 'stopped')),
    observed_state  TEXT NOT NULL CHECK (observed_state IN ('Configured', 'Waiting for connector', 'Pending', 'Offline')),
    message         TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tunnel_events_org_tunnel_time
    ON tunnel_events (organization_id, tunnel_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_tunnel_events_org_time
    ON tunnel_events (organization_id, created_at DESC);

COMMIT;
