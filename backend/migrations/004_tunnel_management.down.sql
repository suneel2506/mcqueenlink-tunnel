-- MCQUEENLINK TUNNEL — Phase 4 Migration (004 Down)
-- Rolls back tunnel_events and Phase 4 columns on tunnels.

BEGIN;

DROP INDEX IF EXISTS idx_tunnel_events_org_time;
DROP INDEX IF EXISTS idx_tunnel_events_org_tunnel_time;
DROP TABLE IF EXISTS tunnel_events;

DROP INDEX IF EXISTS idx_tunnels_org_domain;
DROP INDEX IF EXISTS idx_tunnels_org_desired_observed;

ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_dns_readiness_check;
ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_observed_state_check;
ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_desired_state_check;
ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_service_port_check;

-- Normalize any Phase 4 protocols before restoring Phase 1 protocol CHECK
UPDATE tunnels
SET protocol = 'HTTP/HTTPS'
WHERE protocol IN ('HTTP', 'HTTPS', 'WebSocket');

ALTER TABLE tunnels DROP CONSTRAINT IF EXISTS tunnels_protocol_check;
ALTER TABLE tunnels
    ADD CONSTRAINT tunnels_protocol_check
    CHECK (protocol IN ('HTTP/HTTPS', 'TCP'));

ALTER TABLE tunnels
    DROP COLUMN IF EXISTS restarted_at,
    DROP COLUMN IF EXISTS stopped_at,
    DROP COLUMN IF EXISTS started_at,
    DROP COLUMN IF EXISTS last_connected_at,
    DROP COLUMN IF EXISTS observed_state,
    DROP COLUMN IF EXISTS desired_state,
    DROP COLUMN IF EXISTS dns_readiness_status,
    DROP COLUMN IF EXISTS subdomain,
    DROP COLUMN IF EXISTS domain_id,
    DROP COLUMN IF EXISTS service_path,
    DROP COLUMN IF EXISTS service_port,
    DROP COLUMN IF EXISTS service_address,
    DROP COLUMN IF EXISTS description;

COMMIT;
