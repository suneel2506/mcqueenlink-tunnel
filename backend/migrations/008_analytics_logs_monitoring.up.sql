-- MCQUEENLINK TUNNEL — Phase 8 PostgreSQL Migration (Up)
-- Target: PostgreSQL 16+
-- Adds structured log categories/connector linkage/metadata, relay-only traffic_measurements
-- (empty until Phase 9 relay writes real ingress data), connector_heartbeat_history for
-- transitions/reconnections, and telemetry_retention_policies with bounded indexes.

BEGIN;

-- 1. Extend structured_logs for full Logs Explorer (category, connector link, actor, IP, action, metadata)
ALTER TABLE structured_logs
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'system',
    ADD COLUMN IF NOT EXISTS connector_id TEXT REFERENCES connectors(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS actor_email TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_ip TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE structured_logs DROP CONSTRAINT IF EXISTS structured_logs_category_check;
ALTER TABLE structured_logs
    ADD CONSTRAINT structured_logs_category_check
        CHECK (category IN (
            'authentication',
            'organization',
            'tunnel',
            'connector',
            'domain_dns',
            'security',
            'api',
            'system'
        ));

ALTER TABLE structured_logs DROP CONSTRAINT IF EXISTS structured_logs_component_check;
ALTER TABLE structured_logs
    ADD CONSTRAINT structured_logs_component_check
        CHECK (component IN (
            'control-api',
            'quic-transport',
            'connector-agent',
            'http-ingress',
            'auth',
            'security-engine',
            'domain-verifier',
            'websocket-hub',
            'system'
        ));

CREATE INDEX IF NOT EXISTS idx_structured_logs_org_cat_created
    ON structured_logs (organization_id, category, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_structured_logs_org_level_created
    ON structured_logs (organization_id, level, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_structured_logs_org_tunnel_created
    ON structured_logs (organization_id, tunnel_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_structured_logs_org_connector_created
    ON structured_logs (organization_id, connector_id, created_at DESC);

-- 2. Relay-only time-bucketed traffic measurements (never seeded with fabricated metrics)
-- Remains empty until a real relay / data plane writes ingress telemetry buckets.
CREATE TABLE IF NOT EXISTS traffic_measurements (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tunnel_id       TEXT REFERENCES tunnels(id) ON DELETE SET NULL,
    bucket_start    TIMESTAMPTZ NOT NULL,
    bucket_end      TIMESTAMPTZ NOT NULL,
    request_count   BIGINT NOT NULL DEFAULT 0 CHECK (request_count >= 0),
    success_count   BIGINT NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    error_count     BIGINT NOT NULL DEFAULT 0 CHECK (error_count >= 0),
    bytes_in        BIGINT NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out       BIGINT NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    status_2xx      BIGINT NOT NULL DEFAULT 0 CHECK (status_2xx >= 0),
    status_3xx      BIGINT NOT NULL DEFAULT 0 CHECK (status_3xx >= 0),
    status_4xx      BIGINT NOT NULL DEFAULT 0 CHECK (status_4xx >= 0),
    status_5xx      BIGINT NOT NULL DEFAULT 0 CHECK (status_5xx >= 0),
    method_counts   JSONB NOT NULL DEFAULT '{}'::jsonb,
    geo_counts      JSONB NOT NULL DEFAULT '{}'::jsonb,
    avg_latency_ms  INTEGER NOT NULL DEFAULT 0 CHECK (avg_latency_ms >= 0),
    source          TEXT NOT NULL DEFAULT 'relay',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (bucket_end >= bucket_start)
);

CREATE INDEX IF NOT EXISTS idx_traffic_measurements_org_bucket
    ON traffic_measurements (organization_id, bucket_start DESC);

CREATE INDEX IF NOT EXISTS idx_traffic_measurements_org_tunnel_bucket
    ON traffic_measurements (organization_id, tunnel_id, bucket_start DESC);

-- 3. Connector heartbeat history & Online/Offline transition log (truthful agent telemetry only)
CREATE TABLE IF NOT EXISTS connector_heartbeat_history (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    connector_id    TEXT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    status          TEXT NOT NULL,
    previous_status TEXT NOT NULL DEFAULT '',
    event_kind      TEXT NOT NULL DEFAULT 'heartbeat'
        CHECK (event_kind IN ('heartbeat', 'offline_transition', 'reconnected', 'enrolled', 'revoked')),
    version         TEXT NOT NULL DEFAULT '',
    os              TEXT NOT NULL DEFAULT '',
    hostname        TEXT NOT NULL DEFAULT '',
    source_ip       TEXT NOT NULL DEFAULT '',
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connector_hb_history_org_recorded
    ON connector_heartbeat_history (organization_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_connector_hb_history_org_conn_recorded
    ON connector_heartbeat_history (organization_id, connector_id, recorded_at DESC);

-- 4. Bounded telemetry retention configuration per organization and stream
CREATE TABLE IF NOT EXISTS telemetry_retention_policies (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    stream          TEXT NOT NULL
        CHECK (stream IN ('structured_logs', 'traffic_measurements', 'connector_heartbeat_history', 'audit_events')),
    retention_days  INTEGER NOT NULL CHECK (retention_days >= 1 AND retention_days <= 3650),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, stream)
);

COMMIT;
