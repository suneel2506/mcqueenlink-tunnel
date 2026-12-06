-- MCQUEENLINK TUNNEL — Phase 8 PostgreSQL Migration (Down)

BEGIN;

DROP TABLE IF EXISTS telemetry_retention_policies;
DROP TABLE IF EXISTS connector_heartbeat_history;
DROP TABLE IF EXISTS traffic_measurements;

DROP INDEX IF EXISTS idx_structured_logs_org_connector_created;
DROP INDEX IF EXISTS idx_structured_logs_org_tunnel_created;
DROP INDEX IF EXISTS idx_structured_logs_org_level_created;
DROP INDEX IF EXISTS idx_structured_logs_org_cat_created;

ALTER TABLE structured_logs DROP CONSTRAINT IF EXISTS structured_logs_category_check;
ALTER TABLE structured_logs DROP CONSTRAINT IF EXISTS structured_logs_component_check;
ALTER TABLE structured_logs
    ADD CONSTRAINT structured_logs_component_check
        CHECK (component IN ('control-api', 'quic-transport', 'connector-agent', 'http-ingress', 'auth'));

ALTER TABLE structured_logs
    DROP COLUMN IF EXISTS metadata,
    DROP COLUMN IF EXISTS action,
    DROP COLUMN IF EXISTS source_ip,
    DROP COLUMN IF EXISTS actor_email,
    DROP COLUMN IF EXISTS actor_id,
    DROP COLUMN IF EXISTS connector_id,
    DROP COLUMN IF EXISTS category;

COMMIT;
