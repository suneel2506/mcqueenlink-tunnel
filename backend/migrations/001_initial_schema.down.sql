-- MCQUEENLINK TUNNEL — Migration 001 Rollback
-- Drops control-plane tables in reverse foreign-key dependency order.

DROP TABLE IF EXISTS structured_logs;
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS domains;
DROP TABLE IF EXISTS routes;
DROP TABLE IF EXISTS tunnels;
DROP TABLE IF EXISTS connectors;
DROP TABLE IF EXISTS memberships;
DROP TABLE IF EXISTS organizations;
DROP TABLE IF EXISTS users;
