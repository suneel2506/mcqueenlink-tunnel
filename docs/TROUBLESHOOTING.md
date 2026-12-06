# MCQUEENLINK TUNNEL — Operations, Upgrade, Rollback & Troubleshooting Runbook

This guide covers day-2 operations, database backup and recovery, safe upgrades and rollbacks, and common troubleshooting procedures for `mcqueenlink-server`, `mcqueenlink-relay`, and `mcqueenlink-agent`.

---

## 1. Health & Observability Endpoints

| Component | Endpoint | Purpose |
| :--- | :--- | :--- |
| **Control Server (`mcqueenlink-server`)** | `GET /api/v1/health` | Liveness, version (`1.0.0-phase10`), uptime, PostgreSQL/Redis status |
| **Control Server (`mcqueenlink-server`)** | `GET /api/v1/health/components` | Component-level operational readiness (`Operational`, `Degraded`, `Offline`, `Not configured`) |
| **Public Relay (`mcqueenlink-relay`)** | `GET /_mcqueenlink/healthz` | Relay liveness, active connector sessions, registered tunnel routes, protocol version |
| **Public Relay (`mcqueenlink-relay`)** | `GET /_mcqueenlink/readyz` | Relay readiness check |
| **Public Relay (`mcqueenlink-relay`)** | `GET /_mcqueenlink/metrics` | Real-time counters (`activeSessions`, `inFlightRequests`, `backpressureRejections`, `heartbeatTimeouts`, `goroutines`, `heapAllocBytes`) |
| **Connector Agent (`mcqueenlink-agent`)** | `GET http://127.0.0.1:9191/healthz` | Loopback-only agent health, session ID, active stream count, and last heartbeat pong age |

---

## 2. Database Backup, Restore & Retention Pruning

### Creating a Verified Backup
```bash
export DATABASE_URL="postgres://mcqueenlink:<PASSWORD>@127.0.0.1:5432/mcqueenlink?sslmode=disable"
./backend/scripts/db-backup.sh ./backups
```
This creates a compressed custom-format dump (`mcqueenlink_backup_<UTC>.dump`) and a companion `.sha256` file, and verifies the archive table of contents via `pg_restore --list`.

### Restoring from Backup
```bash
export DATABASE_URL="postgres://mcqueenlink:<PASSWORD>@127.0.0.1:5432/mcqueenlink?sslmode=disable"
CONFIRM_RESTORE=yes ./backend/scripts/db-restore.sh ./backups/mcqueenlink_backup_<UTC>.dump
```
`db-restore.sh` verifies the SHA-256 checksum prior to running `pg_restore --clean --if-exists --no-owner --no-privileges --single-transaction`.

### Offline Migration Validation & Retention Pruning
```bash
# Validate 001..008 migration pairs without requiring a database connection:
mcqueenlink-server -validate-migrations

# Prune historical traffic measurements and system logs older than 30 days:
mcqueenlink-server -prune-retention-days 30
```
> Note: `audit_events` are protected by PostgreSQL trigger `trg_audit_events_immutable` and are never deleted by retention pruning.

---

## 3. Upgrade & Rollback Guide

### Safe Upgrade Procedure
1. **Backup PostgreSQL**: Run `./backend/scripts/db-backup.sh` and confirm checksum verification passes.
2. **Validate Migrations**: Run `./mcqueenlink-server -validate-migrations`.
3. **Apply Migrations**: Run `./mcqueenlink-server -migrate-up`.
4. **Rolling Restart**:
   - Restart `mcqueenlink-server` (`systemctl restart mcqueenlink-server` or `docker compose -f docker-compose.prod.yml up -d control-server`).
   - Restart `mcqueenlink-relay` (`systemctl restart mcqueenlink-relay` or `docker compose -f docker-compose.prod.yml up -d public-relay`). Connected `mcqueenlink-agent` instances will drain in-flight requests and reconnect automatically within `1s–5s`.

### Rollback Procedure
1. Stop `mcqueenlink-relay` and `mcqueenlink-server`.
2. If a schema migration must be reverted, either run `./mcqueenlink-server -migrate-down` or restore the pre-upgrade dump using `CONFIRM_RESTORE=yes ./backend/scripts/db-restore.sh <dump-file>`.
3. Replace binaries with the previous release and verify `sha256sum -c SHA256SUMS`.
4. Start `mcqueenlink-server` and `mcqueenlink-relay`.

---

## 4. Troubleshooting Guide

### Symptom 1: Connector Agent Remains `Pending` or `Offline`
- **Check Enrollment Token**: Enrollment tokens (`mql_enr_...`) are single-use and expire after 15 minutes. If expired (`401 ENROLLMENT_TOKEN_EXPIRED`), generate a new token in `/app/connectors`.
- **Check Credential Permissions**: On Linux, verify `/etc/mcqueenlink/agent-credentials.json` is owned by the service user with `0600` permissions.
- **Check Relay TLS & Clock Sync**: The relay HMAC-SHA256 handshake rejects clock skew beyond `±60 seconds`. Ensure `chrony` or `systemd-timesyncd` is active on both the connector host and relay server.

### Symptom 2: Public Visitor Receives `503 Connector Offline` or `503 Relay Backpressure Limit`
- **`CONNECTOR_OFFLINE`**: The tunnel's assigned connector is disconnected or missed heartbeats for >90 seconds (`ReapStaleSessions`). Check `GET http://127.0.0.1:9191/healthz` on the connector machine.
- **`RELAY_BACKPRESSURE_LIMIT`**: In-flight requests reached `MaxConcurrentRequests` (`2048` on relay) or `MaxConcurrentForwards` (`256` on agent). Inspect `GET /_mcqueenlink/metrics` (`inFlightRequests` and `backpressureRejections`).

### Symptom 3: Public Visitor Receives `502 Bad Gateway (Local Service Unreachable)`
- The connector agent is online, but the target local service (`serviceAddress:servicePort`) refused the connection or failed `safeLocalDialContext` SSRF checks.
- Verify the local app is listening on the configured loopback/RFC1918 address and port, and confirm the target hostname does not resolve to a public IP or link-local metadata IP (`169.254.169.254`).

### Symptom 4: Client IP Rules or Rate Limits Match the Reverse Proxy IP Instead of Visitor IP
- By default, `TRUSTED_PROXY_CIDRS` is empty (fail-closed) and `X-Forwarded-For` is ignored.
- When running behind Nginx or a local load balancer on `127.0.0.1`, set `TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128` in `/etc/mcqueenlink/server.env` and `/etc/mcqueenlink/relay.env`.
