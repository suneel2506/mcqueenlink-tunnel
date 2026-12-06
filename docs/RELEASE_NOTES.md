# MCQUEENLINK TUNNEL — Release Notes (`v1.0.0-phase10`)

**Release Tag:** `v1.0.0-phase10`  
**Protocol Version:** `mql-tunnel/v1` (`MQL1`)  
**Licensing & Pricing Model:** 100% Free Forever (No paid plans, billing walls, or subscription restrictions)

---

## 1. Release Summary

Phase 10 completes the 10-phase architectural transformation of **MCQUEENLINK TUNNEL** into a production-hardened, release-engineered public cloud tunneling and network management platform.

This release delivers:
- **3-Binary Reproducible Release Pipeline (`backend/scripts/build-release.sh`)**: Cross-compiles `mcqueenlink-agent`, `mcqueenlink-relay`, and `mcqueenlink-server` for `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64` with embedded `-ldflags` (`Version`, `GitCommit`, `BuildTime`), verified `SHA256SUMS`, and `BUILD_MANIFEST.json`.
- **Full Codebase Security & Reliability Audit (`docs/PHASE10_AUDIT_REPORT.md`)**: Remediated P0/P1 findings including `cmd/relay/main.go` PostgreSQL pool initialization (`database.NewPool`), socket-level DNS-rebinding SSRF protection (`safeLocalDialContext`), SNI certificate expiration enforcement, and trusted proxy CIDR wiring.
- **Bounded Runtime Resource Controls**:
  - `MaxTotalSessions`: `1024` (`MaxSessionsPerOrg`: `32`)
  - `MaxTotalTunnels`: `4096` (`MaxTunnelsPerOrg`: `128`)
  - `MaxConcurrentRequests`: `2048` on relay (`503 RELAY_BACKPRESSURE_LIMIT` when saturated)
  - `MaxConcurrentForwards`: `256` on connector agent (`503` backpressure + 5s graceful shutdown drain)
  - `MaxRateLimitBuckets`: `16384` (bounded eviction against IP spoofing floods)
  - `MaxHTTPBodyBytes`: `10 MiB` (`10485760` bytes)
  - `MaxWSFrameBytes`: `1 MiB` (`1048576` bytes)
- **Dead-Session Reaping & Watchdog**:
  - Relay background reaper (`ReapStaleSessions`) evicts silent connector sessions exceeding `90s` without heartbeat frames and transitions connectors/tunnels to `Offline`.
  - Connector agent heartbeat loop enforces a pong timeout watchdog and triggers clean reconnect with jittered exponential backoff (`1s` to `60s`) when the relay stops acknowledging heartbeats.
- **Database Reliability & Operations**:
  - Offline SQL migration pair validator (`database.ValidateMigrations` / `-validate-migrations`).
  - Configurable `pgxpool` bounds (`DB_MAX_CONNS`, `DB_MIN_CONNS`, `DB_MAX_CONN_LIFETIME_MIN`, `DB_MAX_CONN_IDLE_MIN`).
  - Transaction-safe log and telemetry retention pruner (`database.PruneExpiredRecords` / `-prune-retention-days`).
  - Automated `pg_dump` backup (`backend/scripts/db-backup.sh`) and `pg_restore` verification (`backend/scripts/db-restore.sh`) scripts with SHA-256 checksums.
- **Production Deployment Artifacts**:
  - Hardened multi-binary `backend/Dockerfile` (`nonroot:nonroot` UID `65532`).
  - `docker-compose.prod.yml` keeping PostgreSQL and Redis isolated on `mql_internal` and binding control/relay ports to loopback `127.0.0.1` behind TLS reverse proxy.
  - Hardened Debian systemd units (`mcqueenlink-server.service`, `mcqueenlink-relay.service`, `mcqueenlink-agent.service`) and Nginx config (`backend/packaging/nginx/mcqueenlink-control.conf`).
  - Separated environment templates (`.env.development.example`, `.env.test.example`, `.env.production.example`).

---

## 2. Binary & Checksum Verification

To build and verify all release artifacts on a Go 1.22+ host:

```bash
VERSION=1.0.0-phase10 ./backend/scripts/build-release.sh
sha256sum -c backend/dist/release/SHA256SUMS
./backend/dist/release/mcqueenlink-server-linux-amd64 -version
./backend/dist/release/mcqueenlink-relay-linux-amd64 -version
./backend/dist/release/mcqueenlink-agent-linux-amd64 -version
```

---

## 3. Upgrade & Rollback Summary

- **Upgrade**: Create a verified database backup via `./backend/scripts/db-backup.sh`, validate migrations with `mcqueenlink-server -validate-migrations`, apply `mcqueenlink-server -migrate-up`, and restart `mcqueenlink-server` and `mcqueenlink-relay`. Connected `mcqueenlink-agent` instances automatically reconnect with jittered backoff.
- **Rollback**: Stop services, run `mcqueenlink-server -migrate-down` (or restore the pre-upgrade dump via `CONFIRM_RESTORE=yes ./backend/scripts/db-restore.sh <dump>`), and redeploy the prior binary version.
