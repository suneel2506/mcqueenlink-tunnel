# MCQUEENLINK TUNNEL

**Your Network. Your Tunnels. Your Control.**

MCQUEENLINK TUNNEL is an independently developed, free public cloud tunneling and network management platform inspired by the publicly documented workflows of Cloudflare Tunnel. It enables developers, students, teams, and organizations to securely expose local applications running on Windows or Linux machines without opening inbound firewall ports or paying for subscription tiers.

> **Independence Notice:** MCQUEENLINK TUNNEL is an independent software platform and is not affiliated with, endorsed by, or derived from Cloudflare proprietary assets or source code.

---

## Free Service Policy

All customer features on MCQUEENLINK TUNNEL are **100% free**:
- No paid subscription tiers, mandatory upgrades, or payment gateways.
- Personal workspaces and multi-user organizations with role-based access control and team invitations are included free.
- Technical fair-use quotas (rate limits, connection limits, and abuse protection) protect shared relay infrastructure without locking features behind paywalls.

---

## Repository Overview

```text
/
├── src/                  # React 19 + TypeScript + Vite 8 + Tailwind CSS v4 frontend
│   ├── components/       # Design system primitives, charts, interactive topology, navigation & org switcher
│   ├── contexts/         # Router, dark/light theme, AuthContext, and app state (live API + demo fallback)
│   ├── layouts/          # Public site layout & authenticated management console layout
│   ├── pages/            # Public pages, auth flows, Organization Overview/Settings, Team, Invitations, & console modules
│   ├── services/         # Typed REST API client (authApi, organizationApi, invitationApi, control API), WS client, fixtures
│   ├── types/            # Shared TypeScript domain contracts
│   └── utils/            # Pure validation, route-guard, org RBAC & tunnel state helpers + node:test unit tests
├── backend/              # Go 1.22 net/http control API, public relay, connector agent, pgx/v5 PostgreSQL, WS Hub
│   ├── cmd/server/       # Control API server (`mcqueenlink-server`), migration runner & retention pruner
│   ├── cmd/relay/        # Public TLS 1.3 connector listener & HTTP/WS ingress (`mcqueenlink-relay`)
│   ├── cmd/connector/    # Outbound connector agent (`mcqueenlink-agent`) with loopback `/healthz`
│   ├── internal/         # Auth, protocol, transport, agentauth, router, forwarder, relay, connector, observability, version
│   ├── migrations/       # Versioned SQL up/down migrations (001..008)
│   ├── packaging/        # Debian systemd units (`server`, `relay`, `agent`), Nginx config & Windows PowerShell service installer
│   ├── scripts/          # Reproducible 3-binary release builder (`build-release.sh`) & PostgreSQL backup/restore (`db-backup.sh`, `db-restore.sh`)
│   ├── api/openapi.yaml  # OpenAPI 3.1 REST API contract
│   ├── tests/            # Phase 1–10 unit, integration, E2E networking, security, and benchmark test suites
│   └── Dockerfile        # Hardened multi-binary non-root production image
├── docs/                 # Architecture, protocol, audit report, release notes, deployment & troubleshooting runbooks
├── docker-compose.yml        # Local development stack (PostgreSQL + Go API + optional Redis)
├── docker-compose.prod.yml   # Hardened production stack (internal-only DB/Redis, loopback-bound API/relay)
├── ROADMAP.md            # 10-Phase platform transformation roadmap (Phases 1–10 Verified)
├── FEATURE_STATUS.md     # Honest implementation status matrix
├── API_CONTRACT.md       # Frontend-to-backend REST, Relay & WebSocket contract summary
└── SECURITY.md           # Security architecture, threat model, and non-negotiable rules
```

---

## Local Development & Release Engineering

### Frontend (React + Vite)
```bash
npm install
npm run dev      # Starts on http://localhost:3000
npm run lint     # TypeScript strict type-check (tsc --noEmit)
npm run build    # Production bundle verification
```

### Frontend Unit Tests
```bash
npx --yes tsx --test src/utils/*.test.ts src/services/apiClient.test.ts
```

### Backend, Public Relay & Connector Agent (Go 1.22+ & PostgreSQL)
```bash
cp .env.example .env
# Edit POSTGRES_PASSWORD and AUTH_JWT_SECRET (32+ random bytes) in .env
docker compose up -d postgres
cd backend && go mod tidy && go test -v -race ./...
# Validate migration pairs offline and apply migrations (001 through 008):
go run ./cmd/server -validate-migrations
go run ./cmd/server -migrate-up
go run ./cmd/server
# Start local Public Relay (TLS 1.3 connector listener + HTTP/HTTPS ingress):
go run ./cmd/relay -http-addr 127.0.0.1:8088 -https-addr 127.0.0.1:8443 -agent-addr 127.0.0.1:9443
# Start Connector Agent with loopback health server:
go run ./cmd/connector -org-id <ORG_ID> -connector-id <CONNECTOR_ID> -enroll-token <ENROLL_TOKEN> -health-addr 127.0.0.1:9191
# Build cross-platform Linux & Windows release binaries (agent, relay, server) + SHA256SUMS + BUILD_MANIFEST.json:
./scripts/build-release.sh
```

See `ROADMAP.md`, `FEATURE_STATUS.md`, `API_CONTRACT.md`, `SECURITY.md`, `docs/PHASE10_AUDIT_REPORT.md`, `docs/RELEASE_NOTES.md`, `docs/TROUBLESHOOTING.md`, `docs/CONNECTOR_PROTOCOL.md`, `docs/RELAY_DEPLOYMENT.md`, and `docs/LOCAL_INTEGRATION_TESTING.md` for full specifications and operational runbooks.

