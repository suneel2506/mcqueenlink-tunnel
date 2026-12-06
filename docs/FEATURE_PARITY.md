# MCQUEENLINK TUNNEL — Feature Completion & Parity Checklist

Honest tracking of every platform capability across UI, backend, and operational limits.

| Feature Area | Frontend UI | Backend / Runtime Status | Operational Notes & Honest Limits |
| :--- | :--- | :--- | :--- |
| Public Website (Home, Features, Docs, Pricing, Status, Contact, Auth) | Implemented | Static / Demo Auth | Full Argon2id session login & registration endpoints activate in Phase 3. |
| Control API Health & OpenAPI (`GET /api/v1/health`, `openapi.yaml`) | Integrated | Implemented (Go 1.22 `net/http`) | Verifies PostgreSQL pool connectivity; frontend checks health on startup and falls back cleanly when offline. |
| Organizations & Tenant Isolation (`GET /api/v1/organizations`) | Integrated | Implemented (`pgx/v5` + membership check) | Server verifies membership on every `X-Organization-ID`; cross-tenant requests return `403` / `404`. |
| Tunnel Management (`GET/POST /api/v1/tunnels`, `GET/PATCH/DELETE /api/v1/tunnels/{id}`) | Integrated | Implemented (PostgreSQL + audit + WS broadcast) | Persists tunnel configs & default routes in PostgreSQL; live QUIC data-plane forwarding activates in Phase 5. |
| Connectors & Domains Registry (`GET /api/v1/connectors`, `GET /api/v1/domains`) | Integrated | Implemented (Read endpoints) | Connector registration mutations activate in Phase 4; outbound QUIC/TLS 1.3 agents ship in Phase 5. |
| Overview Analytics & Structured Logs (`GET /api/v1/analytics/overview`, `GET /api/v1/logs`) | Integrated | Implemented (PostgreSQL aggregation & filtering) | Time-series traffic charts still use demo series until Phase 8 telemetry ingestion. |
| Real-Time WebSockets (`WS /api/v1/ws`) | Integrated | Implemented (`gorilla/websocket` org-scoped Hub) | Authenticated upgrade + strict Origin check + org-scoped channels (`tunnel.status`, `connector.health`, `traffic.update`, `notification.created`, `log.entry`). |
| DNS Records Management | Implemented | Demo Fixtures | Never claims external DNS changes without Phase 6 provider API confirmation. |
| Security Module (Access Policies, IP Lists, Rate Limits, TLS, Audit) | Implemented | UI Configured Only (Audit writes live on tunnel CRUD) | Policy/IP/rate-limit enforcement activates in Phase 7; no false claim of active WAF/DDoS protection. |
| Public Internet Reachability (Home Server / CGNAT) | Documented | Phase 6 / Phase 9 | Requires public IPv4 + port forwarding, public IPv6, or external VPS relay if behind CGNAT. |
