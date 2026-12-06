# MCQUEENLINK TUNNEL — API Contract

Full OpenAPI 3.1 specification: `backend/api/openapi.yaml`
Frontend typed client: `src/services/apiClient.ts` & `src/services/wsClient.ts`

## Standard Response Envelope

All JSON endpoints return a consistent envelope:

```json
{
  "ok": true,
  "data": {},
  "pagination": { "page": 1, "pageSize": 50, "total": 12, "totalPages": 1 },
  "meta": {
    "mode": "live-backend",
    "timestamp": "2026-12-05T12:00:00Z",
    "requestId": "req_01j9..."
  }
}
```

Error responses return `ok: false` with structured error metadata (`code`, `message`, optional `field`).

## Implemented Customer Authentication Endpoints (Phase 2)

Cookie-mutating endpoints (`refresh`, `logout`) require `credentials: 'include'`, `X-Requested-With: XMLHttpRequest`, and an allowed `Origin` header. Auth endpoints enforce per-IP rate limiting (`429 Too Many Requests` + `Retry-After`) and `Cache-Control: no-store`.

| Method & Path | Auth / Cookie | Purpose |
| :--- | :--- | :--- |
| `POST /api/v1/auth/register` | Public (Rate-limited) | Validate input, Argon2id-hash password, atomically create user + personal workspace (`Organization Admin`, `isPersonal: true`), issue single-use email verification token |
| `POST /api/v1/auth/verify-email` | Public (Rate-limited) | Consume single-use verification token (`SHA-256` hashed in PostgreSQL) and activate account |
| `POST /api/v1/auth/login` | Public (Rate-limited) | Verify Argon2id hash (timing-equalized) & email verification, issue short-lived HS256 JWT access token + `HttpOnly`/`Secure`/`SameSite=Lax` refresh cookie |
| `POST /api/v1/auth/refresh` | `mql_refresh_token` Cookie + CSRF | Rotate refresh token family; immediately revoke entire session family if token replay is detected |
| `POST /api/v1/auth/logout` | `mql_refresh_token` Cookie + CSRF | Revoke active refresh session in PostgreSQL and clear `mql_refresh_token` cookie |
| `POST /api/v1/auth/forgot-password` | Public (Rate-limited) | Anti-enumeration `200 OK`; generates single-use hashed password reset token if account exists |
| `POST /api/v1/auth/reset-password` | Public (Rate-limited) | Verify single-use reset token, Argon2id-hash new password, and revoke all existing refresh sessions for user |
| `GET /api/v1/auth/me` | Bearer Access Token | Return authenticated user profile, memberships, and active organization context |

## Implemented Organization, Team & Invitation Endpoints (Phase 3)

Every organization-scoped endpoint enforces server-side membership and role authorization (`Organization Admin`, `Developer`, `Viewer`, plus separate platform `Super Admin`), ignores untrusted client-supplied roles, and returns `Cache-Control: no-store`. Invitation create, resend, accept, and reject endpoints apply per-IP rate limiting.

| Method & Path | Required Role / Access | Purpose |
| :--- | :--- | :--- |
| `GET /api/v1/organizations` | Authenticated User | List organizations where the authenticated user is a member (includes `isPersonal`, `ownerUserId`, `description`, `avatarUrl`, `callerRole`) |
| `POST /api/v1/organizations` | Authenticated User | Create a new free team organization (`isPersonal: false`); caller becomes owner and `Organization Admin` |
| `GET /api/v1/organizations/{id}` | Org Member (`Viewer`+) | Fetch organization details, caller role, member count, tunnel count, connector count, and pending invitation count |
| `PATCH /api/v1/organizations/{id}` | `Organization Admin` / `Super Admin` | Update organization `name`, `description`, `avatarUrl` (`http://`/`https://` only), or `region` |
| `DELETE /api/v1/organizations/{id}` | Org Owner / `Super Admin` | Permanently delete a non-personal organization after matching `confirmName` or `confirmSlug` (blocks personal workspace deletion with `409`) |
| `POST /api/v1/organizations/{id}/transfer-ownership` | Org Owner / `Super Admin` | Transfer ownership to an existing active member (promotes target to `Organization Admin`) |
| `GET /api/v1/organizations/{id}/members` | Org Member (`Viewer`+) | List organization members with role, status, `isOwner`, MFA status, `joinedAt`, and `lastActive` |
| `PATCH /api/v1/organizations/{id}/members/{userId}` | `Organization Admin` / `Super Admin` | Change a member's org role (`Organization Admin`, `Developer`, `Viewer`); blocks self-change (`403`), `Super Admin` assignment (`422`), owner demotion (`409`), and last-admin demotion (`409`) |
| `DELETE /api/v1/organizations/{id}/members/{userId}` | `Organization Admin` / `Super Admin` / Self | Remove a member or voluntarily leave; blocks owner removal (`409`) and last-admin removal (`409`) |
| `GET /api/v1/organizations/{id}/invitations` | `Organization Admin` / `Super Admin` | List organization invitations (pending, accepted, rejected, revoked, expired); never exposes raw tokens |
| `POST /api/v1/organizations/{id}/invitations` | `Organization Admin` / `Super Admin` (Rate-limited) | Create a single-use expiring (`7d`) invitation stored as a `SHA-256` hash (`devInvitationToken` returned only in `development`/`test`) |
| `POST /api/v1/organizations/{id}/invitations/{invitationId}/resend` | `Organization Admin` / `Super Admin` (Rate-limited) | Rotate the invitation's `SHA-256` token hash (immediately invalidating the prior token) and extend expiry |
| `DELETE /api/v1/organizations/{id}/invitations/{invitationId}` | `Organization Admin` / `Super Admin` | Revoke a pending invitation |
| `GET /api/v1/invitations/mine` | Authenticated User | List pending non-expired invitations addressed to the authenticated user's verified email |
| `POST /api/v1/invitations/{token}/accept` | Authenticated Recipient (Rate-limited) | Verify token hash, expiry, single-use status, and recipient email match (`403` on mismatch), then create org membership |
| `POST /api/v1/invitations/{token}/reject` | Authenticated Recipient (Rate-limited) | Verify token hash and recipient email match, then mark invitation `Rejected` |

## Implemented Tunnel Management & Control Plane Endpoints (Phases 2 & 4)

All tunnel endpoints strictly verify organization membership via `X-Organization-ID`, block SSRF/public-IP/metadata local targets (`422`), prevent client status spoofing (recomputing honest `observedState` server-side), and record structured `tunnel_events` and `audit_events`.

| Method & Path | Required Role / Access | Org-Scoped | Purpose |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/health` | Public | No | Service liveness, version (`0.8.0-phase8-analytics-logs-monitoring`), uptime, PostgreSQL/Redis/Relay status |
| `GET /api/v1/tunnels` | `Viewer`+ | Yes | List tunnels with search, status / `desiredState` / `observedState` filters, sort (`name`, `createdAt`, `status`), pagination |
| `POST /api/v1/tunnels` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Create validated tunnel with structured `serviceAddress`, `servicePort`, `protocol` (`HTTP`/`HTTPS`/`WebSocket`), `servicePath`, hostname, optional `connectorId`, and honest `observedState` |
| `GET /api/v1/tunnels/{id}` | `Viewer`+ | Yes | Fetch tunnel details, desired/observed states, timestamps, DNS readiness, and routes (`404` cross-org) |
| `PATCH /api/v1/tunnels/{id}` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Update tunnel name, description, local service target, hostname, or connector binding; recomputes honest `observedState` server-side |
| `DELETE /api/v1/tunnels/{id}` | `Organization Admin` / `Super Admin` | Yes | Permanently delete a tunnel and cascade routes/events (`403` for `Developer` and `Viewer`) |
| `POST /api/v1/tunnels/{id}/start` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Set `desiredState=running`, record `startedAt` + `tunnel.start_requested` event, recompute honest `observedState` (`Pending` or `Waiting for connector`) |
| `POST /api/v1/tunnels/{id}/stop` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Set `desiredState=stopped`, record `stoppedAt` + `tunnel.stop_requested` event, set `observedState=Offline` |
| `POST /api/v1/tunnels/{id}/restart` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Request restart (`desiredState=running`), record `restartedAt` + `tunnel.restart_requested` event |
| `GET /api/v1/tunnels/{id}/events` | `Viewer`+ | Yes | Paginated lifecycle event history (`tunnel_events`) for the tunnel within the active organization |
| `WS /api/v1/ws` | `Viewer`+ | Yes | Real-time organization-scoped events (`tunnel.status`, `connector.health`, `traffic.update`, `notification.created`, `log.entry`, `security.event`, `dashboard.refresh`) |

## Implemented Connector Management & Agent Endpoints (Phase 5)

All connector management endpoints enforce organization membership via `X-Organization-ID`, store enrollment and agent credentials strictly as `SHA-256` hashes, return one-time plaintext tokens only at creation/rotation with `Cache-Control: no-store`, and never trust client- or agent-supplied organization IDs.

| Method & Path | Required Role / Access | Org-Scoped | Purpose |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/connectors` | `Viewer`+ | Yes | List organization connectors with search, `os` (`Windows`/`Linux`), `platform`, `status` (`Pending`/`Online`/`Offline`/`Revoked`/`Error`), and `sortBy` (`name`, `createdAt`, `lastSeenAt`, `status`, `assignedTunnels`); evaluates heartbeat timeout expiry (`Online -> Offline` after 90s) |
| `POST /api/v1/connectors/enrollments` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Create connector in `Pending` status (never `Online`), issue single-use expiring (`15m`) `SHA-256` hashed enrollment token (`Cache-Control: no-store`), and return reference Windows/Linux install examples |
| `GET /api/v1/connectors/{id}` | `Viewer`+ | Yes | Retrieve connector details, status, heartbeat timestamps, and credential prefix (`404` cross-org; never returns plaintext tokens) |
| `PATCH /api/v1/connectors/{id}` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Rename connector or update description (validates per-org name uniqueness) |
| `POST /api/v1/connectors/{id}/revoke` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Mark connector `Revoked`, invalidate enrollment and agent token hashes, and block future enrollment/heartbeats |
| `POST /api/v1/connectors/{id}/rotate-token` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Rotate agent token hash (immediately invalidating prior token) and return new one-time `agentToken` (`Cache-Control: no-store`; `409` if revoked) |
| `DELETE /api/v1/connectors/{id}` | `Organization Admin` / `Super Admin` | Yes | Delete connector and safely unbind associated tunnels (`403` for `Developer` and `Viewer`) |
| `GET /api/v1/connectors/{id}/events` | `Viewer`+ | Yes | Paginated connection and credential lifecycle event history (`connector_events`) |
| `POST /api/v1/agent/enroll` | Single-Use Enrollment Token | Resolved from Token | Atomically redeem single-use enrollment token (`401` expired, `409` reused, `403` cross-org/revoked), issue one-time `agentToken`, keep status `Pending` until first heartbeat |
| `POST /api/v1/agent/heartbeat` | Bearer Agent Token | Resolved from Token | Authenticate agent via `SHA-256` token hash (`401` invalid/rotated, `403` revoked/cross-org), update `lastHeartbeatAt`, and transition connector to `Online` |

## Implemented Domain, DNS, Hostname & TLS Endpoints (Phase 6)

All Phase 6 endpoints enforce organization isolation via `X-Organization-ID`, block cross-organization domain claiming (`409`), separate `customer_instruction` DNS records from `provider_managed` records, perform real `net.Resolver` DNS TXT lookups on verification, and never store or serialize plaintext TLS private keys (`privateKeyStored: false`).

| Method & Path | Required Role / Access | Org-Scoped | Purpose |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/domains` | `Viewer`+ | Yes | List organization domains with `search`, `status`, `sortBy` (`name`, `status`, `createdAt`), `sortDir`, and pagination |
| `POST /api/v1/domains` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Register a domain in `Pending Verification` status, block claiming domains already verified by another org (`409`), and issue a cryptographically random expiring (`24h`) TXT challenge (`_mcqueenlink-verification.<domain>`) |
| `GET /api/v1/domains/{id}` | `Viewer`+ | Yes | Fetch domain details, active TXT challenge, DNS records, tunnel hostname bindings, TLS metadata, domain activity events, and server provider diagnostics (`404` cross-org) |
| `DELETE /api/v1/domains/{id}` | `Organization Admin` / `Super Admin` | Yes | Safely delete domain when no tunnel hostnames reference it (`409` when in use; `403` for `Developer` and `Viewer`) |
| `POST /api/v1/domains/{id}/verify` | `Developer` / `Organization Admin` / `Super Admin` (Rate-limited) | Yes | Perform live DNS TXT lookup (`_mcqueenlink-verification.<domain>`) with constant-time hash comparison, or rotate challenge token (`regenerate: true`); never fakes `Verified` on failed/empty DNS lookup |
| `GET /api/v1/domains/{id}/dns-records` | `Viewer`+ | Yes | List saved DNS configuration records for the domain (`customer_instruction` vs `provider_managed`) |
| `POST /api/v1/domains/{id}/dns-records` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Create validated `A`, `AAAA`, `CNAME`, `TXT`, `MX` (with priority), or `SRV` DNS configuration record (`customer_instruction` when external DNS provider is unconfigured) |
| `PATCH /api/v1/domains/{id}/dns-records/{recordId}` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Update validated DNS record configuration |
| `DELETE /api/v1/domains/{id}/dns-records/{recordId}` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Remove a DNS record configuration from the domain |
| `POST /api/v1/tunnels/{id}/hostnames` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Bind a subdomain on a **verified** organization domain (`422` if unverified) to a tunnel; enforces global hostname uniqueness (`409`) |
| `DELETE /api/v1/tunnels/{id}/hostnames/{hostnameId}` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Remove a tunnel hostname association |
| `GET /api/v1/domains/{id}/certificates` | `Viewer`+ | Yes | List TLS certificate metadata for the domain (`privateKeyStored: false`, zero private-key fields) |
| `POST /api/v1/domains/{id}/certificates` | `Developer` / `Organization Admin` / `Super Admin` | Yes | Check or queue TLS certificate request via configured `CertificateAuthorityProvider` (requires verified domain; honestly returns `Not Configured` when ACME CA env vars are unset) |

## Implemented Security, API Tokens, Active Sessions & Audit Endpoints (Phase 7)

All Phase 7 endpoints enforce organization isolation via `X-Organization-ID` (except user-scoped session controls), scoped API token permissions (`RequireScope`), Control API `per_ip` rate limiting (`WithOrgRateLimit`), `TRUSTED_PROXY_CIDRS` source IP extraction, and PostgreSQL append-only `audit_events` immutability.

| Method & Path | Required Role / Access | Org-Scoped | Purpose |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/security/overview` | `Viewer`+ (`security:read`) | Yes | Security summary counts, honest `ProtectionStatusItem[]` matrix, external IdP status (`Unavailable` unless configured), active sessions, security events, recent logins, suspicious alerts, and audit logs |
| `GET /api/v1/security/policies` | `Viewer`+ (`security:read`) | Yes | List organization & tunnel access policies sorted deterministically by `priority` (ascending) |
| `POST /api/v1/security/policies` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Create access policy with validated `authMode` (`public`/`authenticated`/`token`/`idp_unavailable`), `action`, priority, and optional CIDR lists |
| `PATCH /api/v1/security/policies/{id}` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Update policy rules, priority, hostname, or enabled toggle (`policy.updated` event logged) |
| `DELETE /api/v1/security/policies/{id}` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Delete access policy (`404` cross-org) |
| `GET /api/v1/security/policies/{id}/events` | `Viewer`+ (`security:read`) | Yes | Inspect policy lifecycle event history |
| `POST /api/v1/security/policies/evaluate` | `Viewer`+ (`security:read`) | Yes | Deterministic fail-closed policy evaluation (`Blocklist > Allowlist > Priority`; never downgrades unconfigured IdP to `public`) |
| `GET /api/v1/security/ip-rules` | `Viewer`+ (`security:read`) | Yes | List dual-stack IPv4 & IPv6 CIDR allowlist/blocklist rules |
| `POST /api/v1/security/ip-rules` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Create canonicalized IPv4 or IPv6 CIDR rule (`422` on malformed CIDR) |
| `PATCH /api/v1/security/ip-rules/{id}` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Update, toggle, or reorder IP rule |
| `DELETE /api/v1/security/ip-rules/{id}` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Delete IP rule |
| `GET /api/v1/security/rate-limits` | `Viewer`+ (`security:read`) | Yes | List rate limit rules (tagged `Control API Enforced` vs `Edge Data Plane Pending`) |
| `POST /api/v1/security/rate-limits` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Create rate limit rule (`per_ip` org rules targeting `/api/v1/*` enforce HTTP `429` + `Retry-After` on Control API) |
| `PATCH /api/v1/security/rate-limits/{id}` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Update or toggle rate limit rule |
| `DELETE /api/v1/security/rate-limits/{id}` | `Organization Admin` / `Super Admin` (`security:write`) | Yes | Delete rate limit rule |
| `GET /api/v1/security/events` | `Viewer`+ (`security:read`) | Yes | Paginated security events filtered by `category`, `severity`, and `search` |
| `GET /api/v1/security/audit-logs` | `Viewer`+ (`security:read`) | Yes | Paginated strictly read-only organization audit log (no `PATCH`/`DELETE` routes; PostgreSQL trigger blocks mutation) |
| `GET /api/v1/security/sessions` | Authenticated User | User | List active refresh session families with IP, User-Agent, `lastUsedAt`, and `isCurrent` (`Cache-Control: no-store`) |
| `DELETE /api/v1/security/sessions/{id}` | Authenticated User | User | Immediately revoke a session family (invalidating both refresh cookies and active JWT `sid`/`fam` claims) |
| `POST /api/v1/security/sessions/revoke-others` | Authenticated User | User | Immediately revoke all other active sessions for the current user |
| `GET /api/v1/api-tokens` | `Viewer`+ (`tokens:read` / `security:read`) | Yes | List API token metadata (`tokenPrefix`, `scopes`, `createdByEmail`, `lastUsedAt`, `status`; never exposes raw secret or hash) |
| `POST /api/v1/api-tokens` | `Developer` / `Organization Admin` / `Super Admin` (`tokens:write` / `security:write`) | Yes | Mint scoped SHA-256 hashed API token (`mql_tok_...`), returning `plaintextToken` once with `Cache-Control: no-store` (`403` for `Viewer`) |
| `DELETE /api/v1/api-tokens/{id}` | `Developer` / `Organization Admin` / `Super Admin` (`tokens:write` / `security:write`) | Yes | Permanently revoke an API token immediately (`401` on subsequent Bearer requests) |

## Implemented Analytics, Logs Explorer & System Health Endpoints (Phase 8)

All Phase 8 analytics and log endpoints enforce strict organization isolation via `X-Organization-ID`, bounded date ranges (`1h`, `24h`, `7d`, `30d`, or `custom` max `90d`), secret/token/JWT/key redaction, and honest reporting (`available: false` / `Not configured` rather than fabricated relay, GeoIP, Redis, or host hardware stats).

| Method & Path | Required Role / Access | Org-Scoped | Purpose |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/health/components` | Public (Optional Auth for Connector Fleet) | Optional | Truthful component-level health (`Operational`, `Degraded`, `Offline`, `Not configured`, `Unknown`) for Backend Control API, PostgreSQL, Redis, WebSocket Event Hub, Connector Fleet, and Public Edge Relay |
| `GET /api/v1/analytics/overview` | `Viewer`+ (`analytics:read` / `logs:read`) | Yes | Time-bounded (`range`, `from`, `to`) overview of active/total tunnels, online/total connectors, availability %, recorded relay traffic totals/trends, and recent redacted control-plane events |
| `GET /api/v1/analytics/traffic` | `Viewer`+ (`analytics:read` / `logs:read`) | Yes | Time-series request/bandwidth trends, HTTP status & method distributions (only when recorded), per-tunnel breakdown, organization usage, and explicit GeoIP unavailable notice |
| `GET /api/v1/analytics/tunnels` | `Viewer`+ (`analytics:read` / `logs:read`) | Yes | Per-tunnel lifecycle status and recorded traffic availability (`telemetryState: "available" \| "unavailable"`) |
| `GET /api/v1/analytics/connectors` | `Viewer`+ (`connectors:read` / `analytics:read`) | Yes | 90s heartbeat freshness evaluation, connector availability %, verified heartbeat counts, offline transitions, reconnection events, chronological heartbeat history, and explicit resource-stats unavailable notice |
| `GET /api/v1/logs` | `Viewer`+ (`logs:read` / `analytics:read`) | Yes | Paginated structured logs filtered by `level`, `category` (`authentication`, `organization`, `tunnel`, `connector`, `domain_dns`, `security`, `api`, `system`), `tunnelId`, `connectorId`, `from`, `to`, and `search` with server-side redaction |
| `GET /api/v1/logs/{id}` | `Viewer`+ (`logs:read` / `analytics:read`) | Yes | Fetch a single redacted structured log entry (`404` cross-org) |

## Implemented Real Tunnel Networking Engine & Public Relay Endpoints (Phase 9)

In addition to the `mql-tunnel/v1` binary wire protocol over TLS 1.3 (`backend/internal/protocol/protocol.go`, documented in `docs/CONNECTOR_PROTOCOL.md`), the Control API exposes endpoints for agent route synchronization and truthful relay runtime reporting:

| Method & Path | Required Role / Access | Org-Scoped | Purpose |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/agent/config` | Connector Agent Bearer Token (`mql_agt_...`, verified via SHA-256 hash) | Yes (resolved from credential) | Returns all tunnels and route configurations assigned to the authenticated connector within its organization (`Cache-Control: no-store`) |
| `GET /api/v1/relay/status` | Public | No | Returns truthful runtime and transport metadata (`protocolVersion: "mql-tunnel/v1"`, `transportMode: "tls13-framed-tcp"`, `quicProductionActive: false`, `relayAttached`, `activeConnectorSessions`) |

## Implemented Relay & Connector Observability Endpoints (Phase 10)

`mcqueenlink-relay` exposes direct health, readiness, and metrics endpoints on its ingress listener, and `mcqueenlink-agent` exposes an optional loopback-bound health server (`-health-addr 127.0.0.1:9191`):

| Component | Method & Path | Access | Purpose |
| :--- | :--- | :--- | :--- |
| `mcqueenlink-relay` | `GET /_mcqueenlink/healthz` | Public / Load Balancer | Relay liveness, `protocolVersion` (`mql-tunnel/v1`), `transportMode` (`tls13-framed-tcp`), `quicProductionActive: false`, `activeConnectorSessions`, and `registeredTunnelRoutes` |
| `mcqueenlink-relay` | `GET /_mcqueenlink/readyz` | Public / Load Balancer | Relay readiness probe (`status: "ready"`) |
| `mcqueenlink-relay` | `GET /_mcqueenlink/metrics` | Public / Internal Scraper | Real-time counters (`activeSessions`, `maxTotalSessions`, `inFlightRequests`, `maxConcurrentRequests`, `backpressureRejections`, `heartbeatTimeouts`, `forwardedRequests`, `forwardedErrors`, `rateLimitedRequests`, `policyBlockedRequests`, `bytesIn`, `bytesOut`, `goroutines`, `heapAllocBytes`, `heapSysBytes`) |
| `mcqueenlink-agent` | `GET /healthz` (`GET /status`) | Loopback (`127.0.0.1:9191`) | Connector agent liveness (`connected` / `reconnecting`), `version`, `connectorId`, `sessionId`, `activeStreams`, `maxStreams`, and `lastPongSecondsAgo` |

