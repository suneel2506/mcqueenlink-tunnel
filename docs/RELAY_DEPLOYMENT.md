# MCQUEENLINK TUNNEL — Public Relay Architecture & Deployment Preparation

## 1. Architecture Overview

`mcqueenlink-relay` (`/backend/cmd/relay/main.go` and `/backend/internal/relay/relay.go`) is the data-plane ingress and session multiplexer for MCQUEENLINK Tunnel.

### Listeners
- **Agent TLS 1.3 Listener (`-agent-addr`, default `127.0.0.1:9443`)**: Accepts outbound connections from `mcqueenlink-agent` over TLS 1.3, authenticates connectors via replay-resistant HMAC-SHA256 challenge-response, and maintains an organization-isolated session registry.
- **Public HTTP Listener (`-http-addr`, default `127.0.0.1:8088`)**: Accepts incoming HTTP and WebSocket requests and routes them by `Host` header.
- **Public HTTPS Listener (`-https-addr`, default `127.0.0.1:8443`)**: Enforces TLS 1.3 and selects certificates dynamically by SNI hostname (`RegisterSNICertificate`). When `-dev-ephemeral-tls=false`, unconfigured SNI hostnames fail the TLS handshake cleanly without fabricating certificates.

## 2. Request Processing Pipeline

For every incoming HTTP or WebSocket request:
1. **Host Header Normalization & Route Resolution** (`/backend/internal/router/router.go`):
   - Unknown hostname -> `404 Not Found` (`UNKNOWN_TUNNEL_HOSTNAME`)
   - Stopped or disabled tunnel -> `503 Service Unavailable` (`TUNNEL_STOPPED`)
   - Unassigned or offline connector -> `502 Bad Gateway` (`CONNECTOR_OFFLINE`)
2. **Phase 7 Security Policy Enforcement** (`enforceSecurityPolicies`):
   - Extracts client IP using trusted proxy CIDRs only (`models.ExtractTrustedClientIP`).
   - Evaluates organization IP blocklists, organization IP allowlists, and tunnel/hostname access policies (`public`, `authenticated`, `token`, `deny`, `idp_unavailable`).
   - **Fail-Closed Guarantee**: Policies requiring an unconfigured external Identity Provider (`idp_unavailable`) or encountering a policy store error return `503`/`403` and never downgrade to public access.
3. **Phase 7 Rate-Limit Enforcement** (`enforceRateLimitRules`):
   - Evaluates enabled `per_ip`, `per_tunnel`, and `per_org` sliding-window rules.
   - Returns `429 Too Many Requests` with `Retry-After` and records a `security.rate_limit_triggered` event.
4. **Data-Plane Dispatch & Phase 8 Telemetry Recording**:
   - Forwards sanitized HTTP requests or bidirectional WebSocket frames over the authenticated connector session.
   - Records real request counts, status classes (`2xx`/`3xx`/`4xx`/`5xx`), method distribution, bytes in/out, and latency into `observability.Collector` and PostgreSQL `traffic_measurements`.

## 3. Production Infrastructure Requirements (Phase 10 Boundary)

Developing and testing `mcqueenlink-relay` in Google AI Studio or on a local workstation requires no public IP. To serve real external internet traffic in production (Phase 10), an operator must provide:
- A Linux host or VPS with a public IPv4/IPv6 address and open ports `80`/`443` (public ingress) and `9443` (connector TLS 1.3 ingress)
- Authoritative DNS records (`A`/`AAAA`/`CNAME`) pointing verified customer domains to the relay host
- Live ACME/Let's Encrypt certificate provisioning for customer SNI hostnames
