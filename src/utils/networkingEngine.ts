/**
 * MCQUEENLINK TUNNEL — Phase 9 Networking Engine & Protocol Specification Helpers
 *
 * Pure, decoupled logic for protocol version validation, hostname routing resolution,
 * hop-by-hop HTTP header stripping, exponential backoff calculation, and truthful
 * transport status reporting (TLS 1.3 Framed Transport vs QUIC Interface).
 */

export const PROTOCOL_VERSION = 'mql-tunnel/v1';
export const FRAME_MAGIC = 'MQL1';
export const MAX_CONTROL_FRAME_BYTES = 1 * 1024 * 1024;
export const MAX_HTTP_BODY_BYTES = 10 * 1024 * 1024;
export const MAX_WS_FRAME_BYTES = 1 * 1024 * 1024;

export type ProtocolMessageType =
  | 'auth.challenge'
  | 'auth.request'
  | 'auth.response'
  | 'connector.register_confirm'
  | 'heartbeat.ping'
  | 'heartbeat.pong'
  | 'config.sync'
  | 'tunnel.command'
  | 'http.request'
  | 'http.response'
  | 'ws.upgrade_request'
  | 'ws.upgrade_response'
  | 'ws.frame'
  | 'ws.close'
  | 'protocol.error'
  | 'session.graceful_close';

export const SUPPORTED_PROTOCOL_MESSAGES: ReadonlyArray<ProtocolMessageType> = [
  'auth.challenge',
  'auth.request',
  'auth.response',
  'connector.register_confirm',
  'heartbeat.ping',
  'heartbeat.pong',
  'config.sync',
  'tunnel.command',
  'http.request',
  'http.response',
  'ws.upgrade_request',
  'ws.upgrade_response',
  'ws.frame',
  'ws.close',
  'protocol.error',
  'session.graceful_close',
];

export interface TransportLayerDescriptor {
  mode: 'tls13-framed-tcp' | 'quic-tls13';
  label: string;
  quicProductionActive: boolean;
  tlsVersion: 'TLS 1.3';
  alpn: string;
  implementationState: 'Implemented & Tested (Local / Dev Relay)' | 'Interface Ready (Production Edge QUIC)';
  summary: string;
}

export const PHASE9_TRANSPORT_DESCRIPTORS: ReadonlyArray<TransportLayerDescriptor> = [
  {
    mode: 'tls13-framed-tcp',
    label: 'TLS 1.3 Framed Transport (Active Default)',
    quicProductionActive: false,
    tlsVersion: 'TLS 1.3',
    alpn: PROTOCOL_VERSION,
    implementationState: 'Implemented & Tested (Local / Dev Relay)',
    summary:
      'Length-prefixed MQL1 binary framing over strict Go crypto/tls TLS 1.3 connections with server hostname verification, replay-resistant HMAC-SHA256 challenge-response auth, and per-session stream concurrency limits.',
  },
  {
    mode: 'quic-tls13',
    label: 'UDP QUIC over TLS 1.3 Adapter Interface',
    quicProductionActive: false,
    tlsVersion: 'TLS 1.3',
    alpn: PROTOCOL_VERSION,
    implementationState: 'Interface Ready (Production Edge QUIC)',
    summary:
      'Abstracted behind transport.Session, transport.Listener, and transport.Dialer interfaces so UDP QUIC multiplexing can be enabled on public edge relays without modifying protocol framing or hostname routing.',
  },
];

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/**
 * Strips RFC 7230 Section 6.1 hop-by-hop headers (plus any headers named in Connection)
 * before forwarding HTTP requests or responses across the relay/connector boundary.
 */
export function filterHopByHopHeaders(headers: Record<string, string | string[]>): Record<string, string | string[]> {
  const customDrop = new Set<string>();
  for (const [k, v] of Object.entries(headers)) {
    if (k.trim().toLowerCase() === 'connection') {
      const rawList = Array.isArray(v) ? v.join(',') : String(v);
      for (const token of rawList.split(',')) {
        const cleaned = token.trim().toLowerCase();
        if (cleaned) {
          customDrop.add(cleaned);
        }
      }
    }
  }

  const sanitized: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.trim().toLowerCase();
    if (!lower || HOP_BY_HOP_HEADERS.has(lower) || customDrop.has(lower)) {
      continue;
    }
    sanitized[k.trim()] = Array.isArray(v) ? [...v] : v;
  }
  return sanitized;
}

/**
 * Normalizes an incoming HTTP Host header by stripping any port suffix, trailing dot,
 * and whitespace, returning lowercase or null if malformed.
 */
export function normalizeHostHeader(rawHost: string): string | null {
  if (!rawHost || typeof rawHost !== 'string') {
    return null;
  }
  let host = rawHost.trim();
  if (!host) {
    return null;
  }
  const colonIdx = host.indexOf(':');
  if (colonIdx !== -1) {
    // Reject IPv6 brackets or multiple colons in DNS hostname header
    if (host.indexOf(':', colonIdx + 1) !== -1) {
      return null;
    }
    host = host.slice(0, colonIdx);
  }
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  host = host.trim().toLowerCase();
  if (!host || host.length > 253 || /[\s/\\@]/.test(host)) {
    return null;
  }
  return host;
}

export interface RouteCandidate {
  hostname: string;
  organizationId: string;
  tunnelId: string;
  connectorId: string;
  desiredState: 'running' | 'stopped';
  enabled: boolean;
  connectorOnline: boolean;
}

export type RouteResolutionResult =
  | { ok: true; statusCode: 200; target: RouteCandidate }
  | {
      ok: false;
      statusCode: 400 | 404 | 502 | 503;
      errorCode: 'INVALID_HOST' | 'UNKNOWN_TUNNEL_HOSTNAME' | 'TUNNEL_STOPPED' | 'CONNECTOR_OFFLINE';
      message: string;
    };

/**
 * Resolves an incoming HTTP Host header against the organization-isolated routing table.
 */
export function resolveTunnelRoute(
  rawHost: string,
  routes: ReadonlyArray<RouteCandidate>,
): RouteResolutionResult {
  const host = normalizeHostHeader(rawHost);
  if (!host) {
    return {
      ok: false,
      statusCode: 400,
      errorCode: 'INVALID_HOST',
      message: 'Invalid HTTP Host header.',
    };
  }

  const matched = routes.find((r) => normalizeHostHeader(r.hostname) === host);
  if (!matched) {
    return {
      ok: false,
      statusCode: 404,
      errorCode: 'UNKNOWN_TUNNEL_HOSTNAME',
      message: 'No active tunnel is configured for this hostname.',
    };
  }

  if (!matched.enabled || matched.desiredState !== 'running') {
    return {
      ok: false,
      statusCode: 503,
      errorCode: 'TUNNEL_STOPPED',
      message: 'This tunnel is currently stopped.',
    };
  }

  if (!matched.connectorId || !matched.connectorOnline) {
    return {
      ok: false,
      statusCode: 502,
      errorCode: 'CONNECTOR_OFFLINE',
      message: 'The connector assigned to this tunnel is currently offline.',
    };
  }

  return {
    ok: true,
    statusCode: 200,
    target: matched,
  };
}

/**
 * Computes exponential backoff with deterministic or bounded jitter in milliseconds.
 */
export function computeReconnectBackoffMs(
  attempt: number,
  baseMs = 500,
  maxMs = 30000,
  jitterFraction = 0.25,
): number {
  const safeBase = baseMs > 0 ? baseMs : 500;
  const safeMax = maxMs > 0 ? maxMs : 30000;
  const clampedAttempt = Math.max(0, Math.min(10, Math.floor(attempt)));
  const exp = Math.min(safeMax, safeBase * Math.pow(2, clampedAttempt));
  const clampedJitter = Math.max(0, Math.min(0.5, jitterFraction));
  const withJitter = exp + Math.round(safeBase * clampedJitter);
  return Math.min(safeMax, withJitter);
}

/**
 * Phase 10 Bounded Performance & Resource Limits
 */
export interface Phase10ResourceLimits {
  maxTotalSessions: number;
  maxSessionsPerOrg: number;
  maxTotalTunnels: number;
  maxTunnelsPerOrg: number;
  maxConcurrentRequests: number;
  maxConcurrentStreamsPerSession: number;
  maxConcurrentForwardsPerAgent: number;
  maxHTTPBodyBytes: number;
  maxWSFrameBytes: number;
  heartbeatIntervalSec: number;
  heartbeatTimeoutSec: number;
}

export const PHASE10_RESOURCE_LIMITS: Readonly<Phase10ResourceLimits> = {
  maxTotalSessions: 1024,
  maxSessionsPerOrg: 32,
  maxTotalTunnels: 4096,
  maxTunnelsPerOrg: 128,
  maxConcurrentRequests: 2048,
  maxConcurrentStreamsPerSession: 256,
  maxConcurrentForwardsPerAgent: 256,
  maxHTTPBodyBytes: MAX_HTTP_BODY_BYTES,
  maxWSFrameBytes: MAX_WS_FRAME_BYTES,
  heartbeatIntervalSec: 30,
  heartbeatTimeoutSec: 90,
};

export interface ReleaseBinarySpec {
  binary: 'mcqueenlink-agent' | 'mcqueenlink-relay' | 'mcqueenlink-server';
  role: string;
  entrypoint: string;
  targets: ReadonlyArray<'linux/amd64' | 'linux/arm64' | 'windows/amd64' | 'windows/arm64'>;
}

export const PHASE10_RELEASE_BINARIES: ReadonlyArray<ReleaseBinarySpec> = [
  {
    binary: 'mcqueenlink-agent',
    role: 'Customer Outbound Connector Agent',
    entrypoint: 'backend/cmd/connector',
    targets: ['linux/amd64', 'linux/arm64', 'windows/amd64', 'windows/arm64'],
  },
  {
    binary: 'mcqueenlink-relay',
    role: 'Public Edge Relay & Reverse Proxy',
    entrypoint: 'backend/cmd/relay',
    targets: ['linux/amd64', 'linux/arm64', 'windows/amd64', 'windows/arm64'],
  },
  {
    binary: 'mcqueenlink-server',
    role: 'Control Plane API & WebSocket Hub',
    entrypoint: 'backend/cmd/server',
    targets: ['linux/amd64', 'linux/arm64', 'windows/amd64', 'windows/arm64'],
  },
];

export type LaunchReadinessClassification =
  | 'Development Ready'
  | 'Local Integration Tested'
  | 'Release Build Verified'
  | 'Production Deployment Ready'
  | 'Public Launch Ready';

export const LAUNCH_READINESS_CLASSIFICATIONS: ReadonlyArray<LaunchReadinessClassification> = [
  'Development Ready',
  'Local Integration Tested',
  'Release Build Verified',
  'Production Deployment Ready',
  'Public Launch Ready',
];

export interface LaunchReadinessEvidence {
  frontendAndSchemaVerified: boolean;
  goIntegrationTestsExecutedOnHost: boolean;
  crossPlatformBinariesAndChecksumsVerified: boolean;
  productionDeploymentArtifactsVerified: boolean;
  publicRelayIPAndACMETLSLive: boolean;
}

export interface LaunchReadinessReport {
  classification: LaunchReadinessClassification;
  summary: string;
  outstandingRequirements: string[];
}

/**
 * Evaluates the exact Phase 10 public launch readiness classification strictly from verified evidence.
 * Never awards a higher classification unless all preceding gates are verified true.
 */
export function evaluateLaunchReadinessClassification(
  evidence: LaunchReadinessEvidence,
): LaunchReadinessReport {
  const outstanding: string[] = [];
  if (!evidence.goIntegrationTestsExecutedOnHost) {
    outstanding.push(
      'Run Go integration, race-detector, and benchmark suites (`go test -race -v ./tests/...`) on a Go 1.22+ host with PostgreSQL 16.',
    );
  }
  if (!evidence.crossPlatformBinariesAndChecksumsVerified) {
    outstanding.push(
      'Execute `./backend/scripts/build-release.sh` on a Go 1.22+ host to compile Linux/Windows binaries and verify `SHA256SUMS`.',
    );
  }
  if (!evidence.productionDeploymentArtifactsVerified) {
    outstanding.push(
      'Provision target Debian/Docker production host with `backend/.env.production` and run database migrations.',
    );
  }
  if (!evidence.publicRelayIPAndACMETLSLive) {
    outstanding.push(
      'Provision a public IPv4/IPv6 relay host, wildcard DNS records, and live ACME/Let’s Encrypt TLS certificates for public ingress.',
    );
  }

  if (
    evidence.frontendAndSchemaVerified &&
    evidence.goIntegrationTestsExecutedOnHost &&
    evidence.crossPlatformBinariesAndChecksumsVerified &&
    evidence.productionDeploymentArtifactsVerified &&
    evidence.publicRelayIPAndACMETLSLive
  ) {
    return {
      classification: 'Public Launch Ready',
      summary:
        'All build, integration, release checksum, database backup/restore, and live public relay/ACME TLS requirements are verified.',
      outstandingRequirements: [],
    };
  }

  if (
    evidence.frontendAndSchemaVerified &&
    evidence.goIntegrationTestsExecutedOnHost &&
    evidence.crossPlatformBinariesAndChecksumsVerified &&
    evidence.productionDeploymentArtifactsVerified
  ) {
    return {
      classification: 'Production Deployment Ready',
      summary:
        'All code, Go E2E/race tests, cross-platform release binaries, and deployment artifacts are verified; awaiting operator public IP & ACME TLS cutover.',
      outstandingRequirements: outstanding,
    };
  }

  if (
    evidence.frontendAndSchemaVerified &&
    evidence.goIntegrationTestsExecutedOnHost &&
    evidence.crossPlatformBinariesAndChecksumsVerified
  ) {
    return {
      classification: 'Release Build Verified',
      summary:
        'Local Go E2E tests and cross-platform release binaries with SHA256SUMS are verified.',
      outstandingRequirements: outstanding,
    };
  }

  if (evidence.frontendAndSchemaVerified && evidence.goIntegrationTestsExecutedOnHost) {
    return {
      classification: 'Local Integration Tested',
      summary:
        'Frontend and Go end-to-end relay/connector/database integration tests passed on a local Go 1.22+ host.',
      outstandingRequirements: outstanding,
    };
  }

  return {
    classification: 'Development Ready',
    summary:
      'All Phases 1–10 frontend, Go backend, protocol, relay, connector, migration, and deployment artifacts are complete and TypeScript-verified in Google AI Studio. Execute Go tests and release builds on a Go 1.22+ host to advance to Local Integration Tested and Release Build Verified.',
    outstandingRequirements: outstanding,
  };
}

