import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_MESSAGES,
  PHASE9_TRANSPORT_DESCRIPTORS,
  filterHopByHopHeaders,
  normalizeHostHeader,
  resolveTunnelRoute,
  computeReconnectBackoffMs,
  type RouteCandidate,
} from './networkingEngine';

describe('Phase 9 Networking Engine & Protocol Utilities', () => {
  it('defines versioned mql-tunnel/v1 protocol and truthful TLS 1.3 vs QUIC transport descriptors', () => {
    assert.equal(PROTOCOL_VERSION, 'mql-tunnel/v1');
    assert.ok(SUPPORTED_PROTOCOL_MESSAGES.includes('auth.challenge'));
    assert.ok(SUPPORTED_PROTOCOL_MESSAGES.includes('http.request'));
    assert.ok(SUPPORTED_PROTOCOL_MESSAGES.includes('ws.upgrade_request'));
    assert.ok(SUPPORTED_PROTOCOL_MESSAGES.includes('ws.frame'));

    const tls13Mode = PHASE9_TRANSPORT_DESCRIPTORS.find((d) => d.mode === 'tls13-framed-tcp');
    assert.ok(tls13Mode);
    assert.equal(tls13Mode.quicProductionActive, false);
    assert.equal(tls13Mode.tlsVersion, 'TLS 1.3');
  });

  it('normalizes HTTP Host headers and rejects malformed values', () => {
    assert.equal(normalizeHostHeader('App.Alpha.Example.COM:8443'), 'app.alpha.example.com');
    assert.equal(normalizeHostHeader('echo.tunnel.local.'), 'echo.tunnel.local');
    assert.equal(normalizeHostHeader(''), null);
    assert.equal(normalizeHostHeader('bad/host/path'), null);
  });

  it('strips RFC 7230 hop-by-hop headers and custom Connection token headers', () => {
    const filtered = filterHopByHopHeaders({
      Connection: 'keep-alive, X-Drop-Custom',
      'Keep-Alive': 'timeout=5',
      'Transfer-Encoding': 'chunked',
      'X-Drop-Custom': 'secret-hop',
      'X-Forwarded-For': '203.0.113.10',
      'Content-Type': 'application/json',
    });

    assert.equal('Connection' in filtered, false);
    assert.equal('Keep-Alive' in filtered, false);
    assert.equal('Transfer-Encoding' in filtered, false);
    assert.equal('X-Drop-Custom' in filtered, false);
    assert.equal(filtered['X-Forwarded-For'], '203.0.113.10');
    assert.equal(filtered['Content-Type'], 'application/json');
  });

  it('resolves active tunnel routes and returns 404/502/503 for unknown, offline, or stopped tunnels', () => {
    const routes: RouteCandidate[] = [
      {
        hostname: 'live.alpha.example.com',
        organizationId: 'org_alpha',
        tunnelId: 'tnl_live',
        connectorId: 'agt_1',
        desiredState: 'running',
        enabled: true,
        connectorOnline: true,
      },
      {
        hostname: 'offline.alpha.example.com',
        organizationId: 'org_alpha',
        tunnelId: 'tnl_offline',
        connectorId: 'agt_2',
        desiredState: 'running',
        enabled: true,
        connectorOnline: false,
      },
      {
        hostname: 'stopped.alpha.example.com',
        organizationId: 'org_alpha',
        tunnelId: 'tnl_stopped',
        connectorId: 'agt_1',
        desiredState: 'stopped',
        enabled: false,
        connectorOnline: true,
      },
    ];

    const liveRes = resolveTunnelRoute('LIVE.alpha.example.com:443', routes);
    assert.equal(liveRes.ok, true);
    if (liveRes.ok) {
      assert.equal(liveRes.target.tunnelId, 'tnl_live');
    }

    const unknownRes = resolveTunnelRoute('unknown.example.com', routes);
    assert.equal(unknownRes.ok, false);
    if (!unknownRes.ok) {
      assert.equal(unknownRes.statusCode, 404);
      assert.equal(unknownRes.errorCode, 'UNKNOWN_TUNNEL_HOSTNAME');
    }

    const offlineRes = resolveTunnelRoute('offline.alpha.example.com', routes);
    assert.equal(offlineRes.ok, false);
    if (!offlineRes.ok) {
      assert.equal(offlineRes.statusCode, 502);
      assert.equal(offlineRes.errorCode, 'CONNECTOR_OFFLINE');
    }

    const stoppedRes = resolveTunnelRoute('stopped.alpha.example.com', routes);
    assert.equal(stoppedRes.ok, false);
    if (!stoppedRes.ok) {
      assert.equal(stoppedRes.statusCode, 503);
      assert.equal(stoppedRes.errorCode, 'TUNNEL_STOPPED');
    }
  });

  it('computes exponential reconnect backoff capped at maxMs', () => {
    const b0 = computeReconnectBackoffMs(0, 500, 15000, 0.2);
    const b1 = computeReconnectBackoffMs(1, 500, 15000, 0.2);
    const b2 = computeReconnectBackoffMs(2, 500, 15000, 0.2);
    const bMax = computeReconnectBackoffMs(12, 500, 15000, 0.2);

    assert.ok(b1 > b0);
    assert.ok(b2 > b1);
    assert.equal(bMax, 15000);
  });

  it('enforces strict Phase 10 launch readiness classification gates without awarding unearned status', async () => {
    const {
      PHASE10_RESOURCE_LIMITS,
      PHASE10_RELEASE_BINARIES,
      evaluateLaunchReadinessClassification,
    } = await import('./networkingEngine');

    assert.equal(PHASE10_RESOURCE_LIMITS.maxTotalSessions, 1024);
    assert.equal(PHASE10_RESOURCE_LIMITS.maxSessionsPerOrg, 32);
    assert.equal(PHASE10_RESOURCE_LIMITS.maxConcurrentRequests, 2048);
    assert.equal(PHASE10_RELEASE_BINARIES.length, 3);

    // In AI Studio container (no Go compiler executed yet): Development Ready
    const devReport = evaluateLaunchReadinessClassification({
      frontendAndSchemaVerified: true,
      goIntegrationTestsExecutedOnHost: false,
      crossPlatformBinariesAndChecksumsVerified: false,
      productionDeploymentArtifactsVerified: true,
      publicRelayIPAndACMETLSLive: false,
    });
    assert.equal(devReport.classification, 'Development Ready');
    assert.ok(devReport.outstandingRequirements.length >= 2);

    // Local Go tests pass: Local Integration Tested
    const localReport = evaluateLaunchReadinessClassification({
      frontendAndSchemaVerified: true,
      goIntegrationTestsExecutedOnHost: true,
      crossPlatformBinariesAndChecksumsVerified: false,
      productionDeploymentArtifactsVerified: false,
      publicRelayIPAndACMETLSLive: false,
    });
    assert.equal(localReport.classification, 'Local Integration Tested');

    // Cross-platform release binaries & SHA256SUMS verified: Release Build Verified
    const releaseReport = evaluateLaunchReadinessClassification({
      frontendAndSchemaVerified: true,
      goIntegrationTestsExecutedOnHost: true,
      crossPlatformBinariesAndChecksumsVerified: true,
      productionDeploymentArtifactsVerified: false,
      publicRelayIPAndACMETLSLive: false,
    });
    assert.equal(releaseReport.classification, 'Release Build Verified');

    // Production deployment artifacts verified on host: Production Deployment Ready
    const prodReadyReport = evaluateLaunchReadinessClassification({
      frontendAndSchemaVerified: true,
      goIntegrationTestsExecutedOnHost: true,
      crossPlatformBinariesAndChecksumsVerified: true,
      productionDeploymentArtifactsVerified: true,
      publicRelayIPAndACMETLSLive: false,
    });
    assert.equal(prodReadyReport.classification, 'Production Deployment Ready');

    // All gates including live public IP & ACME TLS: Public Launch Ready
    const publicLaunchReport = evaluateLaunchReadinessClassification({
      frontendAndSchemaVerified: true,
      goIntegrationTestsExecutedOnHost: true,
      crossPlatformBinariesAndChecksumsVerified: true,
      productionDeploymentArtifactsVerified: true,
      publicRelayIPAndACMETLSLive: true,
    });
    assert.equal(publicLaunchReport.classification, 'Public Launch Ready');
    assert.equal(publicLaunchReport.outstandingRequirements.length, 0);
  });
});

