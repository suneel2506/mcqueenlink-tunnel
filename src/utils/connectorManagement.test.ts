import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildReferenceInstallExamples,
  evaluateConnectorStatus,
  filterAndSortConnectors,
  normalizeConnectorOSAndPlatform,
  validateConnectorDescription,
  validateConnectorName,
  validateConnectorWizardStep,
} from './validators.ts';
import { hasPermission } from './tunnelState.ts';
import { DEMO_CONNECTORS } from '../services/demoFixtures.ts';
import {
  ApiClientError,
  agentApi,
  connectorApi,
  setRuntimeApiConfig,
} from '../services/apiClient.ts';
import type { Connector } from '../types/index.ts';

test('validateConnectorName and validateConnectorDescription enforce bounds and safe characters', () => {
  assert.equal(validateConnectorName('debian-homelab-01'), null);
  assert.equal(validateConnectorName('win-dev-workstation_02'), null);
  assert.ok(validateConnectorName('ab')?.includes('at least 3'));
  assert.ok(validateConnectorName('a'.repeat(65))?.includes('64 characters'));
  assert.ok(validateConnectorName('bad/name!')?.includes('letters, numbers'));

  assert.equal(validateConnectorDescription('Primary Debian 12 agent'), null);
  assert.ok(validateConnectorDescription('x'.repeat(281))?.includes('280 characters'));
});

test('normalizeConnectorOSAndPlatform and validateConnectorWizardStep validate wizard steps', () => {
  assert.deepEqual(normalizeConnectorOSAndPlatform('Windows', undefined), {
    os: 'Windows',
    platform: 'Windows amd64',
  });
  assert.deepEqual(normalizeConnectorOSAndPlatform('Linux', 'Linux arm64'), {
    os: 'Linux',
    platform: 'Linux arm64',
  });

  const step1Bad = validateConnectorWizardStep(1, {
    name: 'x',
    os: 'Linux',
    platform: 'Linux amd64',
  });
  assert.equal(step1Bad.valid, false);
  assert.ok(step1Bad.errors.name);

  const step1Good = validateConnectorWizardStep(1, {
    name: 'edge-linux-01',
    description: 'Homelab connector',
    os: 'Linux',
    platform: 'Linux amd64',
  });
  assert.equal(step1Good.valid, true);

  const step2Good = validateConnectorWizardStep(2, {
    name: 'edge-win-01',
    os: 'Windows',
    platform: 'Windows amd64',
  });
  assert.equal(step2Good.valid, true);
});

test('evaluateConnectorStatus enforces honest Pending, Online, Offline timeout, and Revoked rules', () => {
  const nowMs = Date.parse('2026-12-05T10:00:00Z');

  // 1. Newly registered connector without heartbeat is Pending (never Online)
  const pendingConn: Connector = {
    ...DEMO_CONNECTORS[2],
    status: 'Pending',
    lastHeartbeatAt: undefined,
  };
  assert.equal(evaluateConnectorStatus(pendingConn, nowMs), 'Pending');

  // 2. Connector marked Online with fresh heartbeat within 90s timeout stays Online
  const freshOnline: Connector = {
    ...DEMO_CONNECTORS[0],
    status: 'Online',
    heartbeatTimeoutSec: 90,
    lastHeartbeatAt: '2026-12-05T09:59:15Z', // 45s ago
  };
  assert.equal(evaluateConnectorStatus(freshOnline, nowMs), 'Online');

  // 3. Connector marked Online whose heartbeat expired (> 90s ago) transitions to Offline
  const expiredOnline: Connector = {
    ...DEMO_CONNECTORS[0],
    status: 'Online',
    heartbeatTimeoutSec: 90,
    lastHeartbeatAt: '2026-12-05T09:57:00Z', // 180s ago
  };
  assert.equal(evaluateConnectorStatus(expiredOnline, nowMs), 'Offline');

  // 4. Revoked connector always evaluates to Revoked even if it had a recent heartbeat
  const revokedConn: Connector = {
    ...DEMO_CONNECTORS[0],
    status: 'Online',
    revokedAt: '2026-12-05T09:59:50Z',
    lastHeartbeatAt: '2026-12-05T09:59:45Z',
  };
  assert.equal(evaluateConnectorStatus(revokedConn, nowMs), 'Revoked');
});

test('buildReferenceInstallExamples labels commands as reference examples without fake download URLs', () => {
  const examples = buildReferenceInstallExamples(
    'debian-node-01',
    'Linux',
    'mql_enr_testtoken123456',
  );
  assert.ok(examples.linuxCommand.includes('REFERENCE EXAMPLE ONLY'));
  assert.ok(examples.windowsCommand.includes('REFERENCE EXAMPLE ONLY'));
  assert.ok(examples.linuxSystemd.includes('systemctl enable --now mcqueenlink-connector'));
  assert.ok(examples.windowsService.includes('sc.exe create MCQueenLinkConnector'));
  assert.ok(examples.notice.toLowerCase().includes('reference examples'));
  assert.ok(!examples.linuxCommand.includes('https://downloads.'));
  assert.ok(!examples.windowsCommand.includes('https://downloads.'));
});

test('filterAndSortConnectors filters by search, OS, status, and sorts accurately', () => {
  const linuxOnly = filterAndSortConnectors(DEMO_CONNECTORS, { os: 'Linux' });
  assert.ok(linuxOnly.length >= 3);
  assert.ok(linuxOnly.every((c) => c.os === 'Linux'));

  const windowsOnly = filterAndSortConnectors(DEMO_CONNECTORS, { os: 'Windows' });
  assert.equal(windowsOnly.length, 1);
  assert.equal(windowsOnly[0].id, 'agt_win_dev03');

  const pendingOnly = filterAndSortConnectors(DEMO_CONNECTORS, { status: 'Pending' });
  assert.equal(pendingOnly.length, 1);
  assert.equal(pendingOnly[0].status, 'Pending');

  const byTunnelsDesc = filterAndSortConnectors(DEMO_CONNECTORS, {
    sortBy: 'assignedTunnels',
    sortDir: 'desc',
  });
  assert.ok(byTunnelsDesc[0].assignedTunnels >= byTunnelsDesc[byTunnelsDesc.length - 1].assignedTunnels);
});

test('RBAC permissions allow Developer to write/rotate/revoke connectors but restrict deletion to Organization Admin', () => {
  assert.equal(hasPermission('Viewer', 'connectors:write'), false);
  assert.equal(hasPermission('Viewer', 'connectors:delete'), false);

  assert.equal(hasPermission('Developer', 'connectors:write'), true);
  assert.equal(hasPermission('Developer', 'connectors:delete'), false);

  assert.equal(hasPermission('Organization Admin', 'connectors:write'), true);
  assert.equal(hasPermission('Organization Admin', 'connectors:delete'), true);

  assert.equal(hasPermission('Super Admin', 'connectors:write'), true);
  assert.equal(hasPermission('Super Admin', 'connectors:delete'), true);
});

test('connectorApi and agentApi enforce Phase 5 routes, headers, and security error responses', async () => {
  setRuntimeApiConfig({
    baseUrl: 'http://127.0.0.1:8080',
    authToken: 'jwt.phase5.admin.token',
  });

  const recorded: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = [];
  let enrollmentUsed = false;
  let activeAgentToken = 'mql_agt_initial_secret_token_123456';
  let connectorRevoked = false;

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method || 'GET';
    const headers = (init?.headers as Record<string, string>) || {};
    const body = typeof init?.body === 'string' ? init.body : undefined;
    recorded.push({ url, method, headers, body });

    // 1. POST /api/v1/connectors/enrollments
    if (url.endsWith('/api/v1/connectors/enrollments') && method === 'POST') {
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            connector: {
              id: 'agt_new01',
              organizationId: 'org_alpha',
              name: 'edge-node-01',
              os: 'Linux',
              platform: 'Linux amd64',
              version: 'Pending enrollment',
              transport: 'QUIC / TLS 1.3',
              status: 'Pending',
              ipAddress: 'Awaiting enrollment',
              publicKeyId: 'ed25519:new01',
              tokenPrefix: 'mql_enr_abc123',
              assignedTunnels: 0,
              lastSeen: 'Never connected',
              heartbeatTimeoutSec: 90,
            },
            enrollmentId: 'enr_01',
            enrollmentToken: 'mql_enr_abc123_single_use_secret',
            tokenPrefix: 'mql_enr_abc123',
            expiresAt: '2026-12-05T10:15:00Z',
            installExamples: buildReferenceInstallExamples(
              'edge-node-01',
              'Linux',
              'mql_enr_abc123_single_use_secret',
            ),
            message: 'Single-use enrollment token generated.',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T10:00:00Z', requestId: 'req_enr' },
        }),
        {
          status: 201,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
        },
      );
    }

    // 2. POST /api/v1/agent/enroll (handles expired, reused, cross-org, and valid enrollment tokens)
    if (url.endsWith('/api/v1/agent/enroll') && method === 'POST') {
      const payload = body ? JSON.parse(body) : {};
      const token = payload.enrollmentToken || '';
      if (token === 'mql_enr_expired_token') {
        return new Response(
          JSON.stringify({
            ok: false,
            error: { code: 'ENROLLMENT_TOKEN_EXPIRED', message: 'Enrollment token has expired.' },
          }),
          { status: 401, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (payload.organizationId && payload.organizationId !== 'org_alpha') {
        return new Response(
          JSON.stringify({
            ok: false,
            error: {
              code: 'CROSS_ORG_ENROLLMENT_FORBIDDEN',
              message: 'Enrollment token does not belong to the requested organization.',
            },
          }),
          { status: 403, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (enrollmentUsed) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: {
              code: 'ENROLLMENT_TOKEN_USED',
              message: 'Enrollment token has already been used.',
            },
          }),
          { status: 409, headers: { 'Content-Type': 'application/json' } },
        );
      }
      enrollmentUsed = true;
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            connector: {
              id: 'agt_new01',
              organizationId: 'org_alpha',
              name: 'edge-node-01',
              status: 'Pending',
            },
            agentToken: activeAgentToken,
            tokenPrefix: 'mql_agt_initia',
            heartbeatIntervalSec: 30,
            heartbeatTimeoutSec: 90,
            message: 'Connector enrolled.',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T10:01:00Z', requestId: 'req_ae' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    // 3. POST /api/v1/agent/heartbeat (handles invalid token, revoked connector, and valid heartbeat)
    if (url.endsWith('/api/v1/agent/heartbeat') && method === 'POST') {
      const authHeader = headers.Authorization || '';
      const token = authHeader.replace(/^Bearer\s+/i, '');
      if (connectorRevoked) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: { code: 'CONNECTOR_REVOKED', message: 'Connector credential has been revoked.' },
          }),
          { status: 403, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (token !== activeAgentToken) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: { code: 'INVALID_AGENT_TOKEN', message: 'Invalid or rotated agent credential.' },
          }),
          { status: 401, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            connector: {
              id: 'agt_new01',
              organizationId: 'org_alpha',
              name: 'edge-node-01',
              status: 'Online',
              lastHeartbeatAt: '2026-12-05T10:02:00Z',
            },
            status: 'Online',
            recordedAt: '2026-12-05T10:02:00Z',
            nextHeartbeatWithinSec: 90,
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T10:02:00Z', requestId: 'req_hb' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    // 4. POST /api/v1/connectors/{id}/rotate-token
    if (url.endsWith('/api/v1/connectors/agt_new01/rotate-token') && method === 'POST') {
      activeAgentToken = 'mql_agt_rotated_secret_token_999999';
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            connector: {
              id: 'agt_new01',
              organizationId: 'org_alpha',
              name: 'edge-node-01',
              status: 'Online',
              tokenPrefix: 'mql_agt_rotate',
            },
            agentToken: activeAgentToken,
            tokenPrefix: 'mql_agt_rotate',
            rotatedAt: '2026-12-05T10:03:00Z',
            message: 'Credential rotated.',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T10:03:00Z', requestId: 'req_rot' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    // 5. POST /api/v1/connectors/{id}/revoke
    if (url.endsWith('/api/v1/connectors/agt_new01/revoke') && method === 'POST') {
      connectorRevoked = true;
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            id: 'agt_new01',
            organizationId: 'org_alpha',
            name: 'edge-node-01',
            status: 'Revoked',
            revokedAt: '2026-12-05T10:04:00Z',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T10:04:00Z', requestId: 'req_rev' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    // 6. Cross-tenant isolation check
    if (headers['X-Organization-ID'] === 'org_beta') {
      return new Response(
        JSON.stringify({
          ok: false,
          error: { code: 'NOT_FOUND', message: 'Connector not found in active organization.' },
        }),
        { status: 404, headers: { 'Content-Type': 'application/json' } },
      );
    }

    return new Response(
      JSON.stringify({
        ok: true,
        data: { deleted: true, connectorId: 'agt_new01' },
        meta: { mode: 'live-backend', timestamp: '2026-12-05T10:05:00Z', requestId: 'req_ok' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  // Step A: Create enrollment (starts Pending)
  const enrollment = await connectorApi.createEnrollment(
    'org_alpha',
    { name: 'edge-node-01', os: 'Linux', platform: 'Linux amd64' },
    mockFetch,
  );
  assert.equal(enrollment.data.connector.status, 'Pending');
  assert.ok(enrollment.data.enrollmentToken.startsWith('mql_enr_'));

  // Step B: Expired enrollment token fails 401
  await assert.rejects(
    () =>
      agentApi.enroll(
        { enrollmentToken: 'mql_enr_expired_token', version: '0.5.0' },
        undefined,
        mockFetch,
      ),
    (err: unknown) => err instanceof ApiClientError && err.status === 401 && err.code === 'ENROLLMENT_TOKEN_EXPIRED',
  );

  // Step C: Cross-organization enrollment fails 403
  await assert.rejects(
    () =>
      agentApi.enroll(
        {
          enrollmentToken: enrollment.data.enrollmentToken,
          organizationId: 'org_other_tenant',
          version: '0.5.0',
        },
        undefined,
        mockFetch,
      ),
    (err: unknown) =>
      err instanceof ApiClientError &&
      err.status === 403 &&
      err.code === 'CROSS_ORG_ENROLLMENT_FORBIDDEN',
  );

  // Step D: Valid agent enrollment succeeds once (status still Pending until heartbeat)
  const enrolled = await agentApi.enroll(
    {
      enrollmentToken: enrollment.data.enrollmentToken,
      version: '0.5.0-mcqueen-agent',
      hostname: 'edge-node-01.local',
    },
    undefined,
    mockFetch,
  );
  assert.equal(enrolled.data.connector.status, 'Pending');
  const firstAgentToken = enrolled.data.agentToken;

  // Step E: Reused single-use enrollment token fails 409
  await assert.rejects(
    () =>
      agentApi.enroll(
        { enrollmentToken: enrollment.data.enrollmentToken, version: '0.5.0' },
        undefined,
        mockFetch,
      ),
    (err: unknown) =>
      err instanceof ApiClientError && err.status === 409 && err.code === 'ENROLLMENT_TOKEN_USED',
  );

  // Step F: Unauthorized heartbeat with bad token fails 401
  await assert.rejects(
    () => agentApi.heartbeat('mql_agt_wrong_token', { version: '0.5.0' }, mockFetch),
    (err: unknown) =>
      err instanceof ApiClientError && err.status === 401 && err.code === 'INVALID_AGENT_TOKEN',
  );

  // Step G: Authorized heartbeat transitions connector to Online
  const hb1 = await agentApi.heartbeat(firstAgentToken, { version: '0.5.0' }, mockFetch);
  assert.equal(hb1.data.status, 'Online');

  // Step H: Credential rotation invalidates old token and activates new token
  const rotated = await connectorApi.rotateToken('org_alpha', 'agt_new01', mockFetch);
  assert.notEqual(rotated.data.agentToken, firstAgentToken);

  await assert.rejects(
    () => agentApi.heartbeat(firstAgentToken, { version: '0.5.0' }, mockFetch),
    (err: unknown) => err instanceof ApiClientError && err.status === 401,
  );

  const hb2 = await agentApi.heartbeat(rotated.data.agentToken, { version: '0.5.0' }, mockFetch);
  assert.equal(hb2.data.status, 'Online');

  // Step I: Revoked connector rejects heartbeats with 403
  const revoked = await connectorApi.revoke('org_alpha', 'agt_new01', 'Compromised host', mockFetch);
  assert.equal(revoked.data.status, 'Revoked');

  await assert.rejects(
    () => agentApi.heartbeat(rotated.data.agentToken, { version: '0.5.0' }, mockFetch),
    (err: unknown) =>
      err instanceof ApiClientError && err.status === 403 && err.code === 'CONNECTOR_REVOKED',
  );

  // Step J: Cross-tenant access from org_beta returns 404
  await assert.rejects(
    () => connectorApi.get('org_beta', 'agt_new01', mockFetch),
    (err: unknown) => err instanceof ApiClientError && err.status === 404,
  );

  setRuntimeApiConfig({ baseUrl: '', authToken: '' });
});
