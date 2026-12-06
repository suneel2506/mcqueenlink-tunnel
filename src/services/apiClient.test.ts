import test from 'node:test';
import assert from 'node:assert/strict';
import {
  API_CONFIG,
  ApiClientError,
  analyticsApi,
  authApi,
  healthApi,
  invitationApi,
  logsApi,
  organizationApi,
  setRuntimeApiConfig,
  tunnelApi,
} from './apiClient.ts';
import { resolveWsBaseUrl } from './wsClient.ts';

test('resolveWsBaseUrl converts http and https API URLs cleanly', () => {
  assert.equal(resolveWsBaseUrl('http://127.0.0.1:8080/'), 'ws://127.0.0.1:8080');
  assert.equal(resolveWsBaseUrl('https://panel.example.com'), 'wss://panel.example.com');
  assert.equal(resolveWsBaseUrl('http://127.0.0.1:8080', 'wss://ws.example.com/'), 'wss://ws.example.com');
  assert.equal(resolveWsBaseUrl(''), '');
});

test('tunnelApi attaches Authorization and X-Organization-ID headers in live mode', async () => {
  setRuntimeApiConfig({
    baseUrl: 'http://127.0.0.1:8080',
    authToken: 'mql_test_bearer_token_123456',
  });

  let capturedUrl = '';
  let capturedHeaders: Record<string, string> = {};

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    capturedUrl = String(input);
    capturedHeaders = (init?.headers as Record<string, string>) || {};
    return new Response(
      JSON.stringify({
        ok: true,
        data: [],
        pagination: { page: 1, pageSize: 50, total: 0, totalPages: 1 },
        meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_1' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  const res = await tunnelApi.list('org_alpha', { status: 'Connected' }, true, mockFetch);
  assert.equal(res.ok, true);
  assert.equal(res.meta.mode, 'live-backend');
  assert.ok(capturedUrl.includes('/api/v1/tunnels?'));
  assert.ok(capturedUrl.includes('status=Connected'));
  assert.equal(capturedHeaders.Authorization, 'Bearer mql_test_bearer_token_123456');
  assert.equal(capturedHeaders['X-Organization-ID'], 'org_alpha');
});

test('apiRequest surfaces structured Go API validation errors as ApiClientError', async () => {
  setRuntimeApiConfig({
    baseUrl: 'http://127.0.0.1:8080',
    authToken: 'mql_test_bearer_token_123456',
  });

  const mockFetch = (async () =>
    new Response(
      JSON.stringify({
        ok: false,
        meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_err' },
        error: {
          code: 'VALIDATION_ERROR',
          message: 'hostname must be a valid domain name',
          field: 'hostname',
        },
      }),
      { status: 422, headers: { 'Content-Type': 'application/json' } },
    )) as typeof fetch;

  await assert.rejects(
    () =>
      tunnelApi.create(
        'org_alpha',
        {
          name: 'bad-host',
          connectorId: '',
          hostname: 'invalid',
          localOrigin: 'http://127.0.0.1:8080',
          protocol: 'HTTP/HTTPS',
          enabled: true,
        },
        mockFetch,
      ),
    (err: unknown) => {
      assert.ok(err instanceof ApiClientError);
      assert.equal(err.status, 422);
      assert.equal(err.code, 'VALIDATION_ERROR');
      assert.equal(err.field, 'hostname');
      return true;
    },
  );
});

test('healthApi works without Authorization header and tunnelApi falls back when baseUrl is unset', async () => {
  setRuntimeApiConfig({ baseUrl: 'http://127.0.0.1:8080', authToken: 'secret' });
  let authHeaderPresent = false;

  const mockFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const hdrs = (init?.headers as Record<string, string>) || {};
    authHeaderPresent = 'Authorization' in hdrs;
    return new Response(
      JSON.stringify({
        ok: true,
        data: { status: 'healthy', service: 'mcqueenlink-control-api', version: '0.2.0', environment: 'test', database: 'connected', uptimeSec: 12 },
        meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_h' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  const health = await healthApi.check(mockFetch);
  assert.equal(health.data.status, 'healthy');
  assert.equal(authHeaderPresent, false);

  // Reset to demo fallback mode
  setRuntimeApiConfig({ baseUrl: '', authToken: '' });
  assert.equal(API_CONFIG.demoMode, true);
  const demoList = await tunnelApi.list('org_mcqueen_homelab');
  assert.equal(demoList.meta.mode, 'demo-fixture');
  assert.ok(demoList.data.length > 0);
});

test('authApi never fakes success or leaks internal env vars when backend URL is unset', async () => {
  setRuntimeApiConfig({ baseUrl: '', authToken: '' });

  await assert.rejects(
    () => authApi.login('dev@example.org', 'StrongPassword123!'),
    (err: unknown) => {
      assert.ok(err instanceof ApiClientError);
      assert.equal(err.status, 503);
      assert.equal(err.code, 'BACKEND_NOT_CONFIGURED');
      assert.ok(!err.message.includes('VITE_API_BASE_URL'));
      assert.ok(!err.message.includes('/api/v1/'));
      return true;
    },
  );
});

test('authApi sends X-Requested-With, credentials include, and parses auth endpoints accurately', async () => {
  setRuntimeApiConfig({ baseUrl: 'http://127.0.0.1:8080', authToken: '' });

  const calls: Array<{ url: string; method: string; headers: Record<string, string>; credentials?: RequestCredentials }> = [];

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = (init?.headers as Record<string, string>) || {};
    calls.push({ url, method: init?.method || 'GET', headers, credentials: init?.credentials });

    if (url.endsWith('/api/v1/auth/register')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            user: {
              id: 'usr_1',
              name: 'Sam Lee',
              email: 'sam@example.org',
              role: 'Organization Admin',
              status: 'Active',
              emailVerified: false,
              mfaEnabled: false,
              organizationId: 'org_1',
              lastActive: '2026-06-01T00:00:00Z',
            },
            organization: {
              id: 'org_1',
              name: "Sam Lee's Workspace",
              slug: 'sam-lees-workspace',
              plan: 'Free Public Platform',
              region: 'debian-primary',
              status: 'Active',
              createdAt: '2026-06-01T00:00:00Z',
              memberCount: 1,
            },
            emailVerificationRequired: true,
            devVerificationToken: 'tok_dev_verify_1234567890abcdef',
            message: 'Account created.',
          },
          meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_reg' },
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.endsWith('/api/v1/auth/login')) {
      return new Response(
        JSON.stringify({
          ok: false,
          error: { code: 'EMAIL_NOT_VERIFIED', message: 'Please verify your email address before signing in.' },
          meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_unv' },
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.endsWith('/api/v1/auth/verify-email')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: { verified: true, email: 'sam@example.org', message: 'Email verified.' },
          meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_ver' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.endsWith('/api/v1/auth/refresh')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            accessToken: 'jwt.header.payload',
            tokenType: 'Bearer',
            expiresInSeconds: 900,
            user: {
              id: 'usr_1',
              name: 'Sam Lee',
              email: 'sam@example.org',
              role: 'Organization Admin',
              status: 'Active',
              emailVerified: true,
              mfaEnabled: false,
              organizationId: 'org_1',
              lastActive: '2026-06-01T00:00:00Z',
            },
            organizations: [
              {
                id: 'org_1',
                name: "Sam Lee's Workspace",
                slug: 'sam-lees-workspace',
                plan: 'Free Public Platform',
                region: 'debian-primary',
                status: 'Active',
                createdAt: '2026-06-01T00:00:00Z',
                memberCount: 1,
              },
            ],
          },
          meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_ref' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.endsWith('/api/v1/auth/me')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            user: {
              id: 'usr_1',
              name: 'Sam Lee',
              email: 'sam@example.org',
              role: 'Organization Admin',
              status: 'Active',
              emailVerified: true,
              mfaEnabled: false,
              organizationId: 'org_1',
              lastActive: '2026-06-01T00:00:00Z',
            },
            organizations: [
              {
                id: 'org_1',
                name: "Sam Lee's Workspace",
                slug: 'sam-lees-workspace',
                plan: 'Free Public Platform',
                region: 'debian-primary',
                status: 'Active',
                createdAt: '2026-06-01T00:00:00Z',
                memberCount: 1,
              },
            ],
            memberships: [
              {
                organizationId: 'org_1',
                organizationName: "Sam Lee's Workspace",
                slug: 'sam-lees-workspace',
                role: 'Organization Admin',
                plan: 'Free Public Platform',
              },
            ],
            authMethod: 'jwt',
          },
          meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_me' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.endsWith('/api/v1/auth/forgot-password')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: { submitted: true, message: 'If an account exists, reset instructions were prepared.', devResetToken: 'tok_reset_1234567890abcdef' },
          meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_fp' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.endsWith('/api/v1/auth/reset-password')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: { reset: true, message: 'Password updated.' },
          meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_rp' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    return new Response(
      JSON.stringify({
        ok: true,
        data: { loggedOut: true, message: 'Signed out.' },
        meta: { mode: 'live-backend', timestamp: '2026-06-01T00:00:00Z', requestId: 'req_lo' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  const reg = await authApi.register(
    {
      fullName: 'Sam Lee',
      email: 'sam@example.org',
      password: 'StrongPassword123!',
      confirmPassword: 'StrongPassword123!',
      acceptTerms: true,
    },
    mockFetch,
  );
  assert.equal(reg.data.user.role, 'Organization Admin');
  assert.equal(reg.data.emailVerificationRequired, true);

  await assert.rejects(
    () => authApi.login('sam@example.org', 'StrongPassword123!', mockFetch),
    (err: unknown) => {
      assert.ok(err instanceof ApiClientError);
      assert.equal(err.status, 403);
      assert.equal(err.code, 'EMAIL_NOT_VERIFIED');
      return true;
    },
  );

  const ver = await authApi.verifyEmail('tok_dev_verify_1234567890abcdef', mockFetch);
  assert.equal(ver.data.verified, true);

  const ref = await authApi.refresh(mockFetch);
  assert.equal(ref.data.accessToken, 'jwt.header.payload');

  setRuntimeApiConfig({ baseUrl: 'http://127.0.0.1:8080', authToken: ref.data.accessToken });
  const me = await authApi.me(mockFetch);
  assert.equal(me.data.user.email, 'sam@example.org');

  const fp = await authApi.forgotPassword('sam@example.org', mockFetch);
  assert.equal(fp.data.submitted, true);

  const rp = await authApi.resetPassword(
    {
      token: 'tok_reset_1234567890abcdef',
      password: 'NewStrongPassword9!',
      confirmPassword: 'NewStrongPassword9!',
    },
    mockFetch,
  );
  assert.equal(rp.data.reset, true);

  const lo = await authApi.logout(mockFetch);
  assert.equal(lo.data.loggedOut, true);

  // Verify CSRF header and credentials: 'include' on every auth request, and Bearer token on /me
  for (const call of calls) {
    assert.equal(call.credentials, 'include');
    assert.equal(call.headers['X-Requested-With'], 'XMLHttpRequest');
  }
  const meCall = calls.find((c) => c.url.endsWith('/api/v1/auth/me'));
  assert.equal(meCall?.headers.Authorization, 'Bearer jwt.header.payload');

  setRuntimeApiConfig({ baseUrl: '', authToken: '' });
});

test('organizationApi and invitationApi send correct Phase 3 routes, methods, Bearer & X-Organization-ID headers', async () => {
  setRuntimeApiConfig({
    baseUrl: 'http://127.0.0.1:8080',
    authToken: 'jwt.phase3.token',
  });

  const recorded: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = [];

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method || 'GET';
    const headers = (init?.headers as Record<string, string>) || {};
    const body = typeof init?.body === 'string' ? init.body : undefined;
    recorded.push({ url, method, headers, body });

    if (url.endsWith('/api/v1/organizations/org_team/members/usr_self') && method === 'PATCH') {
      return new Response(
        JSON.stringify({
          ok: false,
          error: { code: 'FORBIDDEN', message: 'You cannot modify your own organization role.' },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T00:00:00Z', requestId: 'req_forb' },
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } },
      );
    }

    return new Response(
      JSON.stringify({
        ok: true,
        data: { id: 'ok_1', deleted: true, removed: true, status: 'Accepted' },
        meta: { mode: 'live-backend', timestamp: '2026-12-05T00:00:00Z', requestId: 'req_p3' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  await organizationApi.create(
    { name: 'Edge Platform', description: 'Shared tunnels', avatarUrl: 'https://cdn.example.org/e.png' },
    mockFetch,
  );
  await organizationApi.get('org_team', mockFetch);
  await organizationApi.update('org_team', { name: 'Edge Platform v2' }, mockFetch);
  await organizationApi.transferOwnership('org_team', 'usr_2', mockFetch);
  await organizationApi.listMembers('org_team', true, mockFetch);
  await organizationApi.updateMemberRole('org_team', 'usr_2', 'Developer', mockFetch);
  await organizationApi.removeMember('org_team', 'usr_2', mockFetch);
  await organizationApi.listInvitations('org_team', true, mockFetch);
  await organizationApi.createInvitation('org_team', 'new@example.org', 'Viewer', mockFetch);
  await organizationApi.resendInvitation('org_team', 'inv_1', mockFetch);
  await organizationApi.revokeInvitation('org_team', 'inv_1', mockFetch);
  await organizationApi.delete('org_team', { confirmName: 'Edge Platform v2' }, mockFetch);
  await invitationApi.listMine(true, mockFetch);
  await invitationApi.accept('tok_abc123', mockFetch);
  await invitationApi.reject('tok_def456', mockFetch);

  // Verify self-role-change 403 surfaces as ApiClientError
  await assert.rejects(
    () => organizationApi.updateMemberRole('org_team', 'usr_self', 'Viewer', mockFetch),
    (err: unknown) => {
      assert.ok(err instanceof ApiClientError);
      assert.equal(err.status, 403);
      assert.equal(err.code, 'FORBIDDEN');
      return true;
    },
  );

  assert.equal(recorded.length, 16);
  assert.equal(recorded[0].method, 'POST');
  assert.ok(recorded[0].url.endsWith('/api/v1/organizations'));
  assert.equal(recorded[3].method, 'POST');
  assert.ok(recorded[3].url.endsWith('/api/v1/organizations/org_team/transfer-ownership'));
  assert.equal(recorded[3].headers['X-Organization-ID'], 'org_team');
  assert.equal(recorded[9].method, 'POST');
  assert.ok(recorded[9].url.endsWith('/api/v1/organizations/org_team/invitations/inv_1/resend'));
  assert.equal(recorded[10].method, 'DELETE');
  assert.ok(recorded[10].url.endsWith('/api/v1/organizations/org_team/invitations/inv_1'));
  assert.equal(recorded[12].method, 'GET');
  assert.ok(recorded[12].url.endsWith('/api/v1/invitations/mine'));
  assert.equal(recorded[13].method, 'POST');
  assert.ok(recorded[13].url.endsWith('/api/v1/invitations/tok_abc123/accept'));
  assert.equal(recorded[14].method, 'POST');
  assert.ok(recorded[14].url.endsWith('/api/v1/invitations/tok_def456/reject'));

  for (const call of recorded) {
    assert.equal(call.headers.Authorization, 'Bearer jwt.phase3.token');
    assert.equal(call.headers['X-Requested-With'], 'XMLHttpRequest');
  }

  // Verify demo fallback returns fixtures cleanly when baseUrl is unset
  setRuntimeApiConfig({ baseUrl: '', authToken: '' });
  const demoMembers = await organizationApi.listMembers('org_mcqueen_homelab');
  assert.equal(demoMembers.meta.mode, 'demo-fixture');
  assert.ok(demoMembers.data.length > 0);
  const demoMine = await invitationApi.listMine();
  assert.equal(demoMine.meta.mode, 'demo-fixture');
  assert.ok(demoMine.data.length > 0);
});

test('Phase 8 analyticsApi, logsApi, and healthApi.getComponents send org headers, range filters, and sanitize logs', async () => {
  setRuntimeApiConfig({
    baseUrl: 'http://127.0.0.1:8080',
    authToken: 'jwt.phase8.token',
  });

  const seen: Array<{ url: string; headers: Record<string, string> }> = [];
  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = (init?.headers as Record<string, string>) || {};
    seen.push({ url, headers });

    if (url.includes('/api/v1/logs?')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: [
            {
              id: 'log_p8_1',
              organizationId: 'org_p8',
              timestamp: '2026-12-05T10:00:00Z',
              level: 'WARN',
              category: 'security',
              component: 'security-service',
              correlationId: 'corr_99',
              message: 'Credential secret=mql_tok_leaktest123 attempted',
            },
          ],
          pagination: { page: 1, pageSize: 25, total: 1, totalPages: 1 },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T10:00:00Z', requestId: 'req_logs' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.includes('/api/v1/logs/log_p8_1')) {
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            id: 'log_p8_1',
            organizationId: 'org_p8',
            timestamp: '2026-12-05T10:00:00Z',
            level: 'INFO',
            category: 'connector',
            component: 'connector-service',
            correlationId: 'corr_99',
            message: 'Heartbeat recorded',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T10:00:00Z', requestId: 'req_log1' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    return new Response(
      JSON.stringify({
        ok: true,
        data: {
          overallStatus: 'Operational',
          components: [{ key: 'redis', name: 'Redis', status: 'Not configured', detail: 'Unset' }],
          recentEvents: [],
        },
        meta: { mode: 'live-backend', timestamp: '2026-12-05T10:00:00Z', requestId: 'req_p8' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  await healthApi.getComponents('org_p8', true, mockFetch);
  await analyticsApi.getOverview('org_p8', { range: '7d' }, true, mockFetch);
  await analyticsApi.getTraffic('org_p8', { range: '30d', tunnelId: 'tnl_1' }, true, mockFetch);
  await analyticsApi.getTunnels('org_p8', { range: '24h' }, true, mockFetch);
  await analyticsApi.getConnectors('org_p8', { range: '1h' }, true, mockFetch);
  const logList = await logsApi.list(
    'org_p8',
    { category: 'security', level: 'WARN', connectorId: 'con_1', from: '2026-12-01', to: '2026-12-05', page: 1, pageSize: 25 },
    true,
    mockFetch,
  );
  const singleLog = await logsApi.getById('org_p8', 'log_p8_1', true, mockFetch);

  assert.equal(seen.length, 7);
  assert.ok(seen[0].url.endsWith('/api/v1/health/components'));
  assert.ok(seen[1].url.includes('/api/v1/analytics/overview?range=7d'));
  assert.ok(seen[2].url.includes('/api/v1/analytics/traffic?range=30d&tunnelId=tnl_1'));
  assert.ok(seen[3].url.includes('/api/v1/analytics/tunnels?range=24h'));
  assert.ok(seen[4].url.includes('/api/v1/analytics/connectors?range=1h'));
  assert.ok(seen[5].url.includes('category=security'));
  assert.ok(seen[5].url.includes('connectorId=con_1'));
  assert.equal(seen[5].headers['X-Organization-ID'], 'org_p8');
  assert.ok(!logList.data[0].message.includes('mql_tok_leaktest123'));
  assert.equal(singleLog.data.id, 'log_p8_1');

  setRuntimeApiConfig({ baseUrl: '', authToken: '' });
});


