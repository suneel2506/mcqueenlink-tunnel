import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateAccessPolicyDeterministic,
  ipMatchesCidr,
  normalizeAccessPolicy,
  normalizeApiToken,
  normalizeAuditLog,
  normalizeIpRule,
  normalizeRateLimitRule,
  parseAndNormalizeCIDR,
  validateAccessPolicyInput,
  validateApiTokenInput,
  validateCIDRListInput,
  validateIpRuleInput,
  validateRateLimitRuleInput,
} from './securityPolicies.ts';
import {
  API_CONFIG,
  ApiClientError,
  apiTokenApi,
  securityApi,
  sessionApi,
  setRuntimeApiConfig,
} from '../services/apiClient.ts';
import type { AccessPolicy, IpRule } from '../types/index.ts';

test('parseAndNormalizeCIDR handles IPv4 and IPv6 canonical forms and rejects malformed input', () => {
  const v4 = parseAndNormalizeCIDR('192.168.10.55/24');
  assert.equal(v4.valid, true);
  assert.equal(v4.ipVersion, 4);
  assert.equal(v4.normalized, '192.168.10.0/24');

  const v6 = parseAndNormalizeCIDR('2001:0db8:cafe:0000:0000:0000:0000:0042/48');
  assert.equal(v6.valid, true);
  assert.equal(v6.ipVersion, 6);
  assert.equal(v6.normalized, '2001:db8:cafe::/48');

  const v6Single = parseAndNormalizeCIDR('2606:4700:4700::1111/128');
  assert.equal(v6Single.valid, true);
  assert.equal(v6Single.normalized, '2606:4700:4700::1111/128');

  // Invalid masks, octets, whitespace, missing prefix
  assert.equal(parseAndNormalizeCIDR('192.168.10.1').valid, false);
  assert.equal(parseAndNormalizeCIDR('192.168.10.1/33').valid, false);
  assert.equal(parseAndNormalizeCIDR('2001:db8::/129').valid, false);
  assert.equal(parseAndNormalizeCIDR('999.10.10.10/24').valid, false);
  assert.equal(parseAndNormalizeCIDR('192.168.01.1/24').valid, false);
  assert.equal(parseAndNormalizeCIDR('2001:db8:::1/64').valid, false);
});

test('ipMatchesCidr matches dual-stack IPv4 and IPv6 addresses without cross-family false positives', () => {
  assert.equal(ipMatchesCidr('192.168.10.99', '192.168.10.0/24'), true);
  assert.equal(ipMatchesCidr('192.168.11.1', '192.168.10.0/24'), false);
  assert.equal(ipMatchesCidr('2001:db8:cafe:12::88', '2001:db8:cafe::/48'), true);
  assert.equal(ipMatchesCidr('2001:db8:beef::1', '2001:db8:cafe::/48'), false);
  assert.equal(ipMatchesCidr('192.168.10.5', '::/0'), false);
  assert.equal(ipMatchesCidr('2001:db8::1', '0.0.0.0/0'), false);
});

test('Phase 7 input validators enforce strict security boundaries', () => {
  const cidrList = validateCIDRListInput('10.20.0.10/16\n2001:0db8:0001::5/48');
  assert.equal(cidrList.valid, true);
  assert.deepEqual(cidrList.cidrs, ['10.20.0.0/16', '2001:db8:1::/48']);

  assert.equal(validateCIDRListInput('not-a-cidr').valid, false);

  const ipCheck = validateIpRuleInput({ cidr: '2001:db8::1/64', mode: 'Blocklist', sortOrder: 10 });
  assert.equal(ipCheck.valid, true);
  assert.equal(ipCheck.normalizedCidr, '2001:db8::/64');
  assert.equal(ipCheck.ipVersion, 6);

  const polInvalid = validateAccessPolicyInput({
    name: 'ab',
    authMode: 'authenticated',
    action: 'require_auth',
    priority: 0,
  });
  assert.equal(polInvalid.valid, false);
  assert.ok(polInvalid.errors.name);
  assert.ok(polInvalid.errors.priority);

  const rlInvalid = validateRateLimitRuleInput({
    name: 'API Throttle',
    scope: 'per_ip',
    pathPattern: 'missing-leading-slash',
    requestsPerMinute: 0,
    action: 'block_429',
  });
  assert.equal(rlInvalid.valid, false);
  assert.ok(rlInvalid.errors.pathPattern);
  assert.ok(rlInvalid.errors.requestsPerMinute);

  const tokValid = validateApiTokenInput({
    name: 'CI Agent Token',
    scopes: ['tunnels:read', 'connectors:register'],
    expiresDays: 90,
  });
  assert.equal(tokValid.valid, true);

  const tokBadScope = validateApiTokenInput({
    name: 'Bad Scope Token',
    scopes: ['unknown:admin'],
    expiresDays: 90,
  });
  assert.equal(tokBadScope.valid, false);
});

test('evaluateAccessPolicyDeterministic enforces Blocklist > Allowlist > Priority and fails closed on unconfigured IdP', () => {
  const ipRules: IpRule[] = [
    {
      id: 'ip_allow',
      organizationId: 'org_1',
      cidr: '192.168.10.0/24',
      ipVersion: 4,
      mode: 'Allowlist',
      note: 'Office LAN',
      sortOrder: 20,
      createdAt: '2026-12-01T00:00:00Z',
      enabled: true,
    },
    {
      id: 'ip_block',
      organizationId: 'org_1',
      cidr: '192.168.10.99/32',
      ipVersion: 4,
      mode: 'Blocklist',
      note: 'Compromised host inside LAN',
      sortOrder: 5,
      createdAt: '2026-12-01T00:00:00Z',
      enabled: true,
    },
  ];

  const policies: AccessPolicy[] = [
    {
      id: 'pol_low_prio',
      organizationId: 'org_1',
      name: 'Fallback Public Policy',
      targetHostname: '*.example.internal',
      authMode: 'public',
      action: 'allow',
      allowedIdentities: [],
      requireOrgMembership: false,
      ipAllowCidrs: [],
      ipDenyCidrs: [],
      priority: 100,
      enabled: true,
      enforcementStatus: 'Configured',
      createdAt: '2026-12-01T00:00:00Z',
    },
    {
      id: 'pol_high_prio',
      organizationId: 'org_1',
      tunnelId: 'tnl_1',
      name: 'Priority 10 Auth Policy',
      targetHostname: 'app.example.internal',
      authMode: 'authenticated',
      action: 'require_auth',
      allowedIdentities: ['*@mcqueenlink.local'],
      requireOrgMembership: true,
      ipAllowCidrs: [],
      ipDenyCidrs: [],
      priority: 10,
      enabled: true,
      enforcementStatus: 'Configured',
      createdAt: '2026-12-01T00:00:00Z',
    },
    {
      id: 'pol_idp',
      organizationId: 'org_1',
      name: 'External OIDC Policy',
      targetHostname: 'sso.example.internal',
      authMode: 'idp_unavailable',
      action: 'require_auth',
      allowedIdentities: ['*@mcqueenlink.local'],
      requireOrgMembership: true,
      ipAllowCidrs: [],
      ipDenyCidrs: [],
      priority: 20,
      enabled: true,
      enforcementStatus: 'Unavailable',
      createdAt: '2026-12-01T00:00:00Z',
    },
  ];

  // 1. Blocklisted IP inside allowlist subnet is denied
  const blockedRes = evaluateAccessPolicyDeterministic({
    policies,
    ipRules,
    request: {
      tunnelId: 'tnl_1',
      hostname: 'app.example.internal',
      sourceIp: '192.168.10.99',
      userEmail: 'sanjay@mcqueenlink.local',
      isOrgMember: true,
      hasValidToken: false,
      tokenScopeValid: false,
      authProvider: 'mcqueenlink',
    },
  });
  assert.equal(blockedRes.allowed, false);
  assert.equal(blockedRes.failClosed, true);
  assert.equal(blockedRes.matchedRule, '192.168.10.99/32');

  // 2. Lowest numeric priority (10) wins over priority 100 public fallback
  const authRes = evaluateAccessPolicyDeterministic({
    policies,
    ipRules,
    request: {
      tunnelId: 'tnl_1',
      hostname: 'app.example.internal',
      sourceIp: '192.168.10.25',
      userEmail: 'sanjay@mcqueenlink.local',
      isOrgMember: true,
      hasValidToken: false,
      tokenScopeValid: false,
      authProvider: 'mcqueenlink',
    },
  });
  assert.equal(authRes.allowed, true);
  assert.equal(authRes.matchedPolicyId, 'pol_high_prio');

  // 3. Unauthenticated request matching priority 10 policy is rejected
  const unauthRes = evaluateAccessPolicyDeterministic({
    policies,
    ipRules,
    request: {
      tunnelId: 'tnl_1',
      hostname: 'app.example.internal',
      sourceIp: '192.168.10.25',
      isOrgMember: false,
      hasValidToken: false,
      tokenScopeValid: false,
    },
  });
  assert.equal(unauthRes.allowed, false);
  assert.equal(unauthRes.decision, 'require_auth');

  // 4. External IdP policy MUST fail closed and NEVER downgrade to public
  const idpRes = evaluateAccessPolicyDeterministic({
    policies,
    ipRules,
    request: {
      hostname: 'sso.example.internal',
      sourceIp: '192.168.10.25',
      userEmail: 'sanjay@mcqueenlink.local',
      isOrgMember: true,
      hasValidToken: false,
      tokenScopeValid: false,
      authProvider: 'oidc',
    },
  });
  assert.equal(idpRes.allowed, false);
  assert.equal(idpRes.failClosed, true);
  assert.equal(idpRes.enforcementMode, 'unavailable');
});

test('Phase 7 normalizers map Go snake/camel fields and preserve backward compatibility', () => {
  const pol = normalizeAccessPolicy({
    id: 'pol_live',
    organizationId: 'org_1',
    name: 'API Auth Policy',
    authMode: 'token',
    action: 'require_auth',
    priority: 15,
    enabled: true,
    enforcementStatus: 'Configured',
  });
  assert.equal(pol.authMode, 'token');
  assert.equal(pol.priority, 15);

  const ip = normalizeIpRule({
    id: 'ip_live',
    organizationId: 'org_1',
    cidr: '2001:db8::/32',
    mode: 'Allowlist',
    description: 'IPv6 lab',
    enabled: true,
  });
  assert.equal(ip.ipVersion, 6);
  assert.equal(ip.note, 'IPv6 lab');

  const rl = normalizeRateLimitRule({
    id: 'rl_live',
    organizationId: 'org_1',
    name: 'Control Limit',
    scope: 'per_ip',
    pathPattern: '/api/v1/*',
    requestsPerMinute: 60,
    windowSec: 60,
    burst: 15,
    action: 'block_429',
    enabled: true,
  });
  assert.equal(rl.action, 'block_429');
  assert.equal(rl.windowSec, 60);

  const tok = normalizeApiToken({
    id: 'tok_live',
    organizationId: 'org_1',
    name: 'CI Token',
    tokenPrefix: 'mql_tok_abc1234',
    scopes: ['tunnels:read'],
    status: 'Active',
    expiresAt: '2027-01-01T00:00:00Z',
  });
  assert.equal(tok.prefix, 'mql_tok_abc1234');
  assert.equal(tok.revoked, false);

  const aud = normalizeAuditLog({
    id: 'aud_live',
    organizationId: 'org_1',
    actorEmail: 'admin@example.org',
    actorRole: 'Organization Admin',
    action: 'security.policy_created',
    target: 'pol_live',
    sourceIp: '192.168.10.2',
    createdAt: '2026-12-05T08:00:00Z',
  });
  assert.equal(aud.actor, 'admin@example.org');
  assert.equal(aud.role, 'Organization Admin');
  assert.equal(aud.timestamp, '2026-12-05 08:00:00');
  assert.equal(aud.createdAt, '2026-12-05T08:00:00Z');
});

test('securityApi, apiTokenApi, and sessionApi call Phase 7 Go routes with proper headers and handle 429', async () => {
  setRuntimeApiConfig({
    baseUrl: 'http://127.0.0.1:8080',
    authToken: 'jwt.phase7.test',
  });

  const calls: Array<{ method: string; url: string; headers: Record<string, string> }> = [];

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method || 'GET';
    const headers = (init?.headers as Record<string, string>) || {};
    calls.push({ method, url, headers });

    if (url.endsWith('/api/v1/security/rate-limits') && method === 'POST') {
      return new Response(
        JSON.stringify({
          ok: false,
          error: { code: 'RATE_LIMIT_EXCEEDED', message: 'Rate limit exceeded. Retry after cooldown.' },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T09:00:00Z', requestId: 'req_429' },
        }),
        { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '15' } },
      );
    }

    if (url.endsWith('/api/v1/api-tokens') && method === 'POST') {
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            token: {
              id: 'tok_99',
              organizationId: 'org_alpha',
              name: 'Deployer',
              tokenPrefix: 'mql_tok_9999999',
              scopes: ['tunnels:write'],
              status: 'Active',
              createdAt: '2026-12-05T09:00:00Z',
              expiresAt: '2027-03-05T09:00:00Z',
            },
            plaintextToken: 'mql_tok_9999999secretvalue',
            notice: 'Shown once only.',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T09:00:00Z', requestId: 'req_tok' },
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      );
    }

    return new Response(
      JSON.stringify({
        ok: true,
        data: method === 'GET' ? [] : { allowed: false, decision: 'deny', failClosed: true, evaluatedSteps: [] },
        meta: { mode: 'live-backend', timestamp: '2026-12-05T09:00:00Z', requestId: 'req_ok' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  await securityApi.listPolicies('org_alpha', true, mockFetch);
  await securityApi.evaluatePolicy(
    'org_alpha',
    {
      hostname: 'sso.alpha.internal',
      sourceIp: '2001:db8::5',
      isOrgMember: true,
      hasValidToken: false,
      tokenScopeValid: false,
      authProvider: 'oidc',
    },
    true,
    mockFetch,
  );
  const createdTok = await apiTokenApi.create(
    'org_alpha',
    { name: 'Deployer', scopes: ['tunnels:write'], expiresDays: 90 },
    mockFetch,
  );
  assert.equal(createdTok.data.plaintextToken, 'mql_tok_9999999secretvalue');
  assert.equal(createdTok.data.token.tokenPrefix, 'mql_tok_9999999');

  await sessionApi.list(true, mockFetch);
  await sessionApi.revoke('ses_1', mockFetch);
  await sessionApi.revokeOthers(mockFetch);

  await assert.rejects(
    () =>
      securityApi.createRateLimit(
        'org_alpha',
        { name: 'Burst', scope: 'per_ip', requestsPerMinute: 10, action: 'block_429' },
        mockFetch,
      ),
    (err: unknown) => {
      assert.ok(err instanceof ApiClientError);
      assert.equal(err.status, 429);
      assert.equal(err.code, 'RATE_LIMIT_EXCEEDED');
      return true;
    },
  );

  assert.equal(calls.length, 7);
  assert.equal(calls[0].headers['X-Organization-ID'], 'org_alpha');
  assert.equal(calls[3].url.endsWith('/api/v1/security/sessions'), true);
  assert.equal(calls[4].method, 'DELETE');
  assert.equal(calls[5].method, 'POST');

  setRuntimeApiConfig({ baseUrl: '', authToken: '' });
  assert.equal(API_CONFIG.demoMode, true);
});
