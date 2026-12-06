import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCustomerDnsInstructions,
  checkHostnameConflict,
  composeDomainHostname,
  filterAndSortDomains,
  isDomainOwnershipVerified,
  splitDnsRecordsByAuthority,
  validateDomainInput,
  validatePhase6DnsRecord,
  validateSubdomainInput,
} from './domainManagement.ts';
import {
  ApiClientError,
  dnsApi,
  domainApi,
  setRuntimeApiConfig,
  tunnelHostnameApi,
} from '../services/apiClient.ts';
import type { DnsRecord, Domain, Tunnel, TunnelHostnameBinding } from '../types/index.ts';

test('validateDomainInput normalizes valid FQDNs and rejects schemes, wildcards, IPs, and loopback', () => {
  const ok = validateDomainInput('  APP.Example.ORG. ');
  assert.equal(ok.valid, true);
  assert.equal(ok.normalized, 'app.example.org');

  assert.equal(validateDomainInput('').valid, false);
  assert.equal(validateDomainInput('*.example.org').valid, false);
  assert.equal(validateDomainInput('https://app.example.org').valid, false);
  assert.equal(validateDomainInput('192.168.1.10').valid, false);
  assert.equal(validateDomainInput('2001:db8::1').valid, false);
  assert.equal(validateDomainInput('localhost').valid, false);
  assert.equal(validateDomainInput('test.localhost').valid, false);
  assert.equal(validateDomainInput('not-a-domain').valid, false);
});

test('validateSubdomainInput & composeDomainHostname handle apex @ and multi-label subdomains', () => {
  assert.deepEqual(validateSubdomainInput(''), { valid: true, normalized: '@' });
  assert.deepEqual(validateSubdomainInput(' @ '), { valid: true, normalized: '@' });
  assert.deepEqual(validateSubdomainInput('Api.Staging.'), { valid: true, normalized: 'api.staging' });
  assert.equal(validateSubdomainInput('-bad').valid, false);
  assert.equal(validateSubdomainInput('bad*label').valid, false);

  assert.equal(composeDomainHostname('@', 'example.org'), 'example.org');
  assert.equal(composeDomainHostname('grafana', 'Example.ORG.'), 'grafana.example.org');
  assert.equal(composeDomainHostname('api.v2', 'example.org'), 'api.v2.example.org');
});

test('validatePhase6DnsRecord validates A, AAAA, CNAME, TXT, MX, TTL bounds, and priority', () => {
  assert.equal(
    validatePhase6DnsRecord({ type: 'A', name: 'origin', content: '203.0.113.42', ttl: 300 }).valid,
    true,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'A', name: 'origin', content: 'not-an-ip', ttl: 300 }).valid,
    false,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'AAAA', name: 'v6', content: '2001:db8::10', ttl: 300 }).valid,
    true,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'CNAME', name: 'app', content: 'tnl-1.tunnel.mcqueenlink.net', ttl: 300 }).valid,
    true,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'CNAME', name: 'app', content: '192.0.2.5', ttl: 300 }).valid,
    false,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'MX', name: '@', content: 'mail.example.org', ttl: 600, priority: 10 }).valid,
    true,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'MX', name: '@', content: 'mail.example.org', ttl: 600, priority: 70000 }).valid,
    false,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'TXT', name: '_mcqueenlink-verification', content: 'mcqueenlink-verify=abc', ttl: 30 }).valid,
    false,
  );
  assert.equal(
    validatePhase6DnsRecord({ type: 'TXT', name: '_mcqueenlink-verification', content: 'line1\nline2', ttl: 300 }).valid,
    false,
  );
});

test('isDomainOwnershipVerified & checkHostnameConflict enforce verified domains and uniqueness', () => {
  assert.equal(isDomainOwnershipVerified('Verified'), true);
  assert.equal(isDomainOwnershipVerified('Active'), true);
  assert.equal(isDomainOwnershipVerified('Verified (Demo)'), true);
  assert.equal(isDomainOwnershipVerified('Pending Verification'), false);
  assert.equal(isDomainOwnershipVerified('DNS Misconfigured'), false);

  const tunnels: Tunnel[] = [
    {
      id: 'tnl_1',
      organizationId: 'org_1',
      name: 'Grafana',
      connectorId: 'agt_1',
      connectorName: 'node-1',
      hostname: 'grafana.example.org',
      localOrigin: 'http://127.0.0.1:3000',
      protocol: 'HTTP',
      status: 'Connected',
      desiredState: 'running',
      observedState: 'Pending',
      enabled: true,
      requests24h: 0,
      bandwidthGb: 0,
      errorRate: 0,
      latencyMs: 0,
      lastHeartbeat: 'Never',
      createdAt: '2026-06-01T00:00:00Z',
      routes: [],
    },
  ];
  const bindings: TunnelHostnameBinding[] = [
    {
      id: 'thn_1',
      organizationId: 'org_1',
      tunnelId: 'tnl_2',
      tunnelName: 'API',
      domainId: 'dom_1',
      domainName: 'example.org',
      subdomain: 'api',
      hostname: 'api.example.org',
      status: 'Pending DNS',
      isPrimary: true,
      createdAt: '2026-06-01T00:00:00Z',
      updatedAt: '2026-06-01T00:00:00Z',
    },
  ];

  assert.equal(checkHostnameConflict('GRAFANA.example.org', tunnels, bindings).conflict, true);
  assert.equal(checkHostnameConflict('grafana.example.org', tunnels, bindings, 'tnl_1').conflict, false);
  assert.equal(checkHostnameConflict('api.example.org', tunnels, bindings).conflict, true);
  assert.equal(checkHostnameConflict('docs.example.org', tunnels, bindings).conflict, false);
});

test('filterAndSortDomains, buildCustomerDnsInstructions & splitDnsRecordsByAuthority work cleanly', () => {
  const domains: Domain[] = [
    {
      id: 'dom_b',
      organizationId: 'org_1',
      domainName: 'zeta.example.org',
      status: 'Pending Verification',
      verificationToken: 'mcqueenlink-verify=zzz',
      certificateStatus: 'Not Configured',
      certificateExpiry: 'Not issued',
      routedTunnels: 0,
      createdAt: '2026-06-01',
      dnsProvider: 'Namecheap',
    },
    {
      id: 'dom_a',
      organizationId: 'org_1',
      domainName: 'alpha.example.org',
      status: 'Verified',
      verificationToken: 'mcqueenlink-verify=aaa',
      certificateStatus: 'Pending',
      certificateExpiry: 'Not issued',
      routedTunnels: 1,
      createdAt: '2026-06-05',
      dnsProvider: 'Manual Customer DNS',
    },
  ];

  const filtered = filterAndSortDomains(domains, {
    search: 'alpha',
    status: 'Verified',
    sortBy: 'name',
    sortDir: 'asc',
  });
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, 'dom_a');

  const instructions = buildCustomerDnsInstructions(domains[1], null, [
    {
      id: 'thn_1',
      organizationId: 'org_1',
      tunnelId: 'tnl_99',
      tunnelName: 'Portal',
      domainId: 'dom_a',
      domainName: 'alpha.example.org',
      subdomain: 'portal',
      hostname: 'portal.alpha.example.org',
      status: 'Pending DNS',
      isPrimary: true,
      createdAt: '2026-06-05T00:00:00Z',
      updatedAt: '2026-06-05T00:00:00Z',
    },
  ]);
  assert.equal(instructions.length, 2);
  assert.equal(instructions[0].fqdn, '_mcqueenlink-verification.alpha.example.org');
  assert.equal(instructions[1].fqdn, 'portal.alpha.example.org');
  assert.equal(instructions[1].targetValue, 'tnl-99.tunnel.mcqueenlink.net');

  const records: DnsRecord[] = [
    {
      id: 'dns_1',
      organizationId: 'org_1',
      domainId: 'dom_a',
      domainName: 'alpha.example.org',
      type: 'CNAME',
      name: 'portal',
      content: 'tnl-99.tunnel.mcqueenlink.net',
      ttl: 300,
      proxied: false,
      managedBy: 'customer_instruction',
      updatedAt: '2026-06-05T00:00:00Z',
    },
    {
      id: 'dns_2',
      organizationId: 'org_1',
      domainId: 'dom_a',
      domainName: 'alpha.example.org',
      type: 'A',
      name: 'edge',
      content: '203.0.113.10',
      ttl: 300,
      proxied: false,
      managedBy: 'provider_managed',
      updatedAt: '2026-06-05T00:00:00Z',
    },
  ];
  const split = splitDnsRecordsByAuthority(records);
  assert.equal(split.customerInstructions.length, 1);
  assert.equal(split.providerManaged.length, 1);
});

test('domainApi, dnsApi, and tunnelHostnameApi invoke Phase 6 endpoints and surface conflicts & zero private keys', async () => {
  setRuntimeApiConfig({
    baseUrl: 'http://127.0.0.1:8080',
    authToken: 'jwt.phase6.token',
  });

  const calls: Array<{ url: string; method: string; orgId?: string }> = [];
  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method || 'GET';
    const headers = (init?.headers as Record<string, string>) || {};
    calls.push({ url, method, orgId: headers['X-Organization-ID'] });

    if (url.endsWith('/api/v1/domains/dom_in_use') && method === 'DELETE') {
      return new Response(
        JSON.stringify({
          ok: false,
          error: {
            code: 'CONFLICT',
            message: 'Domain still has assigned tunnel hostnames.',
            field: 'domainId',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T00:00:00Z', requestId: 'req_del' },
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.endsWith('/api/v1/domains/dom_1/certificates') && method === 'POST') {
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            id: 'cert_1',
            organizationId: 'org_p6',
            domainId: 'dom_1',
            hostname: 'app.example.org',
            status: 'Not Configured',
            provider: 'ACME Unconfigured',
            issuer: 'Not configured',
            renewalStatus: 'ACME Provider Configuration Required',
            privateKeyStored: false,
            createdAt: '2026-12-05T00:00:00Z',
            updatedAt: '2026-12-05T00:00:00Z',
          },
          meta: { mode: 'live-backend', timestamp: '2026-12-05T00:00:00Z', requestId: 'req_cert' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    return new Response(
      JSON.stringify({
        ok: true,
        data: { verified: true, id: 'ok_p6' },
        meta: { mode: 'live-backend', timestamp: '2026-12-05T00:00:00Z', requestId: 'req_p6' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as typeof fetch;

  await domainApi.create('org_p6', { domainName: 'example.org', dnsProvider: 'Cloud DNS' }, mockFetch);
  await domainApi.verify('org_p6', 'dom_1', false, mockFetch);
  await dnsApi.create(
    'org_p6',
    'dom_1',
    { type: 'MX', name: '@', content: 'mail.example.org', ttl: 300, priority: 10, proxied: false },
    mockFetch,
  );
  await dnsApi.delete('org_p6', 'dom_1', 'dns_1', mockFetch);
  await tunnelHostnameApi.assign(
    'org_p6',
    'tnl_1',
    { domainId: 'dom_1', subdomain: 'app', isPrimary: true },
    mockFetch,
  );
  await tunnelHostnameApi.remove('org_p6', 'tnl_1', 'thn_1', mockFetch);

  const certRes = await domainApi.requestCertificate('org_p6', 'dom_1', 'app.example.org', mockFetch);
  assert.equal(certRes.data.status, 'Not Configured');
  assert.equal(certRes.data.privateKeyStored, false);
  assert.equal('privateKey' in (certRes.data as unknown as Record<string, unknown>), false);

  await assert.rejects(
    () => domainApi.delete('org_p6', 'dom_in_use', mockFetch),
    (err: unknown) => {
      assert.ok(err instanceof ApiClientError);
      assert.equal(err.status, 409);
      assert.equal(err.code, 'CONFLICT');
      return true;
    },
  );

  assert.equal(calls.length, 8);
  assert.ok(calls.every((c) => c.orgId === 'org_p6'));

  setRuntimeApiConfig({ baseUrl: '', authToken: '' });
});
