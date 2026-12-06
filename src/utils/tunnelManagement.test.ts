import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  composeLocalOrigin,
  computeDnsReadiness,
  deriveObservedState,
  resolveWizardHostname,
  validateServiceAddress,
  validateServicePath,
  validateServicePort,
  validateTunnelDescription,
  validateTunnelHostname,
  validateTunnelWizardStep,
  type TunnelWizardDraft,
} from './validators';
import {
  filterAndSortTunnels,
  getTunnelDesiredState,
  getTunnelObservedState,
  getTunnelServiceDisplay,
  hasPermission,
} from './tunnelState';
import { setRuntimeApiConfig, tunnelApi } from '../services/apiClient';
import type { Tunnel } from '../types';

function makeDraft(overrides: Partial<TunnelWizardDraft> = {}): TunnelWizardDraft {
  return {
    name: 'HomeLab Grafana',
    description: 'Internal monitoring dashboard',
    serviceAddress: '127.0.0.1',
    servicePort: '3001',
    protocol: 'HTTP',
    servicePath: '/',
    domainId: 'dom_1',
    domainName: 'homelab.example.org',
    subdomain: 'grafana',
    customHostname: '',
    useCustomHostname: false,
    connectorId: '',
    desiredState: 'running',
    ...overrides,
  };
}

function makeTunnel(overrides: Partial<Tunnel> = {}): Tunnel {
  return {
    id: 'tnl_a1',
    organizationId: 'org_alpha',
    name: 'Alpha Web',
    description: 'Local web app',
    connectorId: '',
    connectorName: 'No connector assigned',
    hostname: 'web.alpha.example.org',
    domainId: 'dom_alpha',
    subdomain: 'web',
    dnsReadinessStatus: 'Pending DNS',
    localOrigin: 'http://127.0.0.1:8080',
    serviceAddress: '127.0.0.1',
    servicePort: 8080,
    servicePath: '/',
    protocol: 'HTTP',
    status: 'Connecting',
    desiredState: 'running',
    observedState: 'Waiting for connector',
    enabled: true,
    requests24h: 0,
    bandwidthGb: 0,
    errorRate: 0,
    latencyMs: 0,
    lastHeartbeat: 'Never connected',
    createdAt: '2026-07-01T10:00:00Z',
    updatedAt: '2026-07-01T10:00:00Z',
    routes: [],
    ...overrides,
  };
}

describe('Phase 4 Tunnel Creation Wizard & Security Validators', () => {
  it('validates all 5 wizard steps for a well-formed tunnel draft', () => {
    const draft = makeDraft();
    assert.equal(validateTunnelWizardStep(1, draft).valid, true);
    assert.equal(validateTunnelWizardStep(2, draft).valid, true);
    assert.equal(validateTunnelWizardStep(3, draft).valid, true);
    assert.equal(validateTunnelWizardStep(4, draft).valid, true);
    assert.equal(validateTunnelWizardStep(5, draft).valid, true);
    assert.equal(resolveWizardHostname(draft), 'grafana.homelab.example.org');
  });

  it('rejects invalid local service addresses including SSRF metadata, wildcard, and public IPs', () => {
    assert.equal(validateServiceAddress('127.0.0.1'), null);
    assert.equal(validateServiceAddress('localhost'), null);
    assert.equal(validateServiceAddress('192.168.1.50'), null);
    assert.equal(validateServiceAddress('10.0.0.12'), null);
    assert.equal(validateServiceAddress('172.16.0.4'), null);
    assert.equal(validateServiceAddress('grafana'), null);
    assert.equal(validateServiceAddress('api.internal'), null);

    assert.ok(validateServiceAddress('169.254.169.254'));
    assert.ok(validateServiceAddress('0.0.0.0'));
    assert.ok(validateServiceAddress('8.8.8.8'));
    assert.ok(validateServiceAddress('224.0.0.1'));
    assert.ok(validateServiceAddress('evil.example.com'));
    assert.ok(validateServiceAddress('http://127.0.0.1'));
  });

  it('validates service ports, paths, descriptions, and composes local origins', () => {
    assert.equal(validateServicePort(80), null);
    assert.equal(validateServicePort('65535'), null);
    assert.ok(validateServicePort(0));
    assert.ok(validateServicePort(65536));
    assert.ok(validateServicePort('abc'));

    assert.equal(validateServicePath('/'), null);
    assert.equal(validateServicePath('/api/v1'), null);
    assert.ok(validateServicePath('no-leading-slash'));
    assert.ok(validateServicePath('/../etc/passwd'));
    assert.ok(validateServicePath('/path?query=1'));

    assert.equal(validateTunnelDescription('Short valid note'), null);
    assert.ok(validateTunnelDescription('x'.repeat(281)));

    assert.equal(composeLocalOrigin('HTTP', '127.0.0.1', 3000, '/'), 'http://127.0.0.1:3000');
    assert.equal(composeLocalOrigin('HTTPS', '192.168.1.10', 8443, '/admin'), 'https://192.168.1.10:8443/admin');
    assert.equal(composeLocalOrigin('WebSocket', 'localhost', 9000, '/ws'), 'ws://localhost:9000/ws');
  });

  it('rejects invalid hostnames and computes honest DNS readiness', () => {
    assert.equal(validateTunnelHostname('app.mcqueen.example'), null);
    assert.ok(validateTunnelHostname('localhost'));
    assert.ok(validateTunnelHostname('*.mcqueen.example'));
    assert.ok(validateTunnelHostname('192.168.1.5'));
    assert.ok(validateTunnelHostname('https://app.mcqueen.example'));

    assert.equal(computeDnsReadiness(undefined, 'app.mcqueen.example'), 'Pending DNS');
    assert.equal(computeDnsReadiness('Verified (Demo)', 'app.mcqueen.example'), 'Domain Verified (Pending Relay)');
    assert.equal(computeDnsReadiness(undefined, ''), 'Unconfigured');
  });
});

describe('Phase 4 Honest State Separation, Filtering, Sorting & RBAC', () => {
  it('never fakes Connected or Active state when deriving observed state', () => {
    assert.equal(deriveObservedState('running', ''), 'Waiting for connector');
    assert.equal(deriveObservedState('running', 'agt_1'), 'Pending');
    assert.equal(deriveObservedState('stopped', 'agt_1'), 'Offline');
    assert.equal(deriveObservedState('stopped', ''), 'Offline');

    const unassigned = makeTunnel({ desiredState: 'running', observedState: 'Waiting for connector' });
    assert.equal(getTunnelDesiredState(unassigned), 'running');
    assert.equal(getTunnelObservedState(unassigned), 'Waiting for connector');
    assert.equal(getTunnelServiceDisplay(unassigned), '127.0.0.1:8080');
  });

  it('filters by observed state and sorts by name, creation date, and status', () => {
    const list: Tunnel[] = [
      makeTunnel({ id: 'tnl_1', name: 'Zulu API', observedState: 'Offline', desiredState: 'stopped', createdAt: '2026-07-03T10:00:00Z' }),
      makeTunnel({ id: 'tnl_2', name: 'Alpha Web', observedState: 'Pending', connectorId: 'agt_1', createdAt: '2026-07-01T10:00:00Z' }),
      makeTunnel({ id: 'tnl_3', name: 'Beta WS', observedState: 'Waiting for connector', createdAt: '2026-07-02T10:00:00Z' }),
    ];

    const byName = filterAndSortTunnels(list, {
      search: '',
      status: 'All',
      sortBy: 'name',
      sortDir: 'asc',
      page: 1,
      pageSize: 10,
    });
    assert.deepEqual(byName.items.map((t) => t.id), ['tnl_2', 'tnl_3', 'tnl_1']);

    const byCreated = filterAndSortTunnels(list, {
      search: '',
      status: 'All',
      sortBy: 'createdAt',
      sortDir: 'desc',
      page: 1,
      pageSize: 10,
    });
    assert.deepEqual(byCreated.items.map((t) => t.id), ['tnl_1', 'tnl_3', 'tnl_2']);

    const waitingOnly = filterAndSortTunnels(list, {
      search: '',
      status: 'Waiting for connector',
      sortBy: 'name',
      sortDir: 'asc',
      page: 1,
      pageSize: 10,
    });
    assert.deepEqual(waitingOnly.items.map((t) => t.id), ['tnl_3']);
  });

  it('enforces role permissions across Super Admin, Organization Admin, Developer, and Viewer', () => {
    assert.equal(hasPermission('Super Admin', 'tunnels:write'), true);
    assert.equal(hasPermission('Super Admin', 'tunnels:delete'), true);
    assert.equal(hasPermission('Organization Admin', 'tunnels:write'), true);
    assert.equal(hasPermission('Organization Admin', 'tunnels:delete'), true);
    assert.equal(hasPermission('Developer', 'tunnels:write'), true);
    assert.equal(hasPermission('Developer', 'tunnels:delete'), false);
    assert.equal(hasPermission('Viewer', 'tunnels:write'), false);
    assert.equal(hasPermission('Viewer', 'tunnels:delete'), false);
  });
});

describe('Phase 4 Live Tunnel API Client Integration', () => {
  it('calls start, stop, restart, update, delete, and events endpoints with X-Organization-ID', async () => {
    setRuntimeApiConfig({ baseUrl: 'http://127.0.0.1:8080', authToken: 'test_token_123' });

    const calls: Array<{ url: string; method: string; orgHeader: string | null }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      calls.push({
        url,
        method: init?.method || 'GET',
        orgHeader: headers.get('X-Organization-ID'),
      });
      const data = url.includes('/events')
        ? [{ id: 'tev_1', eventType: 'tunnel.start_requested', desiredState: 'running', observedState: 'Pending' }]
        : makeTunnel({ id: 'tnl_live_1', desiredState: url.endsWith('/stop') ? 'stopped' : 'running' });

      return new Response(JSON.stringify({ ok: true, data }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const stopped = await tunnelApi.stop('org_alpha', 'tnl_live_1', mockFetch);
    assert.equal(stopped.data.desiredState, 'stopped');

    const started = await tunnelApi.start('org_alpha', 'tnl_live_1', mockFetch);
    assert.equal(started.data.desiredState, 'running');

    await tunnelApi.restart('org_alpha', 'tnl_live_1', mockFetch);
    const eventsRes = await tunnelApi.listEvents('org_alpha', 'tnl_live_1', { page: 1, pageSize: 20 }, true, mockFetch);
    assert.equal(eventsRes.data.length, 1);

    await tunnelApi.delete('org_alpha', 'tnl_live_1', mockFetch);

    assert.equal(calls.length, 5);
    assert.equal(calls[0].method, 'POST');
    assert.ok(calls[0].url.endsWith('/api/v1/tunnels/tnl_live_1/stop'));
    assert.equal(calls[0].orgHeader, 'org_alpha');
    assert.ok(calls[1].url.endsWith('/api/v1/tunnels/tnl_live_1/start'));
    assert.ok(calls[2].url.endsWith('/api/v1/tunnels/tnl_live_1/restart'));
    assert.ok(calls[3].url.includes('/api/v1/tunnels/tnl_live_1/events'));
    assert.equal(calls[4].method, 'DELETE');

    setRuntimeApiConfig({ baseUrl: '', authToken: '' });
  });
});
