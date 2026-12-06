import test from 'node:test';
import assert from 'node:assert/strict';
import { computeOverviewMetrics, filterAndSortTunnels, hasPermission } from './tunnelState';
import type { Connector, Tunnel } from '../types';

const sampleTunnels: Tunnel[] = [
  {
    id: 'tnl_alpha001',
    organizationId: 'org_1',
    name: 'Grafana Telemetry',
    connectorId: 'agt_1',
    connectorName: 'debian-home-01',
    hostname: 'metrics.homelab.example',
    localOrigin: 'http://127.0.0.1:3001',
    protocol: 'HTTP/HTTPS',
    status: 'Connected',
    enabled: true,
    requests24h: 40000,
    bandwidthGb: 12.5,
    errorRate: 0.1,
    latencyMs: 14,
    lastHeartbeat: '2s ago',
    createdAt: '2026-10-01',
    routes: [],
  },
  {
    id: 'tnl_beta002',
    organizationId: 'org_1',
    name: 'API Staging',
    connectorId: 'agt_2',
    connectorName: 'win-dev-box',
    hostname: 'staging-api.homelab.example',
    localOrigin: 'http://127.0.0.1:8080',
    protocol: 'HTTP/HTTPS',
    status: 'Error',
    enabled: true,
    requests24h: 10000,
    bandwidthGb: 4.5,
    errorRate: 2.0,
    latencyMs: 88,
    lastHeartbeat: '4m ago',
    createdAt: '2026-10-05',
    routes: [],
  },
  {
    id: 'tnl_gamma003',
    organizationId: 'org_1',
    name: 'Backup Portal',
    connectorId: 'agt_1',
    connectorName: 'debian-home-01',
    hostname: 'backup.homelab.example',
    localOrigin: 'http://127.0.0.1:9000',
    protocol: 'HTTP/HTTPS',
    status: 'Disabled',
    enabled: false,
    requests24h: 0,
    bandwidthGb: 0,
    errorRate: 0,
    latencyMs: 0,
    lastHeartbeat: 'Paused',
    createdAt: '2026-09-12',
    routes: [],
  },
];

const sampleConnectors: Connector[] = [
  {
    id: 'agt_1',
    organizationId: 'org_1',
    name: 'debian-home-01',
    platform: 'Debian Linux (amd64)',
    version: '0.1.0-phase1-demo',
    transport: 'QUIC / TLS 1.3',
    status: 'Online',
    ipAddress: '192.168.1.40',
    publicKeyId: 'ed25519:demo01',
    assignedTunnels: 2,
    lastSeen: '2s ago',
    cpuPercent: 6,
    memoryMb: 42,
    uptime: '14d 6h',
  },
  {
    id: 'agt_2',
    organizationId: 'org_1',
    name: 'win-dev-box',
    platform: 'Windows (amd64)',
    version: '0.1.0-phase1-demo',
    transport: 'QUIC / TLS 1.3',
    status: 'Offline',
    ipAddress: '192.168.1.85',
    publicKeyId: 'ed25519:demo02',
    assignedTunnels: 1,
    lastSeen: '19m ago',
    cpuPercent: 0,
    memoryMb: 0,
    uptime: 'Offline',
  },
];

test('filterAndSortTunnels filters by status and search, sorts and paginates accurately', () => {
  const bySearch = filterAndSortTunnels(sampleTunnels, {
    search: 'grafana',
    status: 'All',
    sortBy: 'name',
    sortDir: 'asc',
    page: 1,
    pageSize: 10,
  });
  assert.equal(bySearch.total, 1);
  assert.equal(bySearch.items[0].id, 'tnl_alpha001');

  const sortedDesc = filterAndSortTunnels(sampleTunnels, {
    search: '',
    status: 'All',
    sortBy: 'requests24h',
    sortDir: 'desc',
    page: 1,
    pageSize: 2,
  });
  assert.equal(sortedDesc.total, 3);
  assert.equal(sortedDesc.totalPages, 2);
  assert.equal(sortedDesc.items.length, 2);
  assert.equal(sortedDesc.items[0].id, 'tnl_alpha001');
});

test('computeOverviewMetrics aggregates active tunnels, bandwidth, errors, and agents', () => {
  const metrics = computeOverviewMetrics(sampleTunnels, sampleConnectors);
  assert.equal(metrics.activeTunnels, 1);
  assert.equal(metrics.totalTunnels, 3);
  assert.equal(metrics.totalRequests, 50000);
  assert.equal(metrics.bandwidthGb, 17);
  assert.equal(metrics.connectedAgents, 1);
  assert.equal(metrics.totalAgents, 2);
  assert.equal(metrics.failedRequests, 240);
  assert.equal(metrics.failedRatePercent, 0.48);
});

test('hasPermission enforces RBAC boundaries across all four roles', () => {
  assert.equal(hasPermission('Super Admin', 'users:manage'), true);
  assert.equal(hasPermission('Organization Admin', 'tunnels:delete'), true);
  assert.equal(hasPermission('Developer', 'tunnels:write'), true);
  assert.equal(hasPermission('Developer', 'tunnels:delete'), false);
  assert.equal(hasPermission('Developer', 'users:manage'), false);
  assert.equal(hasPermission('Viewer', 'tunnels:write'), false);
});
