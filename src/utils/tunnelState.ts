import type {
  Connector,
  Role,
  Tunnel,
  TunnelDesiredState,
  TunnelObservedState,
  TunnelStatus,
} from '../types';

export type TunnelSortField = 'name' | 'status' | 'requests24h' | 'bandwidthGb' | 'latencyMs' | 'createdAt';
export type SortDirection = 'asc' | 'desc';

export interface TunnelQueryOptions {
  search: string;
  status: TunnelStatus | 'All';
  sortBy: TunnelSortField;
  sortDir: SortDirection;
  page: number;
  pageSize: number;
}

export interface PaginatedResult<T> {
  items: T[];
  total: number;
  totalPages: number;
  page: number;
}

export interface OverviewMetrics {
  activeTunnels: number;
  totalTunnels: number;
  totalRequests: number;
  bandwidthGb: number;
  serverUptime: number;
  connectedAgents: number;
  totalAgents: number;
  failedRequests: number;
  failedRatePercent: number;
}

export function getTunnelDesiredState(tunnel: Tunnel): TunnelDesiredState {
  if (tunnel.desiredState === 'running' || tunnel.desiredState === 'stopped') {
    return tunnel.desiredState;
  }
  return tunnel.enabled ? 'running' : 'stopped';
}

export function getTunnelObservedState(tunnel: Tunnel): TunnelObservedState {
  if (
    tunnel.observedState === 'Configured' ||
    tunnel.observedState === 'Waiting for connector' ||
    tunnel.observedState === 'Pending' ||
    tunnel.observedState === 'Offline'
  ) {
    return tunnel.observedState;
  }
  if (!tunnel.enabled || tunnel.status === 'Disabled' || tunnel.status === 'Disconnected') {
    return 'Offline';
  }
  if (!tunnel.connectorId) {
    return 'Waiting for connector';
  }
  return 'Pending';
}

export function getTunnelServiceDisplay(tunnel: Tunnel): string {
  if (tunnel.serviceAddress && tunnel.servicePort) {
    const path = tunnel.servicePath && tunnel.servicePath !== '/' ? tunnel.servicePath : '';
    return `${tunnel.serviceAddress}:${tunnel.servicePort}${path}`;
  }
  return tunnel.localOrigin;
}

export function filterAndSortTunnels(
  tunnels: Tunnel[],
  options: TunnelQueryOptions,
): PaginatedResult<Tunnel> {
  const query = options.search.trim().toLowerCase();

  const filtered = tunnels.filter((tunnel) => {
    if (options.status !== 'All') {
      const observed = getTunnelObservedState(tunnel);
      if (tunnel.status !== options.status && observed !== options.status) {
        return false;
      }
    }
    if (!query) return true;
    return (
      tunnel.name.toLowerCase().includes(query) ||
      tunnel.id.toLowerCase().includes(query) ||
      tunnel.hostname.toLowerCase().includes(query) ||
      tunnel.localOrigin.toLowerCase().includes(query) ||
      (tunnel.serviceAddress || '').toLowerCase().includes(query) ||
      (tunnel.description || '').toLowerCase().includes(query) ||
      tunnel.connectorName.toLowerCase().includes(query)
    );
  });

  const sorted = [...filtered].sort((a, b) => {
    const dir = options.sortDir === 'asc' ? 1 : -1;
    switch (options.sortBy) {
      case 'name':
        return a.name.localeCompare(b.name) * dir;
      case 'status': {
        const sa = a.observedState || a.status;
        const sb = b.observedState || b.status;
        return sa.localeCompare(sb) * dir;
      }
      case 'requests24h':
        return (a.requests24h - b.requests24h) * dir;
      case 'bandwidthGb':
        return (a.bandwidthGb - b.bandwidthGb) * dir;
      case 'latencyMs':
        return (a.latencyMs - b.latencyMs) * dir;
      case 'createdAt':
      default:
        return a.createdAt.localeCompare(b.createdAt) * dir;
    }
  });

  const safePageSize = Math.max(1, options.pageSize);
  const total = sorted.length;
  const totalPages = Math.max(1, Math.ceil(total / safePageSize));
  const clampedPage = Math.min(Math.max(1, options.page), totalPages);
  const start = (clampedPage - 1) * safePageSize;

  return {
    items: sorted.slice(start, start + safePageSize),
    total,
    totalPages,
    page: clampedPage,
  };
}

export function computeOverviewMetrics(tunnels: Tunnel[], connectors: Connector[]): OverviewMetrics {
  const totalTunnels = tunnels.length;
  const activeTunnels = tunnels.filter((t) => t.status === 'Connected' && t.enabled).length;
  const totalRequests = tunnels.reduce((sum, t) => sum + t.requests24h, 0);
  const bandwidthGb = Number(
    tunnels.reduce((sum, t) => sum + t.bandwidthGb, 0).toFixed(2),
  );
  const failedRequests = tunnels.reduce(
    (sum, t) => sum + Math.round((t.requests24h * t.errorRate) / 100),
    0,
  );
  const failedRatePercent =
    totalRequests > 0 ? Number(((failedRequests / totalRequests) * 100).toFixed(2)) : 0;

  const totalAgents = connectors.length;
  const connectedAgents = connectors.filter(
    (c) => c.status === 'Online' || c.status === 'Degraded',
  ).length;

  const serverUptime =
    totalAgents === 0
      ? 0
      : connectedAgents === totalAgents
        ? 99.98
        : Number((99.1 + (connectedAgents / totalAgents) * 0.84).toFixed(2));

  return {
    activeTunnels,
    totalTunnels,
    totalRequests,
    bandwidthGb,
    serverUptime,
    connectedAgents,
    totalAgents,
    failedRequests,
    failedRatePercent,
  };
}

export type PermissionAction =
  | 'tunnels:write'
  | 'tunnels:delete'
  | 'connectors:write'
  | 'connectors:delete'
  | 'dns:write'
  | 'dns:delete'
  | 'security:write'
  | 'users:manage'
  | 'org:billing'
  | 'tokens:write';

const ROLE_PERMISSIONS: Record<Role, PermissionAction[]> = {
  'Super Admin': [
    'tunnels:write',
    'tunnels:delete',
    'connectors:write',
    'connectors:delete',
    'dns:write',
    'dns:delete',
    'security:write',
    'users:manage',
    'org:billing',
    'tokens:write',
  ],
  'Organization Admin': [
    'tunnels:write',
    'tunnels:delete',
    'connectors:write',
    'connectors:delete',
    'dns:write',
    'dns:delete',
    'security:write',
    'users:manage',
    'org:billing',
    'tokens:write',
  ],
  Developer: ['tunnels:write', 'connectors:write', 'dns:write', 'tokens:write'],
  Viewer: [],
};

export function hasPermission(role: Role | undefined | null, action: PermissionAction): boolean {
  if (!role) return false;
  const perms = ROLE_PERMISSIONS[role];
  return Array.isArray(perms) ? perms.includes(action) : false;
}

export function formatCompactNumber(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)}K`;
  return value.toLocaleString('en-US');
}
