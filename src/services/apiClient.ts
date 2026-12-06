import type {
  AccessPolicy,
  AccessPolicyEvent,
  ActiveSession,
  AgentEnrollInput,
  AgentEnrollResult,
  AgentHeartbeatInput,
  AgentHeartbeatResult,
  AnalyticsTimeRangePreset,
  ApiResponse,
  ApiToken,
  AssignTunnelHostnameInput,
  AuditLog,
  AuthSessionData,
  CertificateMetadata,
  Connector,
  ConnectorEnrollmentResult,
  ConnectorEvent,
  ConnectorMonitoringData,
  ConnectorRotateTokenResult,
  CreateAccessPolicyInput,
  CreateApiTokenInput,
  CreateApiTokenResult,
  CreateConnectorEnrollmentInput,
  CreateDnsRecordInput,
  CreateDomainInput,
  CreateIpRuleInput,
  CreateOrganizationInput,
  CreateRateLimitRuleInput,
  CreateTunnelInput,
  DnsRecord,
  Domain,
  DomainDetail,
  DomainVerifyResult,
  ForgotPasswordResult,
  HealthStatus,
  InvitationDecisionResult,
  IpRule,
  LogCategory,
  LogEntry,
  MeData,
  Organization,
  OrganizationDetail,
  OrganizationInvitation,
  OrganizationMember,
  OverviewAnalytics,
  Phase8AnalyticsOverview,
  PolicyEvaluationRequest,
  PolicyEvaluationResult,
  RateLimitRule,
  RegisterPayload,
  RegisterResult,
  ResetPasswordPayload,
  ResetPasswordResult,
  SecurityEvent,
  SecurityOverviewResponse,
  SystemHealthComponentsData,
  TeamAssignableRole,
  TrafficAnalyticsData,
  TrafficPoint,
  TrafficSeriesPoint,
  Tunnel,
  TunnelAnalyticsData,
  TunnelEvent,
  TunnelHostnameBinding,
  TunnelTrafficSummary,
  UpdateAccessPolicyInput,
  UpdateConnectorInput,
  UpdateDnsRecordInput,
  UpdateIpRuleInput,
  UpdateOrganizationInput,
  UpdateRateLimitRuleInput,
  UpdateTunnelInput,
  User,
  VerifyEmailResult,
} from '../types';
import {
  DEMO_ACCESS_POLICIES,
  DEMO_ACTIVE_SESSIONS,
  DEMO_API_TOKENS,
  DEMO_AUDIT_LOGS,
  DEMO_CONNECTOR_EVENTS,
  DEMO_CONNECTORS,
  DEMO_DNS_RECORDS,
  DEMO_DOMAINS,
  DEMO_INVITATIONS,
  DEMO_IP_RULES,
  DEMO_LOGS,
  DEMO_ORGANIZATIONS,
  DEMO_RATE_LIMITS,
  DEMO_SECURITY_EVENTS,
  DEMO_SECURITY_OVERVIEW_META,
  DEMO_STATUS_DISTRIBUTION,
  DEMO_TRAFFIC_SERIES,
  DEMO_TUNNEL_EVENTS,
  DEMO_TUNNELS,
  DEMO_USERS,
} from './demoFixtures';
import {
  composeLocalOrigin,
  deriveObservedState,
  generateTunnelId,
  validateCreateTunnel,
} from '../utils/validators';
import {
  evaluateAccessPolicyDeterministic,
  normalizeAccessPolicy,
  normalizeApiToken,
  normalizeAuditLog,
  normalizeIpRule,
  normalizeRateLimitRule,
  normalizeSecurityEvent,
} from '../utils/securityPolicies';
import {
  computeConnectorAvailability,
  filterLogsLocal,
  resolveAnalyticsDateWindow,
  sanitizeLogEntryForDisplay,
} from '../utils/monitoringAnalytics';
import { resolveWsBaseUrl } from './wsClient';

export class ApiClientError extends Error {
  public readonly code: string;
  public readonly status: number;
  public readonly field?: string;

  constructor(message: string, code = 'API_ERROR', status = 400, field?: string) {
    super(message);
    this.name = 'ApiClientError';
    this.code = code;
    this.status = status;
    this.field = field;
  }
}

function readEnv(key: string): string {
  const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
  return (env?.[key] || '').trim();
}

const initialBaseUrl = readEnv('VITE_API_BASE_URL').replace(/\/+$/, '');
const initialWsBaseUrl = resolveWsBaseUrl(initialBaseUrl, readEnv('VITE_WS_BASE_URL'));

export const API_CONFIG = {
  baseUrl: initialBaseUrl,
  wsBaseUrl: initialWsBaseUrl,
  // Kept strictly in memory (never read from VITE_* env vars or persisted to localStorage)
  authToken: '',
  demoMode: !initialBaseUrl,
  phaseLabel: initialBaseUrl ? 'Connected to Control Plane' : 'Service Connection Unavailable',
};

export function setRuntimeApiConfig(partial: Partial<{ baseUrl: string; authToken: string }>): void {
  if (partial.baseUrl !== undefined) {
    API_CONFIG.baseUrl = partial.baseUrl.trim().replace(/\/+$/, '');
    API_CONFIG.wsBaseUrl = resolveWsBaseUrl(API_CONFIG.baseUrl, readEnv('VITE_WS_BASE_URL'));
    API_CONFIG.demoMode = !API_CONFIG.baseUrl;
  }
  if (partial.authToken !== undefined) {
    API_CONFIG.authToken = partial.authToken.trim();
  }
}

function createDemoMeta(notice?: string) {
  return {
    mode: 'demo-fixture' as const,
    timestamp: new Date().toISOString(),
    requestId: `req_demo_${Math.random().toString(16).slice(2, 10)}`,
    notice,
  };
}

function okDemo<T>(data: T, notice?: string): Promise<ApiResponse<T>> {
  return Promise.resolve({
    ok: true,
    data,
    meta: createDemoMeta(notice),
  });
}

export interface ApiRequestOptions extends RequestInit {
  orgId?: string;
  skipAuth?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export async function apiRequest<T>(
  endpoint: string,
  options: ApiRequestOptions = {},
): Promise<ApiResponse<T>> {
  if (!API_CONFIG.baseUrl) {
    throw new ApiClientError(
      'Unable to reach the MCQUEENLINK service right now. Please try again in a few moments.',
      'BACKEND_NOT_CONFIGURED',
      503,
    );
  }

  const { orgId, skipAuth, timeoutMs = 8000, fetchImpl = fetch, ...init } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
    ...((init.headers as Record<string, string>) || {}),
  };

  if (!skipAuth && API_CONFIG.authToken) {
    headers.Authorization = `Bearer ${API_CONFIG.authToken}`;
  }
  if (orgId) {
    headers['X-Organization-ID'] = orgId;
  }

  try {
    const response = await fetchImpl(`${API_CONFIG.baseUrl}${endpoint}`, {
      ...init,
      headers,
      credentials: 'include',
      signal: init.signal || controller.signal,
    });

    const contentType = response.headers.get('content-type') || '';
    const isJson = contentType.includes('application/json');
    const body = isJson ? await response.json() : null;

    if (!response.ok) {
      const code = body?.error?.code || 'HTTP_ERROR';
      const message = body?.error?.message || `Request failed (${response.status})`;
      const field = body?.error?.field;
      throw new ApiClientError(message, code, response.status, field);
    }

    return body as ApiResponse<T>;
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiClientError('The request timed out. Please try again.', 'TIMEOUT', 504);
    }
    throw new ApiClientError(
      'Unable to connect to the MCQUEENLINK service right now. Please try again shortly.',
      'NETWORK_ERROR',
      503,
    );
  } finally {
    clearTimeout(timer);
  }
}

// 0. Health API (Phase 2 + Phase 8 component diagnostics)
export const healthApi = {
  check: async (fetchImpl?: typeof fetch): Promise<ApiResponse<HealthStatus>> =>
    apiRequest<HealthStatus>('/api/v1/health', {
      method: 'GET',
      skipAuth: true,
      timeoutMs: 3500,
      fetchImpl,
    }),

  getComponents: async (
    orgId?: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<SystemHealthComponentsData>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<SystemHealthComponentsData>('/api/v1/health/components', {
        method: 'GET',
        orgId,
        skipAuth: !API_CONFIG.authToken,
        timeoutMs: 4500,
        fetchImpl,
      });
    }
    const checkedAt = new Date().toISOString();
    const orgConns = orgId
      ? DEMO_CONNECTORS.filter((c) => c.organizationId === orgId)
      : DEMO_CONNECTORS;
    const avail = computeConnectorAvailability(orgConns);
    return okDemo({
      overallStatus: 'Operational',
      service: 'mcqueenlink-demo-preview',
      version: '0.8.0-phase8-demo',
      environment: 'demo-fixture',
      uptimeSec: 0,
      checkedAt,
      components: [
        {
          key: 'backend_api',
          name: 'Backend Control API',
          status: 'Not configured',
          detail: 'Running in isolated local demo fixture preview mode.',
          checkedAt,
        },
        {
          key: 'postgresql',
          name: 'PostgreSQL Database',
          status: 'Not configured',
          detail: 'Demo mode uses browser fixtures without a PostgreSQL connection.',
          checkedAt,
        },
        {
          key: 'redis',
          name: 'Redis',
          status: 'Not configured',
          detail: 'REDIS_URL is not configured.',
          checkedAt,
        },
        {
          key: 'websocket',
          name: 'WebSocket Event Hub',
          status: 'Not configured',
          detail: 'Live WebSocket telemetry requires an active backend connection.',
          checkedAt,
        },
        {
          key: 'connectors',
          name: 'Connector Fleet',
          status: avail.online > 0 ? 'Degraded' : 'Offline',
          detail: `${avail.online} of ${avail.total} demo fixture connector(s) marked Online.`,
          checkedAt,
        },
        {
          key: 'public_relay',
          name: 'Public Edge Relay',
          status: 'Not configured',
          detail:
            'Phase 9 networking engine implemented (mcqueenlink-relay & mcqueenlink-agent over TLS 1.3 framed transport). Start mcqueenlink-relay to accept live tunnel traffic.',
          checkedAt,
        },
      ],
    });
  },
};

// 1. Customer Authentication API (Implemented in Phase 2: /api/v1/auth/*)
// Never fabricates backend registration/login success when VITE_API_BASE_URL is unset or unreachable.
export const authApi = {
  register: async (
    payload: RegisterPayload,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<RegisterResult>> =>
    apiRequest<RegisterResult>('/api/v1/auth/register', {
      method: 'POST',
      skipAuth: true,
      body: JSON.stringify(payload),
      fetchImpl,
    }),

  login: async (
    email: string,
    password: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AuthSessionData>> =>
    apiRequest<AuthSessionData>('/api/v1/auth/login', {
      method: 'POST',
      skipAuth: true,
      body: JSON.stringify({ email, password }),
      fetchImpl,
    }),

  refresh: async (fetchImpl?: typeof fetch): Promise<ApiResponse<AuthSessionData>> =>
    apiRequest<AuthSessionData>('/api/v1/auth/refresh', {
      method: 'POST',
      skipAuth: true,
      timeoutMs: 5000,
      fetchImpl,
    }),

  logout: async (
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ loggedOut: boolean; message: string }>> =>
    apiRequest<{ loggedOut: boolean; message: string }>('/api/v1/auth/logout', {
      method: 'POST',
      skipAuth: true,
      fetchImpl,
    }),

  verifyEmail: async (
    token: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<VerifyEmailResult>> =>
    apiRequest<VerifyEmailResult>('/api/v1/auth/verify-email', {
      method: 'POST',
      skipAuth: true,
      body: JSON.stringify({ token }),
      fetchImpl,
    }),

  forgotPassword: async (
    email: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ForgotPasswordResult>> =>
    apiRequest<ForgotPasswordResult>('/api/v1/auth/forgot-password', {
      method: 'POST',
      skipAuth: true,
      body: JSON.stringify({ email }),
      fetchImpl,
    }),

  resetPassword: async (
    payload: ResetPasswordPayload,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ResetPasswordResult>> =>
    apiRequest<ResetPasswordResult>('/api/v1/auth/reset-password', {
      method: 'POST',
      skipAuth: true,
      body: JSON.stringify(payload),
      fetchImpl,
    }),

  me: async (fetchImpl?: typeof fetch): Promise<ApiResponse<MeData>> =>
    apiRequest<MeData>('/api/v1/auth/me', {
      method: 'GET',
      fetchImpl,
    }),
};

// 2. User API (Legacy alias — Phase 3 live members live under organizationApi.listMembers)
export const userApi = {
  listByOrganization: async (orgId: string): Promise<ApiResponse<User[]>> =>
    okDemo(DEMO_USERS.filter((u) => u.organizationId === orgId)),
};

// 3. Organization, Team Members & Ownership API (Implemented in Phase 3)
export const organizationApi = {
  list: async (useLive = Boolean(API_CONFIG.baseUrl), fetchImpl?: typeof fetch): Promise<ApiResponse<Organization[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<Organization[]>('/api/v1/organizations?page=1&pageSize=50', {
        method: 'GET',
        fetchImpl,
      });
    }
    return okDemo(DEMO_ORGANIZATIONS);
  },

  get: async (orgId: string, fetchImpl?: typeof fetch): Promise<ApiResponse<OrganizationDetail>> =>
    apiRequest<OrganizationDetail>(`/api/v1/organizations/${encodeURIComponent(orgId)}`, {
      method: 'GET',
      orgId,
      fetchImpl,
    }),

  create: async (
    input: CreateOrganizationInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Organization>> =>
    apiRequest<Organization>('/api/v1/organizations', {
      method: 'POST',
      body: JSON.stringify(input),
      fetchImpl,
    }),

  update: async (
    orgId: string,
    patch: UpdateOrganizationInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Organization>> =>
    apiRequest<Organization>(`/api/v1/organizations/${encodeURIComponent(orgId)}`, {
      method: 'PATCH',
      orgId,
      body: JSON.stringify(patch),
      fetchImpl,
    }),

  delete: async (
    orgId: string,
    confirm?: { confirmName?: string; confirmSlug?: string },
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; organizationId: string }>> =>
    apiRequest<{ deleted: boolean; organizationId: string }>(
      `/api/v1/organizations/${encodeURIComponent(orgId)}`,
      {
        method: 'DELETE',
        orgId,
        body: confirm ? JSON.stringify(confirm) : undefined,
        fetchImpl,
      },
    ),

  transferOwnership: async (
    orgId: string,
    targetUserId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Organization>> =>
    apiRequest<Organization>(`/api/v1/organizations/${encodeURIComponent(orgId)}/transfer-ownership`, {
      method: 'POST',
      orgId,
      body: JSON.stringify({ targetUserId }),
      fetchImpl,
    }),

  listMembers: async (
    orgId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<OrganizationMember[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<OrganizationMember[]>(
        `/api/v1/organizations/${encodeURIComponent(orgId)}/members`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    return okDemo(
      DEMO_USERS.filter((u) => u.organizationId === orgId).map((u) => ({
        id: u.id,
        userId: u.userId || u.id,
        organizationId: u.organizationId,
        name: u.name,
        email: u.email,
        role: u.role,
        status: u.status,
        isOwner: Boolean(u.isOwner),
        mfaEnabled: u.mfaEnabled,
        joinedAt: u.joinedAt || '2026-08-14',
        lastActive: u.lastActive,
      })),
    );
  },

  updateMemberRole: async (
    orgId: string,
    userId: string,
    role: TeamAssignableRole,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<OrganizationMember>> =>
    apiRequest<OrganizationMember>(
      `/api/v1/organizations/${encodeURIComponent(orgId)}/members/${encodeURIComponent(userId)}`,
      {
        method: 'PATCH',
        orgId,
        body: JSON.stringify({ role }),
        fetchImpl,
      },
    ),

  removeMember: async (
    orgId: string,
    userId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ removed: boolean; organizationId: string; userId: string }>> =>
    apiRequest<{ removed: boolean; organizationId: string; userId: string }>(
      `/api/v1/organizations/${encodeURIComponent(orgId)}/members/${encodeURIComponent(userId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),

  listInvitations: async (
    orgId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<OrganizationInvitation[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<OrganizationInvitation[]>(
        `/api/v1/organizations/${encodeURIComponent(orgId)}/invitations`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    return okDemo(DEMO_INVITATIONS.filter((i) => i.organizationId === orgId));
  },

  createInvitation: async (
    orgId: string,
    email: string,
    role: TeamAssignableRole,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<OrganizationInvitation>> =>
    apiRequest<OrganizationInvitation>(
      `/api/v1/organizations/${encodeURIComponent(orgId)}/invitations`,
      {
        method: 'POST',
        orgId,
        body: JSON.stringify({ email, role }),
        fetchImpl,
      },
    ),

  resendInvitation: async (
    orgId: string,
    invitationId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<OrganizationInvitation>> =>
    apiRequest<OrganizationInvitation>(
      `/api/v1/organizations/${encodeURIComponent(orgId)}/invitations/${encodeURIComponent(invitationId)}/resend`,
      {
        method: 'POST',
        orgId,
        fetchImpl,
      },
    ),

  revokeInvitation: async (
    orgId: string,
    invitationId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<OrganizationInvitation>> =>
    apiRequest<OrganizationInvitation>(
      `/api/v1/organizations/${encodeURIComponent(orgId)}/invitations/${encodeURIComponent(invitationId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),
};

// 3b. Recipient Invitation API (Implemented in Phase 3)
export const invitationApi = {
  listMine: async (
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<OrganizationInvitation[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<OrganizationInvitation[]>('/api/v1/invitations/mine', {
        method: 'GET',
        fetchImpl,
      });
    }
    return okDemo(
      DEMO_INVITATIONS.filter(
        (i) => i.email.toLowerCase() === 'sanjay@mcqueenlink.local' && i.status === 'Pending',
      ),
    );
  },

  accept: async (
    token: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<InvitationDecisionResult>> =>
    apiRequest<InvitationDecisionResult>(`/api/v1/invitations/${encodeURIComponent(token)}/accept`, {
      method: 'POST',
      fetchImpl,
    }),

  reject: async (
    token: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<InvitationDecisionResult>> =>
    apiRequest<InvitationDecisionResult>(`/api/v1/invitations/${encodeURIComponent(token)}/reject`, {
      method: 'POST',
      fetchImpl,
    }),
};

// 4. Tunnel API (Phases 2 & 4: CRUD + lifecycle start/stop/restart + event history)
export const tunnelApi = {
  list: async (
    orgId: string,
    params?: {
      search?: string;
      status?: string;
      desiredState?: string;
      observedState?: string;
      sortBy?: string;
      sortDir?: string;
      page?: number;
      pageSize?: number;
    },
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Tunnel[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      if (params?.search) qs.set('search', params.search);
      if (params?.status && params.status !== 'All') qs.set('status', params.status);
      if (params?.desiredState && params.desiredState !== 'All') qs.set('desiredState', params.desiredState);
      if (params?.observedState && params.observedState !== 'All') qs.set('observedState', params.observedState);
      if (params?.sortBy) qs.set('sortBy', params.sortBy);
      if (params?.sortDir) qs.set('sortDir', params.sortDir);
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      return apiRequest<Tunnel[]>(`/api/v1/tunnels?${qs.toString()}`, {
        method: 'GET',
        orgId,
        fetchImpl,
      });
    }
    return okDemo(DEMO_TUNNELS.filter((t) => t.organizationId === orgId));
  },

  get: async (orgId: string, tunnelId: string, fetchImpl?: typeof fetch): Promise<ApiResponse<Tunnel>> =>
    apiRequest<Tunnel>(`/api/v1/tunnels/${encodeURIComponent(tunnelId)}`, {
      method: 'GET',
      orgId,
      fetchImpl,
    }),

  create: async (orgId: string, input: CreateTunnelInput, fetchImpl?: typeof fetch): Promise<ApiResponse<Tunnel>> =>
    apiRequest<Tunnel>('/api/v1/tunnels', {
      method: 'POST',
      orgId,
      body: JSON.stringify(input),
      fetchImpl,
    }),

  update: async (
    orgId: string,
    tunnelId: string,
    patch: UpdateTunnelInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Tunnel>> =>
    apiRequest<Tunnel>(`/api/v1/tunnels/${encodeURIComponent(tunnelId)}`, {
      method: 'PATCH',
      orgId,
      body: JSON.stringify(patch),
      fetchImpl,
    }),

  start: async (
    orgId: string,
    tunnelId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Tunnel>> =>
    apiRequest<Tunnel>(`/api/v1/tunnels/${encodeURIComponent(tunnelId)}/start`, {
      method: 'POST',
      orgId,
      fetchImpl,
    }),

  stop: async (
    orgId: string,
    tunnelId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Tunnel>> =>
    apiRequest<Tunnel>(`/api/v1/tunnels/${encodeURIComponent(tunnelId)}/stop`, {
      method: 'POST',
      orgId,
      fetchImpl,
    }),

  restart: async (
    orgId: string,
    tunnelId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Tunnel>> =>
    apiRequest<Tunnel>(`/api/v1/tunnels/${encodeURIComponent(tunnelId)}/restart`, {
      method: 'POST',
      orgId,
      fetchImpl,
    }),

  listEvents: async (
    orgId: string,
    tunnelId: string,
    params?: { page?: number; pageSize?: number },
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<TunnelEvent[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      return apiRequest<TunnelEvent[]>(
        `/api/v1/tunnels/${encodeURIComponent(tunnelId)}/events?${qs.toString()}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    return okDemo(
      DEMO_TUNNEL_EVENTS.filter((ev) => ev.organizationId === orgId && ev.tunnelId === tunnelId),
    );
  },

  delete: async (
    orgId: string,
    tunnelId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; tunnelId: string }>> =>
    apiRequest<{ deleted: boolean; tunnelId: string }>(`/api/v1/tunnels/${encodeURIComponent(tunnelId)}`, {
      method: 'DELETE',
      orgId,
      fetchImpl,
    }),

  buildValidatedTunnel: (
    orgId: string,
    input: CreateTunnelInput,
    connectorName: string,
  ): Tunnel => {
    const check = validateCreateTunnel(input, { requireConnector: false });
    if (!check.valid) {
      const firstKey = Object.keys(check.errors)[0];
      throw new ApiClientError(check.errors[firstKey], 'VALIDATION_ERROR', 422, firstKey);
    }
    const id = input.id?.trim() || generateTunnelId();
    const desiredState = input.desiredState || (input.enabled ? 'running' : 'stopped');
    const observedState = deriveObservedState(desiredState, input.connectorId);
    const serviceAddress = input.serviceAddress?.trim() || '127.0.0.1';
    const servicePort = input.servicePort || 8080;
    const servicePath = input.servicePath?.trim() || '/';
    const localOrigin =
      input.localOrigin.trim() ||
      composeLocalOrigin(input.protocol, serviceAddress, servicePort, servicePath);
    const nowIso = new Date().toISOString();

    return {
      id,
      organizationId: orgId,
      name: input.name.trim(),
      description: input.description?.trim() || '',
      connectorId: input.connectorId.trim(),
      connectorName: input.connectorId.trim() ? connectorName : 'No connector assigned',
      hostname: input.hostname.trim().toLowerCase(),
      domainId: input.domainId?.trim() || '',
      subdomain: input.subdomain?.trim().toLowerCase() || input.hostname.trim().toLowerCase().split('.')[0] || '',
      dnsReadinessStatus: 'Pending DNS',
      localOrigin,
      serviceAddress,
      servicePort,
      servicePath,
      protocol: input.protocol,
      status: desiredState === 'running' ? 'Connecting' : 'Disabled',
      desiredState,
      observedState,
      enabled: desiredState === 'running',
      requests24h: 0,
      bandwidthGb: 0,
      errorRate: 0,
      latencyMs: 0,
      lastHeartbeat: 'Never connected',
      startedAt: desiredState === 'running' ? nowIso : undefined,
      createdAt: nowIso,
      updatedAt: nowIso,
      routes: [
        {
          id: `rt_${Math.random().toString(16).slice(2, 8)}`,
          hostname: input.hostname.trim().toLowerCase(),
          pathPrefix: servicePath,
          originAddress: localOrigin,
          enabled: desiredState === 'running',
        },
      ],
    };
  },
};

// 5. Connector API (Phase 2 & Phase 5: CRUD, enrollment, rotation, revocation & events)
export interface ConnectorListQueryParams {
  search?: string;
  status?: string;
  os?: string;
  platform?: string;
  sortBy?: string;
  sortDir?: string;
  page?: number;
  pageSize?: number;
}

export const connectorApi = {
  list: async (
    orgId: string,
    paramsOrUseLive?: ConnectorListQueryParams | boolean,
    useLiveOrFetchImpl?: boolean | typeof fetch,
    fetchImplArg?: typeof fetch,
  ): Promise<ApiResponse<Connector[]>> => {
    const params: ConnectorListQueryParams | undefined =
      typeof paramsOrUseLive === 'object' ? paramsOrUseLive : undefined;
    const useLive =
      typeof paramsOrUseLive === 'boolean'
        ? paramsOrUseLive
        : typeof useLiveOrFetchImpl === 'boolean'
          ? useLiveOrFetchImpl
          : Boolean(API_CONFIG.baseUrl);
    const fetchImpl =
      typeof useLiveOrFetchImpl === 'function' ? useLiveOrFetchImpl : fetchImplArg;

    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      if (params?.search) qs.set('search', params.search);
      if (params?.status && params.status !== 'All') qs.set('status', params.status);
      if (params?.os && params.os !== 'All') qs.set('os', params.os);
      if (params?.platform && params.platform !== 'All') qs.set('platform', params.platform);
      if (params?.sortBy) qs.set('sortBy', params.sortBy);
      if (params?.sortDir) qs.set('sortDir', params.sortDir);
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      return apiRequest<Connector[]>(`/api/v1/connectors?${qs.toString()}`, {
        method: 'GET',
        orgId,
        fetchImpl,
      });
    }
    return okDemo(DEMO_CONNECTORS.filter((c) => c.organizationId === orgId));
  },

  get: async (
    orgId: string,
    connectorId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Connector>> =>
    apiRequest<Connector>(`/api/v1/connectors/${encodeURIComponent(connectorId)}`, {
      method: 'GET',
      orgId,
      fetchImpl,
    }),

  createEnrollment: async (
    orgId: string,
    input: CreateConnectorEnrollmentInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ConnectorEnrollmentResult>> =>
    apiRequest<ConnectorEnrollmentResult>('/api/v1/connectors/enrollments', {
      method: 'POST',
      orgId,
      body: JSON.stringify(input),
      fetchImpl,
    }),

  update: async (
    orgId: string,
    connectorId: string,
    patch: UpdateConnectorInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Connector>> =>
    apiRequest<Connector>(`/api/v1/connectors/${encodeURIComponent(connectorId)}`, {
      method: 'PATCH',
      orgId,
      body: JSON.stringify(patch),
      fetchImpl,
    }),

  revoke: async (
    orgId: string,
    connectorId: string,
    reason?: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Connector>> =>
    apiRequest<Connector>(`/api/v1/connectors/${encodeURIComponent(connectorId)}/revoke`, {
      method: 'POST',
      orgId,
      body: JSON.stringify(reason ? { reason } : {}),
      fetchImpl,
    }),

  rotateToken: async (
    orgId: string,
    connectorId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ConnectorRotateTokenResult>> =>
    apiRequest<ConnectorRotateTokenResult>(
      `/api/v1/connectors/${encodeURIComponent(connectorId)}/rotate-token`,
      {
        method: 'POST',
        orgId,
        fetchImpl,
      },
    ),

  delete: async (
    orgId: string,
    connectorId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; connectorId: string }>> =>
    apiRequest<{ deleted: boolean; connectorId: string }>(
      `/api/v1/connectors/${encodeURIComponent(connectorId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),

  listEvents: async (
    orgId: string,
    connectorId: string,
    params?: { page?: number; pageSize?: number },
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ConnectorEvent[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      return apiRequest<ConnectorEvent[]>(
        `/api/v1/connectors/${encodeURIComponent(connectorId)}/events?${qs.toString()}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    return okDemo(
      DEMO_CONNECTOR_EVENTS.filter(
        (ev) => ev.organizationId === orgId && ev.connectorId === connectorId,
      ),
    );
  },
};

// 5b. Agent Enrollment & Heartbeat API (Implemented in Phase 5: /api/v1/agent/*)
export const agentApi = {
  enroll: async (
    input: AgentEnrollInput,
    bearerEnrollmentToken?: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AgentEnrollResult>> =>
    apiRequest<AgentEnrollResult>('/api/v1/agent/enroll', {
      method: 'POST',
      skipAuth: true,
      headers: bearerEnrollmentToken
        ? { Authorization: `Bearer ${bearerEnrollmentToken}` }
        : undefined,
      body: JSON.stringify(input),
      fetchImpl,
    }),

  heartbeat: async (
    agentToken: string,
    input: AgentHeartbeatInput = {},
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AgentHeartbeatResult>> =>
    apiRequest<AgentHeartbeatResult>('/api/v1/agent/heartbeat', {
      method: 'POST',
      skipAuth: true,
      headers: { Authorization: `Bearer ${agentToken}` },
      body: JSON.stringify(input),
      fetchImpl,
    }),
};

export interface DomainListQueryParams {
  search?: string;
  status?: string;
  sortBy?: 'name' | 'status' | 'createdAt';
  sortDir?: 'asc' | 'desc';
  page?: number;
  pageSize?: number;
}

// 6. Domain & TLS Certificate API (Implemented in Phase 6: /api/v1/domains/*)
export const domainApi = {
  list: async (
    orgId: string,
    paramsOrUseLive?: DomainListQueryParams | boolean,
    useLiveOrFetchImpl?: boolean | typeof fetch,
    fetchImplArg?: typeof fetch,
  ): Promise<ApiResponse<Domain[]>> => {
    const params: DomainListQueryParams | undefined =
      typeof paramsOrUseLive === 'object' ? paramsOrUseLive : undefined;
    const useLive =
      typeof paramsOrUseLive === 'boolean'
        ? paramsOrUseLive
        : typeof useLiveOrFetchImpl === 'boolean'
          ? useLiveOrFetchImpl
          : Boolean(API_CONFIG.baseUrl);
    const fetchImpl =
      typeof useLiveOrFetchImpl === 'function' ? useLiveOrFetchImpl : fetchImplArg;

    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      if (params?.search) qs.set('search', params.search);
      if (params?.status && params.status !== 'All') qs.set('status', params.status);
      if (params?.sortBy) qs.set('sortBy', params.sortBy);
      if (params?.sortDir) qs.set('sortDir', params.sortDir);
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      return apiRequest<Domain[]>(`/api/v1/domains?${qs.toString()}`, {
        method: 'GET',
        orgId,
        fetchImpl,
      });
    }
    return okDemo(DEMO_DOMAINS.filter((d) => d.organizationId === orgId));
  },

  get: async (
    orgId: string,
    domainId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<DomainDetail>> =>
    apiRequest<DomainDetail>(`/api/v1/domains/${encodeURIComponent(domainId)}`, {
      method: 'GET',
      orgId,
      fetchImpl,
    }),

  create: async (
    orgId: string,
    input: CreateDomainInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<DomainDetail>> =>
    apiRequest<DomainDetail>('/api/v1/domains', {
      method: 'POST',
      orgId,
      body: JSON.stringify(input),
      fetchImpl,
    }),

  verify: async (
    orgId: string,
    domainId: string,
    regenerate = false,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<DomainVerifyResult>> =>
    apiRequest<DomainVerifyResult>(`/api/v1/domains/${encodeURIComponent(domainId)}/verify`, {
      method: 'POST',
      orgId,
      body: JSON.stringify({ regenerate }),
      fetchImpl,
    }),

  delete: async (
    orgId: string,
    domainId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; domainId: string }>> =>
    apiRequest<{ deleted: boolean; domainId: string }>(
      `/api/v1/domains/${encodeURIComponent(domainId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),

  listCertificates: async (
    orgId: string,
    domainId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<CertificateMetadata[]>> =>
    apiRequest<CertificateMetadata[]>(
      `/api/v1/domains/${encodeURIComponent(domainId)}/certificates`,
      {
        method: 'GET',
        orgId,
        fetchImpl,
      },
    ),

  requestCertificate: async (
    orgId: string,
    domainId: string,
    hostname?: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<CertificateMetadata>> =>
    apiRequest<CertificateMetadata>(
      `/api/v1/domains/${encodeURIComponent(domainId)}/certificates`,
      {
        method: 'POST',
        orgId,
        body: JSON.stringify(hostname ? { hostname } : {}),
        fetchImpl,
      },
    ),
};

// 7. DNS Records API (Implemented in Phase 6: /api/v1/domains/{id}/dns-records)
export const dnsApi = {
  list: async (
    orgId: string,
    domainId?: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<DnsRecord[]>> => {
    if (useLive && API_CONFIG.baseUrl && domainId) {
      return apiRequest<DnsRecord[]>(
        `/api/v1/domains/${encodeURIComponent(domainId)}/dns-records`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    return okDemo(
      DEMO_DNS_RECORDS.filter(
        (r) => r.organizationId === orgId && (!domainId || r.domainId === domainId),
      ),
      'Customer DNS instructions active unless an external DNS provider is configured.',
    );
  },

  create: async (
    orgId: string,
    domainId: string,
    input: CreateDnsRecordInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<DnsRecord>> =>
    apiRequest<DnsRecord>(`/api/v1/domains/${encodeURIComponent(domainId)}/dns-records`, {
      method: 'POST',
      orgId,
      body: JSON.stringify(input),
      fetchImpl,
    }),

  update: async (
    orgId: string,
    domainId: string,
    recordId: string,
    patch: UpdateDnsRecordInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<DnsRecord>> =>
    apiRequest<DnsRecord>(
      `/api/v1/domains/${encodeURIComponent(domainId)}/dns-records/${encodeURIComponent(recordId)}`,
      {
        method: 'PATCH',
        orgId,
        body: JSON.stringify(patch),
        fetchImpl,
      },
    ),

  delete: async (
    orgId: string,
    domainId: string,
    recordId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; recordId: string }>> =>
    apiRequest<{ deleted: boolean; recordId: string }>(
      `/api/v1/domains/${encodeURIComponent(domainId)}/dns-records/${encodeURIComponent(recordId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),
};

// 7b. Tunnel Hostname Assignment API (Implemented in Phase 6: /api/v1/tunnels/{id}/hostnames)
export const tunnelHostnameApi = {
  assign: async (
    orgId: string,
    tunnelId: string,
    input: AssignTunnelHostnameInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<TunnelHostnameBinding>> =>
    apiRequest<TunnelHostnameBinding>(
      `/api/v1/tunnels/${encodeURIComponent(tunnelId)}/hostnames`,
      {
        method: 'POST',
        orgId,
        body: JSON.stringify(input),
        fetchImpl,
      },
    ),

  remove: async (
    orgId: string,
    tunnelId: string,
    hostnameId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; hostnameId: string }>> =>
    apiRequest<{ deleted: boolean; hostnameId: string }>(
      `/api/v1/tunnels/${encodeURIComponent(tunnelId)}/hostnames/${encodeURIComponent(hostnameId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),
};

export interface AnalyticsQueryParams {
  range?: AnalyticsTimeRangePreset;
  from?: string;
  to?: string;
  tunnelId?: string;
}

function buildAnalyticsQuery(params?: AnalyticsQueryParams): string {
  const qs = new URLSearchParams();
  if (params?.range) qs.set('range', params.range);
  if (params?.from) qs.set('from', params.from);
  if (params?.to) qs.set('to', params.to);
  if (params?.tunnelId) qs.set('tunnelId', params.tunnelId);
  const str = qs.toString();
  return str ? `?${str}` : '';
}

function buildDemoSeriesPoints(range: AnalyticsTimeRangePreset = '24h'): TrafficSeriesPoint[] {
  const key = range === '1h' ? '1H' : range === '7d' || range === '30d' ? '7D' : '24H';
  const base = DEMO_TRAFFIC_SERIES[key];
  const now = Date.now();
  return base.map((p, idx) => ({
    timestamp: new Date(now - (base.length - 1 - idx) * 3600_000).toISOString(),
    time: p.time,
    requests: p.requests,
    successfulRequests: Math.max(0, p.requests - p.errors),
    failedRequests: p.errors,
    bytesIn: Math.round(p.inboundMbps * 125_000 * 60),
    bytesOut: Math.round(p.outboundMbps * 125_000 * 60),
    inboundMbps: p.inboundMbps,
    outboundMbps: p.outboundMbps,
    errors: p.errors,
  }));
}

function buildDemoTunnelUsage(orgId: string, tunnelIdFilter?: string): TunnelTrafficSummary[] {
  return DEMO_TUNNELS.filter(
    (t) => t.organizationId === orgId && (!tunnelIdFilter || t.id === tunnelIdFilter),
  ).map((t) => {
    const failed = Math.round(t.requests24h * (t.errorRate / 100));
    const totalBytes = Math.round(t.bandwidthGb * 1024 * 1024 * 1024);
    return {
      tunnelId: t.id,
      tunnelName: t.name,
      hostname: t.hostname,
      protocol: t.protocol,
      desiredState: t.desiredState || (t.enabled ? 'running' : 'stopped'),
      observedState: t.observedState || t.status,
      connectorId: t.connectorId,
      connectorName: t.connectorName,
      requests: t.requests24h,
      successfulRequests: Math.max(0, t.requests24h - failed),
      failedRequests: failed,
      bytesIn: Math.round(totalBytes * 0.28),
      bytesOut: Math.round(totalBytes * 0.72),
      bandwidthGb: t.bandwidthGb,
      errorRatePercent: t.errorRate,
      telemetryAvailable: true,
    };
  });
}

// 8. Analytics API (Overview, Traffic, Tunnels & Connectors Monitoring in Phase 8)
export const analyticsApi = {
  getOverview: async (
    orgId: string,
    paramsOrUseLive: AnalyticsQueryParams | boolean = Boolean(API_CONFIG.baseUrl),
    maybeUseLive?: boolean,
    maybeFetchImpl?: typeof fetch,
  ): Promise<ApiResponse<Phase8AnalyticsOverview>> => {
    const params: AnalyticsQueryParams =
      typeof paramsOrUseLive === 'object' && paramsOrUseLive !== null ? paramsOrUseLive : {};
    const useLive =
      typeof paramsOrUseLive === 'boolean'
        ? paramsOrUseLive
        : maybeUseLive ?? Boolean(API_CONFIG.baseUrl);
    const fetchImpl =
      typeof paramsOrUseLive === 'boolean'
        ? (maybeUseLive as unknown as typeof fetch | undefined)
        : maybeFetchImpl;

    if (useLive && API_CONFIG.baseUrl) {
      const res = await apiRequest<Phase8AnalyticsOverview>(
        `/api/v1/analytics/overview${buildAnalyticsQuery(params)}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
      return {
        ...res,
        data: {
          ...res.data,
          recentEvents: Array.isArray(res.data?.recentEvents)
            ? res.data.recentEvents.map(sanitizeLogEntryForDisplay)
            : [],
        },
      };
    }

    const orgTunnels = DEMO_TUNNELS.filter((t) => t.organizationId === orgId);
    const orgConnectors = DEMO_CONNECTORS.filter((c) => c.organizationId === orgId);
    const avail = computeConnectorAvailability(orgConnectors);
    const totalRequests24h = orgTunnels.reduce((sum, t) => sum + t.requests24h, 0);
    const bandwidthGb24h = orgTunnels.reduce((sum, t) => sum + t.bandwidthGb, 0);
    const failedRequests24h = orgTunnels.reduce(
      (sum, t) => sum + Math.round(t.requests24h * (t.errorRate / 100)),
      0,
    );
    const series = buildDemoSeriesPoints(params.range || '24h');
    const resolvedRange = resolveAnalyticsDateWindow(params.range || '24h', params.from, params.to);
    const rangeWindow = resolvedRange.window || {
      rangeKey: params.range || '24h',
      from: new Date(Date.now() - 86_400_000).toISOString(),
      to: new Date().toISOString(),
    };
    const errorRate =
      orgTunnels.length > 0
        ? Number((orgTunnels.reduce((s, t) => s + t.errorRate, 0) / orgTunnels.length).toFixed(2))
        : 0;
    const avgLatency =
      orgTunnels.length > 0
        ? Math.round(orgTunnels.reduce((s, t) => s + t.latencyMs, 0) / orgTunnels.length)
        : 0;

    return okDemo({
      organizationId: orgId,
      range: rangeWindow,
      activeTunnels: orgTunnels.filter((t) => t.status === 'Connected' && t.enabled).length,
      totalTunnels: orgTunnels.length,
      connectedAgents: avail.online,
      totalAgents: avail.total,
      onlineConnectors: avail.online,
      totalConnectors: avail.total,
      connectorAvailability: avail.availabilityPercent,
      controlPlaneEventsCount: DEMO_LOGS.filter((l) => l.organizationId === orgId).length,
      totalRequests24h,
      bandwidthGb24h,
      failedRequests24h,
      averageErrorRate: errorRate,
      averageLatencyMs: avgLatency,
      serverUptimeSec: 0,
      relayTraffic: {
        available: true,
        dataSource: 'demo_fixture',
        totalRequests: totalRequests24h,
        successfulRequests: Math.max(0, totalRequests24h - failedRequests24h),
        failedRequests: failedRequests24h,
        bytesIn: Math.round(bandwidthGb24h * 0.28 * 1024 * 1024 * 1024),
        bytesOut: Math.round(bandwidthGb24h * 0.72 * 1024 * 1024 * 1024),
        bandwidthGb: Number(bandwidthGb24h.toFixed(2)),
        errorRatePercent: errorRate,
        averageLatencyMs: avgLatency,
        notice: 'Displaying simulated demo fixture metrics (backend not connected).',
      },
      requestTrends: series,
      trafficTrends: series,
      recentEvents: DEMO_LOGS.filter((l) => l.organizationId === orgId).map(sanitizeLogEntryForDisplay),
      generatedAt: new Date().toISOString(),
    });
  },

  getTraffic: async (
    orgId: string,
    params?: AnalyticsQueryParams,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<TrafficAnalyticsData>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<TrafficAnalyticsData>(
        `/api/v1/analytics/traffic${buildAnalyticsQuery(params)}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    const perTunnel = buildDemoTunnelUsage(orgId, params?.tunnelId);
    const totalReq = perTunnel.reduce((s, t) => s + t.requests, 0);
    const totalFail = perTunnel.reduce((s, t) => s + t.failedRequests, 0);
    const totalIn = perTunnel.reduce((s, t) => s + t.bytesIn, 0);
    const totalOut = perTunnel.reduce((s, t) => s + t.bytesOut, 0);
    const totalBw = Number(perTunnel.reduce((s, t) => s + t.bandwidthGb, 0).toFixed(2));
    const resolvedRange = resolveAnalyticsDateWindow(params?.range || '24h', params?.from, params?.to);

    return okDemo({
      organizationId: orgId,
      range: resolvedRange.window || {
        rangeKey: params?.range || '24h',
        from: new Date(Date.now() - 86_400_000).toISOString(),
        to: new Date().toISOString(),
      },
      tunnelId: params?.tunnelId,
      summary: {
        available: true,
        dataSource: 'demo_fixture',
        totalRequests: totalReq,
        successfulRequests: Math.max(0, totalReq - totalFail),
        failedRequests: totalFail,
        bytesIn: totalIn,
        bytesOut: totalOut,
        bandwidthGb: totalBw,
        errorRatePercent: totalReq > 0 ? Number(((totalFail / totalReq) * 100).toFixed(2)) : 0,
        averageLatencyMs: 18,
        notice: 'Simulated traffic analytics fixtures shown because no live backend is attached.',
      },
      series: buildDemoSeriesPoints(params?.range || '24h'),
      statusDistribution: DEMO_STATUS_DISTRIBUTION,
      methodDistribution: [
        { method: 'GET', count: Math.round(totalReq * 0.68) },
        { method: 'POST', count: Math.round(totalReq * 0.24) },
        { method: 'PUT', count: Math.round(totalReq * 0.05) },
        { method: 'DELETE', count: Math.round(totalReq * 0.03) },
      ],
      perTunnelUsage: perTunnel,
      organizationUsage: {
        organizationId: orgId,
        configuredTunnels: perTunnel.length,
        measuredRequests: totalReq,
        measuredBytesIn: totalIn,
        measuredBytesOut: totalOut,
        bandwidthGb: totalBw,
        telemetryAvailable: true,
      },
      geoAnalytics: {
        available: false,
        source: 'unavailable',
        notice:
          'Geographic analytics are unavailable because neither public relay ingress nor trusted GeoIP enrichment is enabled yet.',
        regions: [],
      },
      generatedAt: new Date().toISOString(),
    });
  },

  getTunnels: async (
    orgId: string,
    params?: AnalyticsQueryParams,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<TunnelAnalyticsData>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<TunnelAnalyticsData>(
        `/api/v1/analytics/tunnels${buildAnalyticsQuery(params)}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    const perTunnel = buildDemoTunnelUsage(orgId);
    const resolvedRange = resolveAnalyticsDateWindow(params?.range || '24h', params?.from, params?.to);
    return okDemo({
      organizationId: orgId,
      range: resolvedRange.window || {
        rangeKey: '24h',
        from: new Date(Date.now() - 86_400_000).toISOString(),
        to: new Date().toISOString(),
      },
      telemetryState: 'demo_fixture',
      notice: 'Simulated demo tunnel analytics (backend not connected).',
      totalTunnels: perTunnel.length,
      activeTunnels: perTunnel.filter((t) => t.observedState === 'Connected').length,
      tunnels: perTunnel,
      generatedAt: new Date().toISOString(),
    });
  },

  getConnectors: async (
    orgId: string,
    params?: AnalyticsQueryParams,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ConnectorMonitoringData>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<ConnectorMonitoringData>(
        `/api/v1/analytics/connectors${buildAnalyticsQuery(params)}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
    }
    const orgConns = DEMO_CONNECTORS.filter((c) => c.organizationId === orgId);
    const avail = computeConnectorAvailability(orgConns);
    const resolvedRange = resolveAnalyticsDateWindow(params?.range || '24h', params?.from, params?.to);
    return okDemo({
      organizationId: orgId,
      range: resolvedRange.window || {
        rangeKey: '24h',
        from: new Date(Date.now() - 86_400_000).toISOString(),
        to: new Date().toISOString(),
      },
      heartbeatTimeoutSec: 90,
      totalConnectors: avail.total,
      onlineConnectors: avail.online,
      offlineConnectors: avail.offline,
      pendingConnectors: avail.pending,
      revokedConnectors: avail.revoked,
      availabilityPercent: avail.availabilityPercent,
      connectors: orgConns.map((c) => ({
        connectorId: c.id,
        name: c.name,
        os: c.os || (c.platform.startsWith('Windows') ? 'Windows' : 'Linux'),
        arch: c.arch || 'amd64',
        platform: c.platform,
        version: c.version,
        status: c.status,
        hostname: c.hostname,
        ipAddress: c.ipAddress,
        assignedTunnels: c.assignedTunnels,
        heartbeatTimeoutSec: c.heartbeatTimeoutSec || 90,
        lastHeartbeatAt: c.lastHeartbeatAt,
        lastSeen: c.lastSeen,
        offlineTransitions: c.status === 'Offline' ? 1 : 0,
        reconnectionEvents: c.status === 'Online' ? 1 : 0,
        heartbeatCount: c.status === 'Online' ? 12 : 1,
      })),
      heartbeatHistory: DEMO_CONNECTOR_EVENTS.filter((e) => e.organizationId === orgId).map((e) => ({
        id: e.id,
        organizationId: e.organizationId,
        connectorId: e.connectorId,
        status: e.status,
        eventKind: e.eventType.includes('heartbeat')
          ? 'heartbeat'
          : e.eventType.includes('enrolled')
            ? 'enrolled'
            : e.eventType.includes('revoked')
              ? 'revoked'
              : 'heartbeat',
        recordedAt: e.createdAt,
      })),
      offlineTransitions: orgConns.filter((c) => c.status === 'Offline').length,
      reconnectionEvents: orgConns.filter((c) => c.status === 'Online').length,
      resourceStatsNotice:
        'Host CPU, memory, and interface throughput metrics are unavailable until connector system-resource telemetry reporting is enabled.',
      generatedAt: new Date().toISOString(),
    });
  },

  getTrafficSeries: async (range: '1H' | '24H' | '7D'): Promise<ApiResponse<TrafficPoint[]>> =>
    okDemo(DEMO_TRAFFIC_SERIES[range]),
};

// 9. Logs API (Implemented in Phase 2 + Extended Logs Explorer in Phase 8)
export interface LogListQueryParams {
  level?: string;
  category?: 'all' | LogCategory;
  tunnelId?: string;
  connectorId?: string;
  search?: string;
  from?: string;
  to?: string;
  page?: number;
  pageSize?: number;
}

export const logsApi = {
  list: async (
    orgId: string,
    params?: LogListQueryParams,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<LogEntry[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      if (params?.level && params.level !== 'ALL') qs.set('level', params.level);
      if (params?.category && params.category !== 'all') qs.set('category', params.category);
      if (params?.tunnelId) qs.set('tunnelId', params.tunnelId);
      if (params?.connectorId) qs.set('connectorId', params.connectorId);
      if (params?.search) qs.set('search', params.search);
      if (params?.from) qs.set('from', params.from);
      if (params?.to) qs.set('to', params.to);
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      const res = await apiRequest<LogEntry[]>(`/api/v1/logs?${qs.toString()}`, {
        method: 'GET',
        orgId,
        fetchImpl,
      });
      return {
        ...res,
        data: Array.isArray(res.data) ? res.data.map(sanitizeLogEntryForDisplay) : [],
      };
    }

    const filtered = filterLogsLocal(
      DEMO_LOGS.filter((l) => l.organizationId === orgId),
      {
        level: (params?.level as LogEntry['level'] | 'ALL') || 'ALL',
        category: params?.category || 'all',
        tunnelId: params?.tunnelId,
        connectorId: params?.connectorId,
        query: params?.search,
        from: params?.from,
        to: params?.to,
      },
    ).map(sanitizeLogEntryForDisplay);
    const page = Math.max(1, params?.page || 1);
    const pageSize = Math.max(1, params?.pageSize || 50);
    const start = (page - 1) * pageSize;
    return {
      ok: true,
      data: filtered.slice(start, start + pageSize),
      pagination: {
        page,
        pageSize,
        total: filtered.length,
        totalPages: Math.max(1, Math.ceil(filtered.length / pageSize)),
      },
      meta: createDemoMeta(),
    };
  },

  getById: async (
    orgId: string,
    logId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<LogEntry>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const res = await apiRequest<LogEntry>(`/api/v1/logs/${encodeURIComponent(logId)}`, {
        method: 'GET',
        orgId,
        fetchImpl,
      });
      return {
        ...res,
        data: sanitizeLogEntryForDisplay(res.data),
      };
    }
    const found = DEMO_LOGS.find((l) => l.organizationId === orgId && l.id === logId);
    if (!found) {
      throw new ApiClientError('Log entry not found in active demo workspace.', 'NOT_FOUND', 404);
    }
    return okDemo(sanitizeLogEntryForDisplay(found));
  },
};

// 10. Security, Access Policies, IP Rules, Rate Limits, API Tokens & Sessions (Implemented in Phase 7)
export const securityApi = {
  getOverview: async (
    orgId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<SecurityOverviewResponse>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const res = await apiRequest<Record<string, unknown>>('/api/v1/security/overview', {
        method: 'GET',
        orgId,
        fetchImpl,
      });
      const d = res.data || {};
      return {
        ...res,
        data: {
          organizationId: String(d.organizationId || orgId),
          summary: (d.summary as SecurityOverviewResponse['summary']) || {
            activePolicies: 0,
            totalPolicies: 0,
            enabledIpRules: 0,
            enabledRateLimits: 0,
            activeApiTokens: 0,
            activeSessions: 0,
            suspiciousAlerts7d: 0,
          },
          protectionMatrix: Array.isArray(d.protectionMatrix)
            ? (d.protectionMatrix as SecurityOverviewResponse['protectionMatrix'])
            : [],
          identityProvider:
            (d.identityProvider as SecurityOverviewResponse['identityProvider']) ||
            DEMO_SECURITY_OVERVIEW_META.identityProvider,
          recentSecurityEvents: Array.isArray(d.recentSecurityEvents)
            ? d.recentSecurityEvents.map((e) => normalizeSecurityEvent(e as Record<string, unknown>))
            : [],
          recentLogins: Array.isArray(d.recentLogins)
            ? d.recentLogins.map((e) => normalizeSecurityEvent(e as Record<string, unknown>))
            : [],
          suspiciousAlerts: Array.isArray(d.suspiciousAlerts)
            ? d.suspiciousAlerts.map((e) => normalizeSecurityEvent(e as Record<string, unknown>))
            : [],
          activeSessions: Array.isArray(d.activeSessions)
            ? (d.activeSessions as ActiveSession[])
            : [],
          recentAuditEvents: Array.isArray(d.recentAuditEvents)
            ? d.recentAuditEvents.map((a) => normalizeAuditLog(a as Record<string, unknown>))
            : [],
        },
      };
    }

    const policies = DEMO_ACCESS_POLICIES.filter((p) => p.organizationId === orgId);
    const ipRules = DEMO_IP_RULES.filter((r) => r.organizationId === orgId);
    const rateLimits = DEMO_RATE_LIMITS.filter((r) => r.organizationId === orgId);
    const tokens = DEMO_API_TOKENS.filter((t) => t.organizationId === orgId);
    const secEvents = DEMO_SECURITY_EVENTS.filter((e) => e.organizationId === orgId);
    const audits = DEMO_AUDIT_LOGS.filter((a) => a.organizationId === orgId);
    return okDemo({
      organizationId: orgId,
      summary: {
        activePolicies: policies.filter((p) => p.enabled).length,
        totalPolicies: policies.length,
        enabledIpRules: ipRules.filter((r) => r.enabled).length,
        enabledRateLimits: rateLimits.filter((r) => r.enabled).length,
        activeApiTokens: tokens.filter((t) => t.status === 'Active' && !t.revoked).length,
        activeSessions: DEMO_ACTIVE_SESSIONS.length,
        suspiciousAlerts7d: secEvents.filter((e) => e.severity === 'warning' || e.severity === 'critical').length,
      },
      protectionMatrix: DEMO_SECURITY_OVERVIEW_META.protectionMatrix,
      identityProvider: DEMO_SECURITY_OVERVIEW_META.identityProvider,
      recentSecurityEvents: secEvents,
      recentLogins: secEvents.filter((e) => e.category === 'auth'),
      suspiciousAlerts: secEvents.filter((e) => e.severity === 'warning' || e.severity === 'critical'),
      activeSessions: DEMO_ACTIVE_SESSIONS,
      recentAuditEvents: audits,
    });
  },

  listPolicies: async (
    orgId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AccessPolicy[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const res = await apiRequest<Record<string, unknown>[]>('/api/v1/security/policies', {
        method: 'GET',
        orgId,
        fetchImpl,
      });
      return {
        ...res,
        data: Array.isArray(res.data) ? res.data.map(normalizeAccessPolicy) : [],
      };
    }
    return okDemo(DEMO_ACCESS_POLICIES.filter((p) => p.organizationId === orgId));
  },

  createPolicy: async (
    orgId: string,
    input: CreateAccessPolicyInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AccessPolicy>> => {
    const res = await apiRequest<Record<string, unknown>>('/api/v1/security/policies', {
      method: 'POST',
      orgId,
      body: JSON.stringify(input),
      fetchImpl,
    });
    return { ...res, data: normalizeAccessPolicy(res.data || {}) };
  },

  updatePolicy: async (
    orgId: string,
    policyId: string,
    patch: UpdateAccessPolicyInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AccessPolicy>> => {
    const res = await apiRequest<Record<string, unknown>>(
      `/api/v1/security/policies/${encodeURIComponent(policyId)}`,
      {
        method: 'PATCH',
        orgId,
        body: JSON.stringify(patch),
        fetchImpl,
      },
    );
    return { ...res, data: normalizeAccessPolicy(res.data || {}) };
  },

  deletePolicy: async (
    orgId: string,
    policyId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; policyId: string }>> =>
    apiRequest<{ deleted: boolean; policyId: string }>(
      `/api/v1/security/policies/${encodeURIComponent(policyId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),

  listPolicyEvents: async (
    orgId: string,
    policyId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AccessPolicyEvent[]>> =>
    apiRequest<AccessPolicyEvent[]>(
      `/api/v1/security/policies/${encodeURIComponent(policyId)}/events`,
      {
        method: 'GET',
        orgId,
        fetchImpl,
      },
    ),

  evaluatePolicy: async (
    orgId: string,
    req: PolicyEvaluationRequest,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<PolicyEvaluationResult>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<PolicyEvaluationResult>('/api/v1/security/policies/evaluate', {
        method: 'POST',
        orgId,
        body: JSON.stringify(req),
        fetchImpl,
      });
    }
    const result = evaluateAccessPolicyDeterministic({
      policies: DEMO_ACCESS_POLICIES.filter((p) => p.organizationId === orgId),
      ipRules: DEMO_IP_RULES.filter((r) => r.organizationId === orgId),
      request: req,
      idpStatus: DEMO_SECURITY_OVERVIEW_META.identityProvider,
    });
    return okDemo(result);
  },

  listIpRules: async (
    orgId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<IpRule[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const res = await apiRequest<Record<string, unknown>[]>('/api/v1/security/ip-rules', {
        method: 'GET',
        orgId,
        fetchImpl,
      });
      return {
        ...res,
        data: Array.isArray(res.data) ? res.data.map(normalizeIpRule) : [],
      };
    }
    return okDemo(DEMO_IP_RULES.filter((r) => r.organizationId === orgId));
  },

  createIpRule: async (
    orgId: string,
    input: CreateIpRuleInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<IpRule>> => {
    const res = await apiRequest<Record<string, unknown>>('/api/v1/security/ip-rules', {
      method: 'POST',
      orgId,
      body: JSON.stringify(input),
      fetchImpl,
    });
    return { ...res, data: normalizeIpRule(res.data || {}) };
  },

  updateIpRule: async (
    orgId: string,
    ruleId: string,
    patch: UpdateIpRuleInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<IpRule>> => {
    const res = await apiRequest<Record<string, unknown>>(
      `/api/v1/security/ip-rules/${encodeURIComponent(ruleId)}`,
      {
        method: 'PATCH',
        orgId,
        body: JSON.stringify(patch),
        fetchImpl,
      },
    );
    return { ...res, data: normalizeIpRule(res.data || {}) };
  },

  deleteIpRule: async (
    orgId: string,
    ruleId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; ruleId: string }>> =>
    apiRequest<{ deleted: boolean; ruleId: string }>(
      `/api/v1/security/ip-rules/${encodeURIComponent(ruleId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),

  listRateLimits: async (
    orgId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<RateLimitRule[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const res = await apiRequest<Record<string, unknown>[]>('/api/v1/security/rate-limits', {
        method: 'GET',
        orgId,
        fetchImpl,
      });
      return {
        ...res,
        data: Array.isArray(res.data) ? res.data.map(normalizeRateLimitRule) : [],
      };
    }
    return okDemo(DEMO_RATE_LIMITS.filter((r) => r.organizationId === orgId));
  },

  createRateLimit: async (
    orgId: string,
    input: CreateRateLimitRuleInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<RateLimitRule>> => {
    const res = await apiRequest<Record<string, unknown>>('/api/v1/security/rate-limits', {
      method: 'POST',
      orgId,
      body: JSON.stringify(input),
      fetchImpl,
    });
    return { ...res, data: normalizeRateLimitRule(res.data || {}) };
  },

  updateRateLimit: async (
    orgId: string,
    ruleId: string,
    patch: UpdateRateLimitRuleInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<RateLimitRule>> => {
    const res = await apiRequest<Record<string, unknown>>(
      `/api/v1/security/rate-limits/${encodeURIComponent(ruleId)}`,
      {
        method: 'PATCH',
        orgId,
        body: JSON.stringify(patch),
        fetchImpl,
      },
    );
    return { ...res, data: normalizeRateLimitRule(res.data || {}) };
  },

  deleteRateLimit: async (
    orgId: string,
    ruleId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ deleted: boolean; ruleId: string }>> =>
    apiRequest<{ deleted: boolean; ruleId: string }>(
      `/api/v1/security/rate-limits/${encodeURIComponent(ruleId)}`,
      {
        method: 'DELETE',
        orgId,
        fetchImpl,
      },
    ),

  listEvents: async (
    orgId: string,
    params?: { category?: string; severity?: string; search?: string; page?: number; pageSize?: number },
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<SecurityEvent[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      if (params?.category && params.category !== 'all') qs.set('category', params.category);
      if (params?.severity && params.severity !== 'all') qs.set('severity', params.severity);
      if (params?.search) qs.set('search', params.search);
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      const res = await apiRequest<Record<string, unknown>[]>(
        `/api/v1/security/events?${qs.toString()}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
      return {
        ...res,
        data: Array.isArray(res.data) ? res.data.map(normalizeSecurityEvent) : [],
      };
    }
    return okDemo(DEMO_SECURITY_EVENTS.filter((e) => e.organizationId === orgId));
  },

  listAuditLogs: async (
    orgId: string,
    params?: { action?: string; search?: string; page?: number; pageSize?: number },
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<AuditLog[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const qs = new URLSearchParams();
      if (params?.action) qs.set('action', params.action);
      if (params?.search) qs.set('search', params.search);
      qs.set('page', String(params?.page || 1));
      qs.set('pageSize', String(params?.pageSize || 50));
      const res = await apiRequest<Record<string, unknown>[]>(
        `/api/v1/security/audit-logs?${qs.toString()}`,
        {
          method: 'GET',
          orgId,
          fetchImpl,
        },
      );
      return {
        ...res,
        data: Array.isArray(res.data) ? res.data.map(normalizeAuditLog) : [],
      };
    }
    return okDemo(DEMO_AUDIT_LOGS.filter((a) => a.organizationId === orgId));
  },
};

export const apiTokenApi = {
  list: async (
    orgId: string,
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ApiToken[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      const res = await apiRequest<Record<string, unknown>[]>('/api/v1/api-tokens', {
        method: 'GET',
        orgId,
        fetchImpl,
      });
      return {
        ...res,
        data: Array.isArray(res.data) ? res.data.map(normalizeApiToken) : [],
      };
    }
    return okDemo(DEMO_API_TOKENS.filter((t) => t.organizationId === orgId));
  },

  create: async (
    orgId: string,
    input: CreateApiTokenInput,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<CreateApiTokenResult>> => {
    const res = await apiRequest<{ token: Record<string, unknown>; plaintextToken: string; notice: string }>(
      '/api/v1/api-tokens',
      {
        method: 'POST',
        orgId,
        body: JSON.stringify(input),
        fetchImpl,
      },
    );
    return {
      ...res,
      data: {
        token: normalizeApiToken(res.data?.token || {}),
        plaintextToken: String(res.data?.plaintextToken || ''),
        notice: String(res.data?.notice || ''),
      },
    };
  },

  revoke: async (
    orgId: string,
    tokenId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ApiToken>> => {
    const res = await apiRequest<Record<string, unknown>>(
      `/api/v1/api-tokens/${encodeURIComponent(tokenId)}/revoke`,
      {
        method: 'POST',
        orgId,
        fetchImpl,
      },
    );
    return { ...res, data: normalizeApiToken(res.data || {}) };
  },
};

export const sessionApi = {
  list: async (
    useLive = Boolean(API_CONFIG.baseUrl),
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<ActiveSession[]>> => {
    if (useLive && API_CONFIG.baseUrl) {
      return apiRequest<ActiveSession[]>('/api/v1/security/sessions', {
        method: 'GET',
        fetchImpl,
      });
    }
    return okDemo(DEMO_ACTIVE_SESSIONS);
  },

  revoke: async (
    sessionId: string,
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ revoked: boolean; sessionId: string }>> =>
    apiRequest<{ revoked: boolean; sessionId: string }>(
      `/api/v1/security/sessions/${encodeURIComponent(sessionId)}`,
      {
        method: 'DELETE',
        fetchImpl,
      },
    ),

  revokeOthers: async (
    fetchImpl?: typeof fetch,
  ): Promise<ApiResponse<{ revokedCount: number }>> =>
    apiRequest<{ revokedCount: number }>('/api/v1/security/sessions/revoke-others', {
      method: 'POST',
      fetchImpl,
    }),
};

export const API_SERVICE_CATALOG = [
  { name: 'authApi', endpoint: 'POST/GET /api/v1/auth/*', phase: 'Phase 2', status: 'Live Go API Ready' },
  { name: 'healthApi', endpoint: 'GET /api/v1/health & /api/v1/health/components', phase: 'Phase 8', status: 'Live Go API Ready' },
  { name: 'organizationApi', endpoint: 'CRUD /api/v1/organizations/*, members & ownership', phase: 'Phase 3', status: 'Live Go API Ready' },
  { name: 'invitationApi', endpoint: 'GET /api/v1/invitations/mine, POST /{token}/accept|reject', phase: 'Phase 3', status: 'Live Go API Ready' },
  { name: 'tunnelApi', endpoint: 'CRUD + /start, /stop, /restart, /events on /api/v1/tunnels', phase: 'Phase 4', status: 'Live Go API Ready' },
  { name: 'connectorApi', endpoint: 'CRUD + /enrollments, /revoke, /rotate-token, /events on /api/v1/connectors', phase: 'Phase 5', status: 'Live Go API Ready' },
  { name: 'agentApi', endpoint: 'POST /api/v1/agent/enroll & /api/v1/agent/heartbeat', phase: 'Phase 5', status: 'Live Go API Ready' },
  { name: 'domainApi', endpoint: 'CRUD + /verify + /certificates on /api/v1/domains', phase: 'Phase 6', status: 'Live Go API Ready' },
  { name: 'dnsApi', endpoint: 'CRUD /api/v1/domains/{id}/dns-records', phase: 'Phase 6', status: 'Live Go API Ready' },
  { name: 'tunnelHostnameApi', endpoint: 'POST/DELETE /api/v1/tunnels/{id}/hostnames', phase: 'Phase 6', status: 'Live Go API Ready' },
  { name: 'securityApi', endpoint: 'CRUD policies/IP/rate-limits, /evaluate, /events, /audit-logs', phase: 'Phase 7', status: 'Live Go API Ready' },
  { name: 'apiTokenApi', endpoint: 'GET/POST /api/v1/api-tokens + POST /{id}/revoke', phase: 'Phase 7', status: 'Live Go API Ready' },
  { name: 'sessionApi', endpoint: 'GET /api/v1/security/sessions, DELETE /{id}, POST /revoke-others', phase: 'Phase 7', status: 'Live Go API Ready' },
  { name: 'analyticsApi', endpoint: 'GET /api/v1/analytics/(overview|traffic|tunnels|connectors)', phase: 'Phase 8', status: 'Live Go API Ready' },
  { name: 'logsApi', endpoint: 'GET /api/v1/logs & GET /api/v1/logs/{id}', phase: 'Phase 8', status: 'Live Go API Ready' },
  { name: 'wsClient', endpoint: 'WS /api/v1/ws', phase: 'Phase 8', status: 'Live Go WS Ready' },
];
