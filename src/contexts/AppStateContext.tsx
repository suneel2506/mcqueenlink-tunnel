import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AccessPolicy,
  AccessPolicyEvent,
  ActiveSession,
  AnalyticsTimeRangePreset,
  ApiConnectionStatus,
  ApiToken,
  AssignTunnelHostnameInput,
  AuditLog,
  CertificateMetadata,
  Connector,
  ConnectorEnrollmentResult,
  ConnectorEvent,
  ConnectorMonitoringData,
  ConnectorPlatform,
  ConnectorRotateTokenResult,
  CreateAccessPolicyInput,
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
  DomainEvent,
  DomainProviderDiagnostics,
  DomainVerificationChallenge,
  DomainVerifyResult,
  IpRule,
  LogEntry,
  NotificationItem,
  Organization,
  OrganizationInvitation,
  OverviewAnalytics,
  PolicyEvaluationRequest,
  PolicyEvaluationResult,
  RateLimitRule,
  Role,
  SecurityEvent,
  SecurityOverviewResponse,
  SystemHealthComponentsData,
  TeamAssignableRole,
  ToastMessage,
  Tunnel,
  TunnelEvent,
  TunnelHostnameBinding,
  TunnelRoute,
  UpdateAccessPolicyInput,
  UpdateConnectorInput,
  UpdateDnsRecordInput,
  UpdateIpRuleInput,
  UpdateOrganizationInput,
  UpdateRateLimitRuleInput,
  UpdateTunnelInput,
  User,
  WSDiagnostics,
  WSEvent,
} from '../types';
import {
  DEMO_ACCESS_POLICIES,
  DEMO_ACTIVE_SESSIONS,
  DEMO_API_TOKENS,
  DEMO_AUDIT_LOGS,
  DEMO_CERTIFICATES,
  DEMO_CONNECTOR_EVENTS,
  DEMO_CONNECTORS,
  DEMO_DNS_RECORDS,
  DEMO_DOMAIN_CHALLENGES,
  DEMO_DOMAIN_EVENTS,
  DEMO_DOMAINS,
  DEMO_INVITATIONS,
  DEMO_IP_RULES,
  DEMO_LOGS,
  DEMO_NOTIFICATIONS,
  DEMO_ORGANIZATIONS,
  DEMO_RATE_LIMITS,
  DEMO_SECURITY_EVENTS,
  DEMO_SECURITY_OVERVIEW_META,
  DEMO_TUNNEL_EVENTS,
  DEMO_TUNNEL_HOSTNAMES,
  DEMO_TUNNELS,
  DEMO_USERS,
} from '../services/demoFixtures';
import {
  API_CONFIG,
  ApiClientError,
  analyticsApi,
  apiTokenApi,
  connectorApi,
  dnsApi,
  domainApi,
  healthApi,
  invitationApi,
  logsApi,
  organizationApi,
  securityApi,
  sessionApi,
  tunnelApi,
  tunnelHostnameApi,
} from '../services/apiClient';
import {
  canChangeMemberRole,
  canDeleteOrganization,
  canRemoveMember,
  canTransferOwnership,
  isOrgAdmin,
  validateInvitationInput,
  validateOrganizationInput,
} from '../utils/orgPermissions';
import {
  buildReferenceInstallExamples,
  composeLocalOrigin,
  deriveObservedState,
  normalizeConnectorOSAndPlatform,
  validateConnectorDescription,
  validateConnectorName,
} from '../utils/validators';
import {
  checkHostnameConflict,
  composeDomainHostname,
  isDomainOwnershipVerified,
  validateDomainInput,
  validatePhase6DnsRecord,
  validateSubdomainInput,
} from '../utils/domainManagement';
import {
  evaluateAccessPolicyDeterministic,
  validateAccessPolicyInput,
  validateApiTokenInput,
  validateIpRuleInput,
  validateRateLimitRuleInput,
} from '../utils/securityPolicies';
import { hasPermission } from '../utils/tunnelState';
import { MCQueenWSClient, type WSConnectionState } from '../services/wsClient';
import { useAuth } from './AuthContext';

const STORAGE_KEY = 'mcqueenlink_phase3_state_v1';

const DEFAULT_PROVIDER_DIAGNOSTICS: DomainProviderDiagnostics = {
  dnsProviderMode: 'manual',
  dnsProviderConfigured: false,
  acmeProviderConfigured: false,
  acmeProviderName: 'ACME Unconfigured',
  notice:
    'External DNS provider and ACME CA are not configured. MCQUEENLINK generates real customer DNS instructions and runs real DNS TXT verification lookups without pretending to mutate external DNS or issue live TLS certificates.',
};

interface PersistedState {
  isAuthenticated: boolean;
  currentUser: User;
  activeOrgId: string;
  organizations: Organization[];
  tunnels: Tunnel[];
  tunnelEvents: TunnelEvent[];
  connectors: Connector[];
  connectorEvents: ConnectorEvent[];
  domains: Domain[];
  domainChallenges: DomainVerificationChallenge[];
  tunnelHostnames: TunnelHostnameBinding[];
  certificates: CertificateMetadata[];
  domainEvents: DomainEvent[];
  dnsRecords: DnsRecord[];
  users: User[];
  invitations: OrganizationInvitation[];
  accessPolicies: AccessPolicy[];
  ipRules: IpRule[];
  rateLimits: RateLimitRule[];
  securityEvents: SecurityEvent[];
  auditLogs: AuditLog[];
  apiTokens: ApiToken[];
  logs: LogEntry[];
  notifications: NotificationItem[];
}

function getInitialState(): PersistedState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as PersistedState;
      if (parsed && Array.isArray(parsed.tunnels) && Array.isArray(parsed.organizations)) {
        const hasPhase7Policies =
          Array.isArray(parsed.accessPolicies) &&
          (parsed.accessPolicies.length === 0 || Boolean((parsed.accessPolicies[0] as unknown as Record<string, unknown>)?.authMode));
        return {
          ...parsed,
          invitations: Array.isArray(parsed.invitations) ? parsed.invitations : DEMO_INVITATIONS,
          tunnelEvents: Array.isArray(parsed.tunnelEvents) ? parsed.tunnelEvents : DEMO_TUNNEL_EVENTS,
          connectorEvents: Array.isArray(parsed.connectorEvents) ? parsed.connectorEvents : DEMO_CONNECTOR_EVENTS,
          domainChallenges: Array.isArray(parsed.domainChallenges) ? parsed.domainChallenges : DEMO_DOMAIN_CHALLENGES,
          tunnelHostnames: Array.isArray(parsed.tunnelHostnames) ? parsed.tunnelHostnames : DEMO_TUNNEL_HOSTNAMES,
          certificates: Array.isArray(parsed.certificates) ? parsed.certificates : DEMO_CERTIFICATES,
          domainEvents: Array.isArray(parsed.domainEvents) ? parsed.domainEvents : DEMO_DOMAIN_EVENTS,
          accessPolicies: hasPhase7Policies ? parsed.accessPolicies : DEMO_ACCESS_POLICIES,
          ipRules: hasPhase7Policies && Array.isArray(parsed.ipRules) ? parsed.ipRules : DEMO_IP_RULES,
          rateLimits: hasPhase7Policies && Array.isArray(parsed.rateLimits) ? parsed.rateLimits : DEMO_RATE_LIMITS,
          securityEvents: hasPhase7Policies && Array.isArray(parsed.securityEvents) ? parsed.securityEvents : DEMO_SECURITY_EVENTS,
          apiTokens: hasPhase7Policies && Array.isArray(parsed.apiTokens) ? parsed.apiTokens : DEMO_API_TOKENS,
        };
      }
    }
  } catch {
    // fallback to clean seed
  }
  return {
    isAuthenticated: true,
    currentUser: DEMO_USERS[0],
    activeOrgId: DEMO_ORGANIZATIONS[0].id,
    organizations: DEMO_ORGANIZATIONS,
    tunnels: DEMO_TUNNELS,
    tunnelEvents: DEMO_TUNNEL_EVENTS,
    connectors: DEMO_CONNECTORS,
    connectorEvents: DEMO_CONNECTOR_EVENTS,
    domains: DEMO_DOMAINS,
    domainChallenges: DEMO_DOMAIN_CHALLENGES,
    tunnelHostnames: DEMO_TUNNEL_HOSTNAMES,
    certificates: DEMO_CERTIFICATES,
    domainEvents: DEMO_DOMAIN_EVENTS,
    dnsRecords: DEMO_DNS_RECORDS,
    users: DEMO_USERS,
    invitations: DEMO_INVITATIONS,
    accessPolicies: DEMO_ACCESS_POLICIES,
    ipRules: DEMO_IP_RULES,
    rateLimits: DEMO_RATE_LIMITS,
    securityEvents: DEMO_SECURITY_EVENTS,
    auditLogs: DEMO_AUDIT_LOGS,
    apiTokens: DEMO_API_TOKENS,
    logs: DEMO_LOGS,
    notifications: DEMO_NOTIFICATIONS,
  };
}

interface AppStateContextValue {
  apiStatus: ApiConnectionStatus;
  wsStatus: WSConnectionState;
  wsDiagnostics: WSDiagnostics;
  manualReconnectWs: () => void;
  backendVersion: string | null;
  apiError: string | null;
  isLoadingData: boolean;
  overviewAnalytics: OverviewAnalytics | null;
  connectorMonitoring: ConnectorMonitoringData | null;
  systemHealthComponents: SystemHealthComponentsData | null;
  fetchConnectorMonitoring: (params?: {
    range?: AnalyticsTimeRangePreset;
    from?: string;
    to?: string;
  }) => Promise<ConnectorMonitoringData | null>;
  fetchSystemHealth: () => Promise<SystemHealthComponentsData | null>;
  refreshBackendData: () => Promise<void>;
  isAuthenticated: boolean;
  currentUser: User;
  activeOrg: Organization;
  organizations: Organization[];
  tunnels: Tunnel[];
  allTunnels: Tunnel[];
  connectors: Connector[];
  domains: Domain[];
  domainChallenges: DomainVerificationChallenge[];
  tunnelHostnames: TunnelHostnameBinding[];
  certificates: CertificateMetadata[];
  domainEvents: DomainEvent[];
  domainProviderDiagnostics: DomainProviderDiagnostics;
  dnsRecords: DnsRecord[];
  users: User[];
  invitations: OrganizationInvitation[];
  myInvitations: OrganizationInvitation[];
  accessPolicies: AccessPolicy[];
  ipRules: IpRule[];
  rateLimits: RateLimitRule[];
  securityEvents: SecurityEvent[];
  auditLogs: AuditLog[];
  apiTokens: ApiToken[];
  activeSessions: ActiveSession[];
  securityOverview: SecurityOverviewResponse | null;
  logs: LogEntry[];
  notifications: NotificationItem[];
  toasts: ToastMessage[];
  addToast: (toast: Omit<ToastMessage, 'id'>) => void;
  dismissToast: (id: string) => void;
  loginDemo: (email: string) => void;
  registerDemo: (name: string, email: string, orgName: string) => void;
  logout: () => void;
  switchOrganization: (orgId: string) => void;
  createOrganization: (input: CreateOrganizationInput | string, region?: string) => Promise<Organization | null>;
  updateOrganization: (orgId: string, patch: UpdateOrganizationInput) => Promise<Organization | null>;
  deleteOrganization: (orgId: string, confirmName?: string) => Promise<boolean>;
  transferOwnership: (orgId: string, targetUserId: string) => Promise<boolean>;
  switchCurrentRole: (role: Role) => void;
  createTunnel: (input: CreateTunnelInput) => Promise<Tunnel | null>;
  updateTunnel: (tunnelId: string, patch: UpdateTunnelInput) => Promise<Tunnel | null>;
  startTunnel: (tunnelId: string) => Promise<Tunnel | null>;
  stopTunnel: (tunnelId: string) => Promise<Tunnel | null>;
  restartTunnel: (tunnelId: string) => Promise<Tunnel | null>;
  fetchTunnelEvents: (tunnelId: string) => Promise<TunnelEvent[]>;
  toggleTunnelEnabled: (tunnelId: string) => void;
  deleteTunnel: (tunnelId: string) => Promise<boolean>;
  addTunnelRoute: (tunnelId: string, route: Omit<TunnelRoute, 'id'>) => void;
  deleteTunnelRoute: (tunnelId: string, routeId: string) => void;
  registerConnector: (name: string, platform: ConnectorPlatform) => { connector: Connector; oneTimeToken: string };
  createConnectorEnrollment: (input: CreateConnectorEnrollmentInput) => Promise<ConnectorEnrollmentResult | null>;
  updateConnector: (connectorId: string, patch: UpdateConnectorInput) => Promise<Connector | null>;
  revokeConnector: (connectorId: string, reason?: string) => Promise<Connector | null>;
  rotateConnectorToken: (connectorId: string) => Promise<ConnectorRotateTokenResult | null>;
  deleteConnector: (connectorId: string) => Promise<boolean>;
  fetchConnectorEvents: (connectorId: string) => Promise<ConnectorEvent[]>;
  simulateConnectorHeartbeat: (connectorId: string) => Promise<Connector | null>;
  createDomain: (input: CreateDomainInput) => Promise<DomainDetail | null>;
  fetchDomainDetail: (domainId: string) => Promise<DomainDetail | null>;
  verifyDomain: (domainId: string, regenerate?: boolean) => Promise<DomainVerifyResult | null>;
  deleteDomain: (domainId: string) => Promise<boolean>;
  fetchDomainDnsRecords: (domainId: string) => Promise<DnsRecord[]>;
  createDnsRecord: (domainId: string, input: CreateDnsRecordInput) => Promise<DnsRecord | null>;
  updateDnsRecord: (domainId: string, recordId: string, patch: UpdateDnsRecordInput) => Promise<DnsRecord | null>;
  deleteDnsRecord: (domainId: string, recordId: string) => Promise<boolean>;
  assignTunnelHostname: (tunnelId: string, input: AssignTunnelHostnameInput) => Promise<TunnelHostnameBinding | null>;
  removeTunnelHostname: (tunnelId: string, hostnameId: string) => Promise<boolean>;
  requestDomainCertificate: (domainId: string, hostname?: string) => Promise<CertificateMetadata | null>;
  createAccessPolicy: (input: CreateAccessPolicyInput) => Promise<AccessPolicy | null>;
  updateAccessPolicy: (policyId: string, patch: UpdateAccessPolicyInput) => Promise<AccessPolicy | null>;
  toggleAccessPolicy: (policyId: string) => Promise<void>;
  deleteAccessPolicy: (policyId: string) => Promise<boolean>;
  fetchAccessPolicyEvents: (policyId: string) => Promise<AccessPolicyEvent[]>;
  evaluateAccessPolicy: (req: PolicyEvaluationRequest) => Promise<PolicyEvaluationResult | null>;
  createIpRule: (input: CreateIpRuleInput) => Promise<IpRule | null>;
  updateIpRule: (ruleId: string, patch: UpdateIpRuleInput) => Promise<IpRule | null>;
  deleteIpRule: (ruleId: string) => Promise<boolean>;
  createRateLimitRule: (input: CreateRateLimitRuleInput) => Promise<RateLimitRule | null>;
  updateRateLimitRule: (ruleId: string, patch: UpdateRateLimitRuleInput) => Promise<RateLimitRule | null>;
  toggleRateLimit: (ruleId: string) => Promise<void>;
  deleteRateLimitRule: (ruleId: string) => Promise<boolean>;
  inviteUser: (name: string, email: string, role: Role) => void;
  inviteMember: (email: string, role: TeamAssignableRole) => Promise<OrganizationInvitation | null>;
  resendInvitation: (invitationId: string) => Promise<OrganizationInvitation | null>;
  revokeInvitation: (invitationId: string) => Promise<boolean>;
  acceptInvitation: (token: string) => Promise<boolean>;
  rejectInvitation: (token: string) => Promise<boolean>;
  updateUserRole: (userId: string, role: Role) => void;
  removeUser: (userId: string) => void;
  createApiToken: (name: string, scopes: string[], expiresDays: number) => Promise<{ token: ApiToken; plainSecret: string; notice?: string } | null>;
  revokeApiToken: (tokenId: string) => Promise<boolean>;
  revokeSession: (sessionId: string) => Promise<boolean>;
  revokeOtherSessions: () => Promise<number>;
  refreshSecurityData: () => Promise<void>;
  markAllNotificationsRead: () => void;
  resetDemoData: () => void;
}

const AppStateContext = createContext<AppStateContextValue | null>(null);

export const AppStateProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const auth = useAuth();
  const [state, setState] = useState<PersistedState>(getInitialState);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [apiStatus, setApiStatus] = useState<ApiConnectionStatus>(
    API_CONFIG.baseUrl ? 'checking' : 'error',
  );
  const [wsStatus, setWsStatus] = useState<WSConnectionState>('disconnected');
  const [wsDiagnostics, setWsDiagnostics] = useState<WSDiagnostics>({
    state: 'disconnected',
    reconnectAttempts: 0,
  });
  const [backendVersion, setBackendVersion] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [isLoadingData, setIsLoadingData] = useState<boolean>(false);
  const [overviewAnalytics, setOverviewAnalytics] = useState<OverviewAnalytics | null>(null);
  const [connectorMonitoring, setConnectorMonitoring] = useState<ConnectorMonitoringData | null>(null);
  const [systemHealthComponents, setSystemHealthComponents] = useState<SystemHealthComponentsData | null>(null);
  const [domainProviderDiagnostics, setDomainProviderDiagnostics] =
    useState<DomainProviderDiagnostics>(DEFAULT_PROVIDER_DIAGNOSTICS);
  const [activeSessions, setActiveSessions] = useState<ActiveSession[]>(DEMO_ACTIVE_SESSIONS);
  const [securityOverview, setSecurityOverview] = useState<SecurityOverviewResponse | null>(null);
  const wsClientRef = useRef<MCQueenWSClient | null>(null);
  const activeOrgIdRef = useRef<string>(state.activeOrgId);
  activeOrgIdRef.current = state.activeOrgId;

  const isLiveBackendMode = Boolean(API_CONFIG.baseUrl) && auth.authMode === 'live';

  useEffect(() => {
    if (auth.authMode !== 'demo') return;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // ignore quota errors
    }
  }, [state, auth.authMode]);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addToast = useCallback(
    (toast: Omit<ToastMessage, 'id'>) => {
      const id = `toast_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-3), { ...toast, id }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4200);
    },
    [],
  );

  const hydrateFromBackend = useCallback(async (targetOrgId?: string) => {
    if (!API_CONFIG.baseUrl) {
      setApiStatus('error');
      setApiError('Unable to reach the MCQUEENLINK service right now. Please try again shortly.');
      setOverviewAnalytics(null);
      return;
    }

    setIsLoadingData(true);
    setApiError(null);
    try {
      const health = await healthApi.check();
      setBackendVersion(health.data.version);

      let resolvedOrgId = targetOrgId || activeOrgIdRef.current;
      let liveOrgs: Organization[] | null = null;
      try {
        const orgRes = await organizationApi.list(true);
        if (Array.isArray(orgRes.data) && orgRes.data.length > 0) {
          liveOrgs = orgRes.data;
          if (!liveOrgs.some((o) => o.id === resolvedOrgId)) {
            resolvedOrgId = liveOrgs[0].id;
          }
        }
      } catch (authErr) {
        if (authErr instanceof ApiClientError && (authErr.status === 401 || authErr.status === 403)) {
          setApiStatus('error');
          setApiError('Your session has expired or is not authenticated. Please sign in again.');
          return;
        }
        throw authErr;
      }

      const [
        tunnelsRes,
        connectorsRes,
        domainsRes,
        overviewRes,
        logsRes,
        membersRes,
        myInvitesRes,
        orgInvitesRes,
        secOverviewRes,
        secPoliciesRes,
        secIpRulesRes,
        secRateLimitsRes,
        secTokensRes,
        secSessionsRes,
        secEventsRes,
        secAuditRes,
        connectorMonRes,
        healthCompRes,
      ] = await Promise.all([
        tunnelApi.list(resolvedOrgId, { page: 1, pageSize: 100 }, true),
        connectorApi.list(resolvedOrgId, true),
        domainApi.list(resolvedOrgId, { page: 1, pageSize: 100 }, true),
        analyticsApi.getOverview(resolvedOrgId, true),
        logsApi.list(resolvedOrgId, { page: 1, pageSize: 100 }, true),
        organizationApi.listMembers(resolvedOrgId, true).catch(() => null),
        invitationApi.listMine(true).catch(() => null),
        organizationApi.listInvitations(resolvedOrgId, true).catch(() => null),
        securityApi.getOverview(resolvedOrgId, true).catch(() => null),
        securityApi.listPolicies(resolvedOrgId, true).catch(() => null),
        securityApi.listIpRules(resolvedOrgId, true).catch(() => null),
        securityApi.listRateLimits(resolvedOrgId, true).catch(() => null),
        apiTokenApi.list(resolvedOrgId, true).catch(() => null),
        sessionApi.list(true).catch(() => null),
        securityApi.listEvents(resolvedOrgId, { page: 1, pageSize: 50 }, true).catch(() => null),
        securityApi.listAuditLogs(resolvedOrgId, { page: 1, pageSize: 50 }, true).catch(() => null),
        analyticsApi.getConnectors(resolvedOrgId, { range: '24h' }, true).catch(() => null),
        healthApi.getComponents(resolvedOrgId, true).catch(() => null),
      ]);

      const dnsResponses = await Promise.all(
        domainsRes.data.map((d) => dnsApi.list(resolvedOrgId, d.id, true).catch(() => null)),
      );
      const liveDnsRecords: DnsRecord[] = [];
      for (const res of dnsResponses) {
        if (res && Array.isArray(res.data)) {
          liveDnsRecords.push(...res.data);
        }
      }

      if (domainsRes.meta?.notice) {
        setDomainProviderDiagnostics((prev) => ({
          ...prev,
          notice: domainsRes.meta.notice || prev.notice,
        }));
      }

      if (secOverviewRes?.data) {
        setSecurityOverview(secOverviewRes.data);
      }
      if (secSessionsRes?.data) {
        setActiveSessions(secSessionsRes.data);
      } else if (secOverviewRes?.data?.activeSessions) {
        setActiveSessions(secOverviewRes.data.activeSessions);
      }
      if (connectorMonRes?.data) {
        setConnectorMonitoring(connectorMonRes.data);
      }
      if (healthCompRes?.data) {
        setSystemHealthComponents(healthCompRes.data);
      }

      setOverviewAnalytics(overviewRes.data);
      setState((prev) => {
        const nextOrgs = liveOrgs && liveOrgs.length > 0 ? liveOrgs : prev.organizations;
        const activeLiveOrg = nextOrgs.find((o) => o.id === resolvedOrgId);
        const mappedMembers: User[] | null = membersRes
          ? membersRes.data.map((m) => ({
              id: m.userId || m.id,
              userId: m.userId || m.id,
              name: m.name,
              email: m.email,
              role: m.role,
              status: m.status,
              isOwner: m.isOwner,
              joinedAt: m.joinedAt,
              lastActive: m.lastActive,
              mfaEnabled: m.mfaEnabled,
              organizationId: m.organizationId,
            }))
          : null;

        const mergedInvites: OrganizationInvitation[] = (() => {
          const map = new Map<string, OrganizationInvitation>();
          const currentEmail = (prev.currentUser?.email || '').toLowerCase();
          for (const inv of prev.invitations) {
            if (
              inv.organizationId !== resolvedOrgId &&
              (inv.email || '').toLowerCase() !== currentEmail
            ) {
              map.set(inv.id, inv);
            }
          }
          if (orgInvitesRes) {
            for (const inv of orgInvitesRes.data) {
              if (inv && inv.id && inv.email) map.set(inv.id, inv);
            }
          }
          if (myInvitesRes) {
            for (const inv of myInvitesRes.data) {
              if (inv && inv.id && inv.email) map.set(inv.id, inv);
            }
          }
          return Array.from(map.values());
        })();

        return {
          ...prev,
          activeOrgId: resolvedOrgId,
          currentUser: activeLiveOrg?.role
            ? { ...prev.currentUser, role: activeLiveOrg.role, organizationId: resolvedOrgId }
            : prev.currentUser,
          organizations: nextOrgs,
          users: mappedMembers
            ? [...prev.users.filter((u) => u.organizationId !== resolvedOrgId), ...mappedMembers]
            : prev.users,
          invitations: orgInvitesRes || myInvitesRes ? mergedInvites : prev.invitations,
          tunnels: [
            ...prev.tunnels.filter((t) => t.organizationId !== resolvedOrgId),
            ...tunnelsRes.data,
          ],
          connectors: [
            ...prev.connectors.filter((c) => c.organizationId !== resolvedOrgId),
            ...connectorsRes.data,
          ],
          domains: [
            ...prev.domains.filter((d) => d.organizationId !== resolvedOrgId),
            ...domainsRes.data,
          ],
          dnsRecords: [
            ...prev.dnsRecords.filter((r) => r.organizationId !== resolvedOrgId),
            ...liveDnsRecords,
          ],
          logs: [
            ...prev.logs.filter((l) => l.organizationId !== resolvedOrgId),
            ...logsRes.data,
          ],
          accessPolicies: secPoliciesRes
            ? [...prev.accessPolicies.filter((p) => p.organizationId !== resolvedOrgId), ...secPoliciesRes.data]
            : prev.accessPolicies,
          ipRules: secIpRulesRes
            ? [...prev.ipRules.filter((r) => r.organizationId !== resolvedOrgId), ...secIpRulesRes.data]
            : prev.ipRules,
          rateLimits: secRateLimitsRes
            ? [...prev.rateLimits.filter((r) => r.organizationId !== resolvedOrgId), ...secRateLimitsRes.data]
            : prev.rateLimits,
          apiTokens: secTokensRes
            ? [...prev.apiTokens.filter((t) => t.organizationId !== resolvedOrgId), ...secTokensRes.data]
            : prev.apiTokens,
          securityEvents: secEventsRes
            ? [...prev.securityEvents.filter((e) => e.organizationId !== resolvedOrgId), ...secEventsRes.data]
            : prev.securityEvents,
          auditLogs: secAuditRes
            ? [...prev.auditLogs.filter((a) => a.organizationId !== resolvedOrgId), ...secAuditRes.data]
            : prev.auditLogs,
        };
      });
      setApiStatus('connected');
      setApiError(null);
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Unable to reach the MCQUEENLINK service right now. Please try again shortly.';
      setApiStatus('error');
      setApiError(msg);
      setOverviewAnalytics(null);
    } finally {
      setIsLoadingData(false);
    }
  }, []);

  // Sync live authenticated user & workspaces from AuthContext into console state
  // Clears seeded demo fixtures so real accounts never mix with offline fixture rows.
  useEffect(() => {
    if (auth.authMode === 'live' && auth.authUser) {
      const liveUser = auth.authUser;
      const liveOrgs = auth.authOrganizations;
      const resolvedActiveOrgId = liveUser.organizationId || liveOrgs[0]?.id || '';
      setState((prev) => ({
        ...prev,
        isAuthenticated: true,
        currentUser: {
          id: liveUser.id,
          userId: liveUser.id,
          name: liveUser.name,
          email: liveUser.email,
          role: liveUser.role || liveOrgs[0]?.role || 'Organization Admin',
          status: liveUser.status || 'Active',
          lastActive: liveUser.lastActive || 'Just now',
          mfaEnabled: Boolean(liveUser.mfaEnabled),
          organizationId: resolvedActiveOrgId,
        },
        organizations: liveOrgs,
        activeOrgId: resolvedActiveOrgId,
        tunnels: [],
        tunnelEvents: [],
        connectors: [],
        connectorEvents: [],
        domains: [],
        domainChallenges: [],
        tunnelHostnames: [],
        certificates: [],
        domainEvents: [],
        dnsRecords: [],
        users: [],
        invitations: [],
        accessPolicies: [],
        ipRules: [],
        rateLimits: [],
        securityEvents: [],
        apiTokens: [],
        auditLogs: [],
        logs: [],
      }));
      setActiveSessions([]);
      setSecurityOverview(null);
    }
  }, [auth.authMode, auth.authUser, auth.authOrganizations]);

  // Initial backend probe and re-hydration on organization change when authenticated
  useEffect(() => {
    if (!API_CONFIG.baseUrl || auth.authMode !== 'live') return;
    if (auth.isRestoringSession) return;
    if (!state.activeOrgId) return;
    void hydrateFromBackend(state.activeOrgId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.activeOrgId, auth.isRestoringSession, auth.authMode, auth.authUser?.id]);

  // Authenticated organization-scoped WebSocket connection when live Go API is active
  useEffect(() => {
    wsClientRef.current?.disconnect();
    wsClientRef.current = null;

    if (apiStatus !== 'connected' || !API_CONFIG.wsBaseUrl || !API_CONFIG.authToken) {
      setWsStatus('disconnected');
      setWsDiagnostics({
        state: 'disconnected',
        reconnectAttempts: 0,
        lastError: API_CONFIG.baseUrl
          ? 'Waiting for active authenticated session.'
          : 'Live WebSocket hub unavailable in local demo preview.',
      });
      return;
    }

    const client = new MCQueenWSClient({
      wsBaseUrl: API_CONFIG.wsBaseUrl,
      organizationId: state.activeOrgId,
      token: API_CONFIG.authToken,
      onStateChange: setWsStatus,
      onDiagnosticsChange: setWsDiagnostics,
      onEvent: (evt: WSEvent) => {
        if (evt.type === 'tunnel.status') {
          const payload = evt.payload as { action?: string; tunnel?: Tunnel; tunnelId?: string };
          if (payload.action === 'deleted' && payload.tunnelId) {
            setState((prev) => ({
              ...prev,
              tunnels: prev.tunnels.filter((t) => t.id !== payload.tunnelId),
            }));
          } else if (payload.tunnel) {
            const incoming = payload.tunnel;
            setState((prev) => {
              const exists = prev.tunnels.some((t) => t.id === incoming.id);
              return {
                ...prev,
                tunnels: exists
                  ? prev.tunnels.map((t) => (t.id === incoming.id ? incoming : t))
                  : [incoming, ...prev.tunnels],
              };
            });
          }
        } else if (evt.type === 'log.entry') {
          const entry = evt.payload as LogEntry;
          if (entry && entry.id) {
            setState((prev) => ({
              ...prev,
              logs: prev.logs.some((l) => l.id === entry.id)
                ? prev.logs
                : [entry, ...prev.logs].slice(0, 200),
            }));
          }
        } else if (evt.type === 'notification.created') {
          const n = evt.payload as Partial<NotificationItem>;
          if (n && n.title) {
            setState((prev) => ({
              ...prev,
              notifications: [
                {
                  id: n.id || `ntf_${Date.now().toString(36)}`,
                  title: n.title || 'System update',
                  message: n.message || '',
                  timestamp: n.timestamp || new Date().toISOString(),
                  read: false,
                  category: n.category || 'system',
                },
                ...prev.notifications,
              ].slice(0, 30),
            }));
          }
        } else if (evt.type === 'connector.health') {
          const patch = evt.payload as { connectorId?: string; status?: Connector['status'] };
          if (patch.connectorId && patch.status) {
            setState((prev) => ({
              ...prev,
              connectors: prev.connectors.map((c) =>
                c.id === patch.connectorId ? { ...c, status: patch.status! } : c,
              ),
            }));
          }
        } else if (evt.type === 'security.event') {
          const secPayload = evt.payload as Partial<SecurityEvent>;
          if (secPayload && secPayload.id) {
            const normalized: SecurityEvent = {
              id: secPayload.id,
              organizationId: secPayload.organizationId || state.activeOrgId,
              category: secPayload.category || 'security',
              severity: secPayload.severity || 'info',
              eventType: secPayload.eventType || 'security.event',
              sourceIp: secPayload.sourceIp || '—',
              target: secPayload.target || '—',
              outcome: secPayload.outcome || 'recorded',
              enforcementMode: secPayload.enforcementMode || 'enforced',
              message: secPayload.message || 'Security event recorded',
              timestamp: secPayload.timestamp || evt.timestamp || new Date().toISOString(),
            };
            setState((prev) => ({
              ...prev,
              securityEvents: prev.securityEvents.some((e) => e.id === normalized.id)
                ? prev.securityEvents
                : [normalized, ...prev.securityEvents].slice(0, 100),
            }));
          }
        } else if (evt.type === 'dashboard.refresh') {
          const org = activeOrgIdRef.current;
          if (org && API_CONFIG.baseUrl) {
            void analyticsApi
              .getOverview(org, true)
              .then((res) => setOverviewAnalytics(res.data))
              .catch(() => null);
            void analyticsApi
              .getConnectors(org, { range: '24h' }, true)
              .then((res) => setConnectorMonitoring(res.data))
              .catch(() => null);
            void healthApi
              .getComponents(org, true)
              .then((res) => setSystemHealthComponents(res.data))
              .catch(() => null);
          }
        }
      },
    });
    wsClientRef.current = client;
    client.connect();

    return () => {
      client.disconnect();
    };
  }, [apiStatus, state.activeOrgId]);

  const activeOrg = useMemo<Organization>(
    () =>
      state.organizations.find((o) => o.id === state.activeOrgId) ||
      state.organizations[0] || {
        id: state.activeOrgId || 'org_loading',
        name: 'Workspace',
        slug: 'workspace',
        plan: 'Free Public Platform',
        region: 'Debian Linux',
        status: 'Active',
        createdAt: '',
        memberCount: 1,
      },
    [state.organizations, state.activeOrgId],
  );

  const pushAudit = (prev: PersistedState, action: string, target: string): AuditLog[] => {
    const entry: AuditLog = {
      id: `aud_${Date.now().toString(36)}`,
      organizationId: prev.activeOrgId,
      timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
      actor: prev.currentUser.email,
      role: prev.currentUser.role,
      action,
      target,
      sourceIp: '127.0.0.1 (Demo)',
    };
    return [entry, ...prev.auditLogs];
  };

  const loginDemo = useCallback(
    (email: string) => {
      setState((prev) => {
        const found = prev.users.find((u) => u.email.toLowerCase() === email.toLowerCase());
        const user: User = found || {
          ...prev.currentUser,
          email,
          name: email.split('@')[0].replace(/[._-]/g, ' '),
        };
        return { ...prev, isAuthenticated: true, currentUser: user };
      });
      addToast({
        title: 'Signed in (Phase 1 Demo Mode)',
        description: 'Using local demo session until Phase 2 Go authentication is connected.',
        variant: 'success',
      });
    },
    [addToast],
  );

  const registerDemo = useCallback(
    (name: string, email: string, orgName: string) => {
      const orgId = `org_${Date.now().toString(36)}`;
      const newOrg: Organization = {
        id: orgId,
        name: orgName.trim(),
        slug: orgName.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        plan: 'Self-Hosted Community',
        region: 'Debian Home Server (Local)',
        status: 'Active',
        createdAt: new Date().toISOString().slice(0, 10),
        memberCount: 1,
      };
      const newUser: User = {
        id: `usr_${Date.now().toString(36)}`,
        name: name.trim(),
        email: email.trim(),
        role: 'Organization Admin',
        status: 'Active',
        lastActive: 'Active now',
        mfaEnabled: false,
        organizationId: orgId,
      };
      setState((prev) => ({
        ...prev,
        isAuthenticated: true,
        currentUser: newUser,
        activeOrgId: orgId,
        organizations: [newOrg, ...prev.organizations],
        users: [newUser, ...prev.users],
      }));
      addToast({
        title: `Organization "${orgName}" created`,
        description: 'Workspace initialized in Phase 1 demo mode.',
        variant: 'success',
      });
    },
    [addToast],
  );

  const logout = useCallback(() => {
    void auth.logout();
    setState((prev) => ({ ...prev, isAuthenticated: false }));
    setApiStatus(API_CONFIG.baseUrl ? 'checking' : 'error');
    addToast({ title: 'Signed out', description: 'Session cleared securely.', variant: 'info' });
  }, [auth, addToast]);

  const switchOrganization = useCallback(
    (orgId: string) => {
      setState((prev) => {
        const target = prev.organizations.find((o) => o.id === orgId);
        if (!target) return prev;
        const memberRecord = prev.users.find(
          (u) =>
            u.organizationId === orgId &&
            (u.userId === prev.currentUser.id ||
              u.id === prev.currentUser.id ||
              u.email.toLowerCase() === prev.currentUser.email.toLowerCase()),
        );
        return {
          ...prev,
          activeOrgId: orgId,
          currentUser: {
            ...prev.currentUser,
            organizationId: orgId,
            role: target.role || memberRecord?.role || prev.currentUser.role,
          },
        };
      });
      addToast({ title: 'Switched organization', description: 'Tenant workspace updated.', variant: 'info' });
    },
    [addToast],
  );

  const createOrganization = useCallback(
    async (inputOrName: CreateOrganizationInput | string, regionArg?: string): Promise<Organization | null> => {
      const payload: CreateOrganizationInput =
        typeof inputOrName === 'string'
          ? { name: inputOrName, region: regionArg || 'Public Relay / Debian Linux' }
          : inputOrName;

      const check = validateOrganizationInput({
        name: payload.name,
        description: payload.description,
        avatarUrl: payload.avatarUrl,
      });
      if (!check.valid) {
        const firstErr = Object.values(check.errors)[0];
        addToast({ title: 'Invalid organization details', description: firstErr, variant: 'error' });
        return null;
      }

      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await organizationApi.create({
            name: payload.name.trim(),
            description: payload.description?.trim() || '',
            avatarUrl: payload.avatarUrl?.trim() || '',
            region: payload.region?.trim() || 'Public Relay / Debian Linux',
          });
          const created = res.data;
          setState((prev) => ({
            ...prev,
            organizations: [...prev.organizations, created],
            activeOrgId: created.id,
            currentUser: {
              ...prev.currentUser,
              organizationId: created.id,
              role: created.role || 'Organization Admin',
            },
          }));
          addToast({
            title: 'Organization created',
            description: `${created.name} persisted to the control plane.`,
            variant: 'success',
          });
          return created;
        } catch (err) {
          addToast({
            title: 'Could not create organization',
            description: err instanceof Error ? err.message : 'Server rejected organization creation.',
            variant: 'error',
          });
          return null;
        }
      }

      const orgId = `org_${Date.now().toString(36)}`;
      const slugBase = payload.name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'workspace';
      const newOrg: Organization = {
        id: orgId,
        name: payload.name.trim(),
        slug: `${slugBase}-${Math.random().toString(16).slice(2, 6)}`,
        description: payload.description?.trim() || '',
        avatarUrl: payload.avatarUrl?.trim() || '',
        plan: 'Free Public Platform',
        region: payload.region?.trim() || 'Public Relay / Debian Linux',
        status: 'Active',
        isPersonal: false,
        ownerUserId: state.currentUser.userId || state.currentUser.id,
        role: 'Organization Admin',
        createdAt: new Date().toISOString().slice(0, 10),
        memberCount: 1,
      };
      const creatorMembership: User = {
        id: `${state.currentUser.id}_${orgId}`,
        userId: state.currentUser.userId || state.currentUser.id,
        name: state.currentUser.name,
        email: state.currentUser.email,
        role: 'Organization Admin',
        status: 'Active',
        isOwner: true,
        joinedAt: new Date().toISOString().slice(0, 10),
        lastActive: 'Active now',
        mfaEnabled: state.currentUser.mfaEnabled,
        organizationId: orgId,
      };
      setState((prev) => ({
        ...prev,
        organizations: [...prev.organizations, newOrg],
        users: [...prev.users, creatorMembership],
        activeOrgId: newOrg.id,
        currentUser: {
          ...prev.currentUser,
          organizationId: newOrg.id,
          role: 'Organization Admin',
        },
        auditLogs: pushAudit(prev, 'organization.created', newOrg.slug),
      }));
      addToast({ title: 'Organization created', description: `${newOrg.name} is now active.`, variant: 'success' });
      return newOrg;
    },
    [apiStatus, state.currentUser, addToast],
  );

  const updateOrganization = useCallback(
    async (orgId: string, patch: UpdateOrganizationInput): Promise<Organization | null> => {
      const target = state.organizations.find((o) => o.id === orgId);
      if (!target) return null;
      if (!isOrgAdmin(state.currentUser.role)) {
        addToast({
          title: 'Permission denied',
          description: 'Only Organization Admins can update organization settings.',
          variant: 'error',
        });
        return null;
      }

      const check = validateOrganizationInput({
        name: patch.name ?? target.name,
        description: patch.description ?? target.description,
        avatarUrl: patch.avatarUrl ?? target.avatarUrl,
      });
      if (!check.valid) {
        const firstErr = Object.values(check.errors)[0];
        addToast({ title: 'Validation error', description: firstErr, variant: 'error' });
        return null;
      }

      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await organizationApi.update(orgId, patch);
          setState((prev) => ({
            ...prev,
            organizations: prev.organizations.map((o) => (o.id === orgId ? { ...o, ...res.data } : o)),
          }));
          addToast({ title: 'Organization updated', description: 'Settings saved to Go control plane.', variant: 'success' });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Update failed',
            description: err instanceof Error ? err.message : 'Server rejected update.',
            variant: 'error',
          });
          return null;
        }
      }

      const updated: Organization = {
        ...target,
        name: patch.name !== undefined ? patch.name.trim() : target.name,
        description: patch.description !== undefined ? patch.description.trim() : target.description,
        avatarUrl: patch.avatarUrl !== undefined ? patch.avatarUrl.trim() : target.avatarUrl,
        region: patch.region !== undefined ? patch.region.trim() : target.region,
      };
      setState((prev) => ({
        ...prev,
        organizations: prev.organizations.map((o) => (o.id === orgId ? updated : o)),
        auditLogs: pushAudit(prev, 'organization.updated', updated.slug),
      }));
      addToast({ title: 'Organization settings saved', variant: 'success' });
      return updated;
    },
    [apiStatus, state.organizations, state.currentUser.role, addToast],
  );

  const deleteOrganization = useCallback(
    async (orgId: string, confirmName?: string): Promise<boolean> => {
      const target = state.organizations.find((o) => o.id === orgId);
      if (!target) return false;

      const actorId = state.currentUser.userId || state.currentUser.id;
      const perm = canDeleteOrganization(target, actorId, state.currentUser.role);
      if (!perm.allowed) {
        addToast({ title: 'Deletion blocked', description: perm.reason, variant: 'error' });
        return false;
      }
      if (confirmName !== undefined && confirmName.trim().toLowerCase() !== target.name.trim().toLowerCase()) {
        addToast({
          title: 'Confirmation mismatch',
          description: 'Type the exact organization name to confirm deletion.',
          variant: 'error',
        });
        return false;
      }

      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          await organizationApi.delete(orgId, confirmName ? { confirmName } : undefined);
        } catch (err) {
          addToast({
            title: 'Could not delete organization',
            description: err instanceof Error ? err.message : 'Server rejected deletion.',
            variant: 'error',
          });
          return false;
        }
      }

      setState((prev) => {
        const remaining = prev.organizations.filter((o) => o.id !== orgId);
        const fallbackOrg = remaining.find((o) => o.isPersonal) || remaining[0];
        return {
          ...prev,
          organizations: remaining,
          activeOrgId: fallbackOrg ? fallbackOrg.id : prev.activeOrgId,
          users: prev.users.filter((u) => u.organizationId !== orgId),
          invitations: prev.invitations.filter((i) => i.organizationId !== orgId),
          tunnels: prev.tunnels.filter((t) => t.organizationId !== orgId),
          connectors: prev.connectors.filter((c) => c.organizationId !== orgId),
          domains: prev.domains.filter((d) => d.organizationId !== orgId),
          auditLogs: pushAudit(prev, 'organization.deleted', target.slug),
        };
      });
      addToast({
        title: `Organization "${target.name}" deleted`,
        description: 'Switched back to your remaining workspace.',
        variant: 'warning',
      });
      return true;
    },
    [apiStatus, state.organizations, state.currentUser, addToast],
  );

  const transferOwnership = useCallback(
    async (orgId: string, targetUserId: string): Promise<boolean> => {
      const targetOrg = state.organizations.find((o) => o.id === orgId);
      if (!targetOrg) return false;
      const actorId = state.currentUser.userId || state.currentUser.id;
      const perm = canTransferOwnership(targetOrg, actorId, state.currentUser.role);
      if (!perm.allowed) {
        addToast({ title: 'Transfer denied', description: perm.reason, variant: 'error' });
        return false;
      }

      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await organizationApi.transferOwnership(orgId, targetUserId);
          setState((prev) => ({
            ...prev,
            organizations: prev.organizations.map((o) => (o.id === orgId ? { ...o, ...res.data } : o)),
            users: prev.users.map((u) => {
              if (u.organizationId !== orgId) return u;
              const uid = u.userId || u.id;
              if (uid === targetUserId) {
                return { ...u, isOwner: true, role: 'Organization Admin' };
              }
              return { ...u, isOwner: false };
            }),
          }));
          addToast({
            title: 'Ownership transferred',
            description: 'The new owner has been promoted to Organization Admin.',
            variant: 'success',
          });
          return true;
        } catch (err) {
          addToast({
            title: 'Ownership transfer failed',
            description: err instanceof Error ? err.message : 'Server rejected transfer.',
            variant: 'error',
          });
          return false;
        }
      }

      const targetMember = state.users.find(
        (u) => u.organizationId === orgId && (u.userId === targetUserId || u.id === targetUserId),
      );
      if (!targetMember) return false;
      const canonicalTargetId = targetMember.userId || targetMember.id;

      setState((prev) => ({
        ...prev,
        organizations: prev.organizations.map((o) =>
          o.id === orgId ? { ...o, ownerUserId: canonicalTargetId } : o,
        ),
        users: prev.users.map((u) => {
          if (u.organizationId !== orgId) return u;
          const uid = u.userId || u.id;
          if (uid === canonicalTargetId) {
            return { ...u, isOwner: true, role: 'Organization Admin' };
          }
          return { ...u, isOwner: false };
        }),
        auditLogs: pushAudit(prev, 'organization.ownership_transferred', targetMember.email),
      }));
      addToast({
        title: `Ownership transferred to ${targetMember.name}`,
        description: `${targetMember.name} is now Organization Owner and Organization Admin.`,
        variant: 'success',
      });
      return true;
    },
    [apiStatus, state.organizations, state.users, state.currentUser, addToast],
  );

  const switchCurrentRole = useCallback(
    (role: Role) => {
      setState((prev) => ({
        ...prev,
        currentUser: { ...prev.currentUser, role },
      }));
      addToast({
        title: `Previewing role: ${role}`,
        description: 'UI permission controls updated for RBAC inspection.',
        variant: 'info',
      });
    },
    [addToast],
  );

  const createTunnel = useCallback(
    async (input: CreateTunnelInput): Promise<Tunnel | null> => {
      if (!hasPermission(state.currentUser.role, 'tunnels:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot create tunnels.',
          variant: 'error',
        });
        return null;
      }
      const connector = state.connectors.find((c) => c.id === input.connectorId);
      const validated = tunnelApi.buildValidatedTunnel(
        state.activeOrgId,
        input,
        connector?.name || 'No connector assigned',
      );
      const liveMode = apiStatus === 'connected' || isLiveBackendMode;

      if (liveMode) {
        try {
          const res = await tunnelApi.create(state.activeOrgId, { ...input, id: validated.id });
          const created = res.data;
          setState((prev) => ({
            ...prev,
            tunnels: [created, ...prev.tunnels.filter((t) => t.id !== created.id)],
          }));
          addToast({
            title: `Tunnel "${created.name}" created`,
            description: `Observed state: ${created.observedState || 'Pending'} (${created.id}).`,
            variant: 'success',
          });
          return created;
        } catch (err) {
          addToast({
            title: 'Could not create tunnel',
            description: err instanceof Error ? err.message : 'Request rejected by control plane.',
            variant: 'error',
          });
          return null;
        }
      }

      const demoEvent: TunnelEvent = {
        id: `tev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        tunnelId: validated.id,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: 'tunnel.created',
        desiredState: validated.desiredState || 'running',
        observedState: validated.observedState || 'Waiting for connector',
        message: `[DEMO] Tunnel configured for ${validated.hostname} -> ${validated.localOrigin}. Observed state: ${validated.observedState}.`,
        createdAt: new Date().toISOString(),
      };
      setState((prev) => ({
        ...prev,
        tunnels: [validated, ...prev.tunnels],
        tunnelEvents: [demoEvent, ...prev.tunnelEvents],
        logs: [
          {
            id: `log_${Date.now().toString(36)}`,
            organizationId: prev.activeOrgId,
            tunnelId: validated.id,
            tunnelName: validated.name,
            timestamp: new Date().toTimeString().slice(0, 12),
            level: 'INFO',
            component: 'control-api',
            correlationId: `corr_${Math.random().toString(16).slice(2, 8)}`,
            message: `[DEMO] Tunnel ${validated.id} configured for ${validated.hostname} -> ${validated.localOrigin} (${validated.observedState})`,
          },
          ...prev.logs,
        ],
        auditLogs: pushAudit(prev, 'tunnel.created', validated.id),
      }));
      addToast({
        title: `Tunnel "${validated.name}" created (Demo)`,
        description: `Observed state: ${validated.observedState}.`,
        variant: 'success',
      });
      return validated;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.connectors, state.currentUser, addToast],
  );

  const updateTunnel = useCallback(
    async (tunnelId: string, patch: UpdateTunnelInput): Promise<Tunnel | null> => {
      if (!hasPermission(state.currentUser.role, 'tunnels:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot edit tunnel configuration.',
          variant: 'error',
        });
        return null;
      }
      const existing = state.tunnels.find((t) => t.id === tunnelId && t.organizationId === state.activeOrgId);
      if (!existing) return null;

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await tunnelApi.update(state.activeOrgId, tunnelId, patch);
          setState((prev) => ({
            ...prev,
            tunnels: prev.tunnels.map((t) => (t.id === tunnelId ? res.data : t)),
          }));
          addToast({
            title: 'Tunnel updated',
            description: 'Configuration saved to the control plane.',
            variant: 'success',
          });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Failed to update tunnel',
            description: err instanceof Error ? err.message : 'Server rejected update.',
            variant: 'error',
          });
          return null;
        }
      }

      const nextProtocol = patch.protocol ?? existing.protocol;
      const nextAddr = patch.serviceAddress ?? existing.serviceAddress ?? '127.0.0.1';
      const nextPort = patch.servicePort ?? existing.servicePort ?? 8080;
      const nextPath = patch.servicePath ?? existing.servicePath ?? '/';
      const nextOrigin =
        patch.serviceAddress !== undefined || patch.servicePort !== undefined || patch.servicePath !== undefined || patch.protocol !== undefined
          ? composeLocalOrigin(nextProtocol, nextAddr, nextPort, nextPath)
          : patch.localOrigin ?? existing.localOrigin;
      const nextConnectorId = patch.connectorId !== undefined ? patch.connectorId : existing.connectorId;
      const nextConnector = state.connectors.find((c) => c.id === nextConnectorId);
      const nextDesired =
        patch.desiredState ??
        (patch.enabled !== undefined ? (patch.enabled ? 'running' : 'stopped') : existing.desiredState || (existing.enabled ? 'running' : 'stopped'));
      const nextObserved = deriveObservedState(nextDesired, nextConnectorId);
      const nowIso = new Date().toISOString();

      const updated: Tunnel = {
        ...existing,
        name: patch.name !== undefined ? patch.name.trim() : existing.name,
        description: patch.description !== undefined ? patch.description.trim() : existing.description,
        hostname: patch.hostname !== undefined ? patch.hostname.trim().toLowerCase() : existing.hostname,
        domainId: patch.domainId !== undefined ? patch.domainId : existing.domainId,
        subdomain: patch.subdomain !== undefined ? patch.subdomain.trim().toLowerCase() : existing.subdomain,
        protocol: nextProtocol,
        serviceAddress: nextAddr,
        servicePort: nextPort,
        servicePath: nextPath,
        localOrigin: nextOrigin,
        connectorId: nextConnectorId,
        connectorName: nextConnectorId ? nextConnector?.name || existing.connectorName : 'No connector assigned',
        desiredState: nextDesired,
        observedState: nextObserved,
        enabled: nextDesired === 'running',
        status: nextDesired === 'running' ? 'Connecting' : 'Disabled',
        updatedAt: nowIso,
      };
      const evType: TunnelEvent['eventType'] =
        patch.connectorId !== undefined
          ? 'tunnel.connector_changed'
          : patch.hostname !== undefined
            ? 'tunnel.hostname_updated'
            : 'tunnel.updated';
      const demoEvent: TunnelEvent = {
        id: `tev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        tunnelId,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: evType,
        desiredState: nextDesired,
        observedState: nextObserved,
        message: `[DEMO] Configuration updated (${updated.hostname} -> ${updated.localOrigin}). Observed state: ${nextObserved}.`,
        createdAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.map((t) => (t.id === tunnelId ? updated : t)),
        tunnelEvents: [demoEvent, ...prev.tunnelEvents],
        auditLogs: pushAudit(prev, 'tunnel.updated', tunnelId),
      }));
      addToast({ title: 'Tunnel configuration saved (Demo)', variant: 'success' });
      return updated;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.tunnels, state.connectors, state.currentUser, addToast],
  );

  const runTunnelLifecycle = useCallback(
    async (tunnelId: string, action: 'start' | 'stop' | 'restart'): Promise<Tunnel | null> => {
      if (!hasPermission(state.currentUser.role, 'tunnels:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot change tunnel lifecycle state.',
          variant: 'error',
        });
        return null;
      }
      const existing = state.tunnels.find((t) => t.id === tunnelId && t.organizationId === state.activeOrgId);
      if (!existing) return null;

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res =
            action === 'start'
              ? await tunnelApi.start(state.activeOrgId, tunnelId)
              : action === 'stop'
                ? await tunnelApi.stop(state.activeOrgId, tunnelId)
                : await tunnelApi.restart(state.activeOrgId, tunnelId);
          const updated = res.data;
          setState((prev) => ({
            ...prev,
            tunnels: prev.tunnels.map((t) => (t.id === tunnelId ? updated : t)),
          }));
          addToast({
            title:
              action === 'stop'
                ? 'Tunnel stop requested'
                : action === 'restart'
                  ? 'Tunnel restart requested'
                  : 'Tunnel start requested',
            description: `Desired: ${updated.desiredState}. Observed: ${updated.observedState}.`,
            variant: 'info',
          });
          return updated;
        } catch (err) {
          addToast({
            title: `Failed to ${action} tunnel`,
            description: err instanceof Error ? err.message : 'Server rejected lifecycle request.',
            variant: 'error',
          });
          return null;
        }
      }

      const desiredState = action === 'stop' ? 'stopped' : 'running';
      const observedState = deriveObservedState(desiredState, existing.connectorId);
      const nowIso = new Date().toISOString();
      const updated: Tunnel = {
        ...existing,
        desiredState,
        observedState,
        enabled: desiredState === 'running',
        status: desiredState === 'running' ? 'Connecting' : 'Disabled',
        startedAt: action === 'start' || action === 'restart' ? nowIso : existing.startedAt,
        stoppedAt: action === 'stop' ? nowIso : existing.stoppedAt,
        restartedAt: action === 'restart' ? nowIso : existing.restartedAt,
        updatedAt: nowIso,
      };
      const eventType: TunnelEvent['eventType'] =
        action === 'stop'
          ? 'tunnel.stop_requested'
          : action === 'restart'
            ? 'tunnel.restart_requested'
            : 'tunnel.start_requested';
      const demoEvent: TunnelEvent = {
        id: `tev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        tunnelId,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType,
        desiredState,
        observedState,
        message: `[DEMO] ${action.toUpperCase()} requested. Desired state is ${desiredState}; observed connection state is ${observedState}.`,
        createdAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.map((t) => (t.id === tunnelId ? updated : t)),
        tunnelEvents: [demoEvent, ...prev.tunnelEvents],
        auditLogs: pushAudit(prev, `tunnel.${action === 'stop' ? 'stopped' : action === 'restart' ? 'restarted' : 'started'}`, tunnelId),
      }));
      addToast({
        title: `Tunnel ${action} requested (Demo)`,
        description: `Desired: ${desiredState} · Observed: ${observedState}.`,
        variant: 'info',
      });
      return updated;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.tunnels, state.currentUser, addToast],
  );

  const startTunnel = useCallback((tunnelId: string) => runTunnelLifecycle(tunnelId, 'start'), [runTunnelLifecycle]);
  const stopTunnel = useCallback((tunnelId: string) => runTunnelLifecycle(tunnelId, 'stop'), [runTunnelLifecycle]);
  const restartTunnel = useCallback((tunnelId: string) => runTunnelLifecycle(tunnelId, 'restart'), [runTunnelLifecycle]);

  const fetchTunnelEvents = useCallback(
    async (tunnelId: string): Promise<TunnelEvent[]> => {
      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        const res = await tunnelApi.listEvents(state.activeOrgId, tunnelId, { page: 1, pageSize: 50 }, true);
        return res.data;
      }
      return state.tunnelEvents.filter(
        (ev) => ev.organizationId === state.activeOrgId && ev.tunnelId === tunnelId,
      );
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.tunnelEvents],
  );

  const toggleTunnelEnabled = useCallback(
    (tunnelId: string) => {
      const target = state.tunnels.find((t) => t.id === tunnelId);
      if (!target) return;
      const isRunning = (target.desiredState || (target.enabled ? 'running' : 'stopped')) === 'running';
      void runTunnelLifecycle(tunnelId, isRunning ? 'stop' : 'start');
    },
    [state.tunnels, runTunnelLifecycle],
  );

  const deleteTunnel = useCallback(
    async (tunnelId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'tunnels:delete')) {
        addToast({
          title: 'Permission denied',
          description: 'Only Organization Admins can delete tunnels.',
          variant: 'error',
        });
        return false;
      }
      const liveMode = apiStatus === 'connected' || isLiveBackendMode;

      if (liveMode) {
        try {
          await tunnelApi.delete(state.activeOrgId, tunnelId);
          setState((prev) => ({
            ...prev,
            tunnels: prev.tunnels.filter((t) => t.id !== tunnelId),
            tunnelEvents: prev.tunnelEvents.filter((ev) => ev.tunnelId !== tunnelId),
          }));
          addToast({
            title: 'Tunnel deleted',
            description: `Removed ${tunnelId} from the control plane.`,
            variant: 'warning',
          });
          return true;
        } catch (err) {
          addToast({
            title: 'Failed to delete tunnel',
            description: err instanceof Error ? err.message : 'Server rejected deletion.',
            variant: 'error',
          });
          return false;
        }
      }

      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.filter((t) => t.id !== tunnelId),
        tunnelEvents: prev.tunnelEvents.filter((ev) => ev.tunnelId !== tunnelId),
        auditLogs: pushAudit(prev, 'tunnel.deleted', tunnelId),
      }));
      addToast({ title: 'Tunnel deleted', description: `Removed ${tunnelId} from demo fixtures.`, variant: 'warning' });
      return true;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast],
  );

  const addTunnelRoute = useCallback(
    (tunnelId: string, route: Omit<TunnelRoute, 'id'>) => {
      const newRoute: TunnelRoute = {
        ...route,
        id: `rt_${Math.random().toString(16).slice(2, 8)}`,
      };
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.map((t) =>
          t.id === tunnelId ? { ...t, routes: [...t.routes, newRoute] } : t,
        ),
        auditLogs: pushAudit(prev, 'tunnel.route.added', `${tunnelId}:${route.pathPrefix}`),
      }));
      addToast({ title: 'Route added', description: `${route.hostname}${route.pathPrefix}`, variant: 'success' });
    },
    [addToast],
  );

  const deleteTunnelRoute = useCallback(
    (tunnelId: string, routeId: string) => {
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.map((t) =>
          t.id === tunnelId ? { ...t, routes: t.routes.filter((r) => r.id !== routeId) } : t,
        ),
      }));
      addToast({ title: 'Route removed', variant: 'info' });
    },
    [addToast],
  );

  const registerConnector = useCallback(
    (name: string, platform: ConnectorPlatform) => {
      const hex = Math.random().toString(16).slice(2, 10);
      const { os, platform: normPlatform } = normalizeConnectorOSAndPlatform(undefined, platform);
      const nowIso = new Date().toISOString();
      const oneTimeToken = `mql_enr_${hex}${Math.random().toString(16).slice(2, 18)}`;
      const connector: Connector = {
        id: `agt_${hex}`,
        organizationId: state.activeOrgId,
        name: name.trim(),
        description: '',
        os,
        platform: normPlatform,
        version: 'Pending enrollment',
        transport: 'QUIC / TLS 1.3',
        status: 'Pending',
        ipAddress: 'Awaiting enrollment',
        hostname: '',
        publicKeyId: `ed25519:${hex.slice(0, 4)}...${hex.slice(4)}`,
        tokenPrefix: oneTimeToken.slice(0, 14),
        assignedTunnels: 0,
        lastSeen: 'Never connected',
        heartbeatTimeoutSec: 90,
        registeredAt: nowIso,
        credentialIssuedAt: nowIso,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        connectors: [connector, ...prev.connectors],
        auditLogs: pushAudit(prev, 'connector.registered', connector.id),
      }));
      addToast({ title: 'Connector registered (Pending)', description: 'Copy the one-time enrollment token before closing.', variant: 'success' });
      return { connector, oneTimeToken };
    },
    [state.activeOrgId, addToast],
  );

  const createConnectorEnrollment = useCallback(
    async (input: CreateConnectorEnrollmentInput): Promise<ConnectorEnrollmentResult | null> => {
      if (!hasPermission(state.currentUser.role, 'connectors:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot register connectors.',
          variant: 'error',
        });
        return null;
      }
      const nameErr = validateConnectorName(input.name);
      if (nameErr) {
        addToast({ title: 'Invalid connector name', description: nameErr, variant: 'error' });
        return null;
      }
      const descErr = validateConnectorDescription(input.description || '');
      if (descErr) {
        addToast({ title: 'Invalid description', description: descErr, variant: 'error' });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await connectorApi.createEnrollment(state.activeOrgId, input);
          const result = res.data;
          setState((prev) => ({
            ...prev,
            connectors: [result.connector, ...prev.connectors.filter((c) => c.id !== result.connector.id)],
          }));
          addToast({
            title: `Connector "${result.connector.name}" registered`,
            description: 'Status is Pending until the agent completes enrollment and sends a verified heartbeat.',
            variant: 'success',
          });
          return result;
        } catch (err) {
          addToast({
            title: 'Could not register connector',
            description: err instanceof Error ? err.message : 'Request rejected by control plane.',
            variant: 'error',
          });
          return null;
        }
      }

      const duplicate = state.connectors.some(
        (c) =>
          c.organizationId === state.activeOrgId &&
          c.name.trim().toLowerCase() === input.name.trim().toLowerCase(),
      );
      if (duplicate) {
        addToast({
          title: 'Duplicate connector name',
          description: `A connector named "${input.name.trim()}" already exists in this organization.`,
          variant: 'error',
        });
        return null;
      }

      const hex = Math.random().toString(16).slice(2, 10);
      const tail = `${Math.random().toString(16).slice(2, 14)}${Math.random().toString(16).slice(2, 14)}`;
      const enrollmentToken = `mql_enr_${hex}${tail}`;
      const tokenPrefix = enrollmentToken.slice(0, 14);
      const { os, platform } = normalizeConnectorOSAndPlatform(input.os, input.platform);
      const now = new Date();
      const nowIso = now.toISOString();
      const expiresIso = new Date(now.getTime() + 15 * 60_000).toISOString();

      const connector: Connector = {
        id: `agt_${hex}`,
        organizationId: state.activeOrgId,
        name: input.name.trim(),
        description: (input.description || '').trim(),
        os,
        platform,
        version: 'Pending enrollment',
        transport: 'QUIC / TLS 1.3',
        status: 'Pending',
        ipAddress: 'Awaiting enrollment',
        hostname: '',
        publicKeyId: `ed25519:${hex}`,
        tokenPrefix,
        assignedTunnels: 0,
        lastSeen: 'Never connected',
        heartbeatTimeoutSec: 90,
        registeredAt: nowIso,
        credentialIssuedAt: nowIso,
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      const demoEvent: ConnectorEvent = {
        id: `cev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        connectorId: connector.id,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: 'connector.enrollment_created',
        status: 'Pending',
        message: `[DEMO] Connector registered for ${os} (${platform}); single-use enrollment token issued (prefix ${tokenPrefix}).`,
        createdAt: nowIso,
      };

      setState((prev) => ({
        ...prev,
        connectors: [connector, ...prev.connectors],
        connectorEvents: [demoEvent, ...prev.connectorEvents],
        auditLogs: pushAudit(prev, 'connector.enrollment_created', connector.id),
      }));

      addToast({
        title: `Connector "${connector.name}" created (Pending)`,
        description: 'Copy the single-use enrollment token before closing the wizard.',
        variant: 'success',
      });

      return {
        connector,
        enrollmentId: `enr_${hex}`,
        enrollmentToken,
        tokenPrefix,
        expiresAt: expiresIso,
        installExamples: buildReferenceInstallExamples(connector.name, os, enrollmentToken),
        message:
          'Single-use enrollment token generated. This token is shown only once and is stored as a SHA-256 hash.',
      };
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.connectors, state.currentUser, addToast],
  );

  const updateConnector = useCallback(
    async (connectorId: string, patch: UpdateConnectorInput): Promise<Connector | null> => {
      if (!hasPermission(state.currentUser.role, 'connectors:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot modify connector settings.',
          variant: 'error',
        });
        return null;
      }
      const existing = state.connectors.find(
        (c) => c.id === connectorId && c.organizationId === state.activeOrgId,
      );
      if (!existing) return null;

      if (patch.name !== undefined) {
        const nameErr = validateConnectorName(patch.name);
        if (nameErr) {
          addToast({ title: 'Invalid connector name', description: nameErr, variant: 'error' });
          return null;
        }
      }
      if (patch.description !== undefined) {
        const descErr = validateConnectorDescription(patch.description);
        if (descErr) {
          addToast({ title: 'Invalid description', description: descErr, variant: 'error' });
          return null;
        }
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await connectorApi.update(state.activeOrgId, connectorId, patch);
          const updated = res.data;
          setState((prev) => ({
            ...prev,
            connectors: prev.connectors.map((c) => (c.id === connectorId ? updated : c)),
            tunnels: prev.tunnels.map((t) =>
              t.connectorId === connectorId ? { ...t, connectorName: updated.name } : t,
            ),
          }));
          addToast({
            title: 'Connector updated',
            description: 'Configuration saved to the control plane.',
            variant: 'success',
          });
          return updated;
        } catch (err) {
          addToast({
            title: 'Failed to update connector',
            description: err instanceof Error ? err.message : 'Server rejected update.',
            variant: 'error',
          });
          return null;
        }
      }

      const nextName = patch.name !== undefined ? patch.name.trim() : existing.name;
      const duplicate = state.connectors.some(
        (c) =>
          c.organizationId === state.activeOrgId &&
          c.id !== connectorId &&
          c.name.trim().toLowerCase() === nextName.toLowerCase(),
      );
      if (duplicate) {
        addToast({
          title: 'Duplicate connector name',
          description: `Another connector named "${nextName}" already exists in this organization.`,
          variant: 'error',
        });
        return null;
      }

      const nowIso = new Date().toISOString();
      const updated: Connector = {
        ...existing,
        name: nextName,
        description: patch.description !== undefined ? patch.description.trim() : existing.description,
        updatedAt: nowIso,
      };
      const demoEvent: ConnectorEvent = {
        id: `cev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        connectorId,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: 'connector.updated',
        status: updated.status,
        message: `[DEMO] Connector metadata updated (${updated.name}).`,
        createdAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        connectors: prev.connectors.map((c) => (c.id === connectorId ? updated : c)),
        tunnels: prev.tunnels.map((t) =>
          t.connectorId === connectorId ? { ...t, connectorName: updated.name } : t,
        ),
        connectorEvents: [demoEvent, ...prev.connectorEvents],
        auditLogs: pushAudit(prev, 'connector.updated', connectorId),
      }));
      addToast({ title: 'Connector updated (Demo)', variant: 'success' });
      return updated;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.connectors, state.currentUser, addToast],
  );

  const revokeConnector = useCallback(
    async (connectorId: string, reason?: string): Promise<Connector | null> => {
      if (!hasPermission(state.currentUser.role, 'connectors:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot revoke connectors.',
          variant: 'error',
        });
        return null;
      }
      const existing = state.connectors.find(
        (c) => c.id === connectorId && c.organizationId === state.activeOrgId,
      );
      if (!existing) return null;

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await connectorApi.revoke(state.activeOrgId, connectorId, reason);
          const revoked = res.data;
          setState((prev) => ({
            ...prev,
            connectors: prev.connectors.map((c) => (c.id === connectorId ? revoked : c)),
          }));
          addToast({
            title: `Connector "${revoked.name}" revoked`,
            description: 'Credentials invalidated. Future agent enrollment and heartbeats are blocked.',
            variant: 'warning',
          });
          return revoked;
        } catch (err) {
          addToast({
            title: 'Could not revoke connector',
            description: err instanceof Error ? err.message : 'Server rejected revocation.',
            variant: 'error',
          });
          return null;
        }
      }

      const nowIso = new Date().toISOString();
      const cleanReason = (reason || '').trim() || 'Revoked by administrator';
      const revoked: Connector = {
        ...existing,
        status: 'Revoked',
        lastSeen: 'Credential revoked',
        revokedAt: nowIso,
        revokedReason: cleanReason,
        updatedAt: nowIso,
      };
      const demoEvent: ConnectorEvent = {
        id: `cev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        connectorId,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: 'connector.revoked',
        status: 'Revoked',
        message: `[DEMO] Connector credentials revoked: ${cleanReason}`,
        createdAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        connectors: prev.connectors.map((c) => (c.id === connectorId ? revoked : c)),
        connectorEvents: [demoEvent, ...prev.connectorEvents],
        auditLogs: pushAudit(prev, 'connector.revoked', connectorId),
      }));
      addToast({
        title: `Connector "${revoked.name}" revoked`,
        description: 'Credentials invalidated immediately.',
        variant: 'warning',
      });
      return revoked;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.connectors, state.currentUser, addToast],
  );

  const rotateConnectorToken = useCallback(
    async (connectorId: string): Promise<ConnectorRotateTokenResult | null> => {
      if (!hasPermission(state.currentUser.role, 'connectors:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot rotate connector credentials.',
          variant: 'error',
        });
        return null;
      }
      const existing = state.connectors.find(
        (c) => c.id === connectorId && c.organizationId === state.activeOrgId,
      );
      if (!existing) return null;
      if (existing.status === 'Revoked' || existing.revokedAt) {
        addToast({
          title: 'Connector revoked',
          description: 'Revoked connectors cannot rotate tokens. Register a new connector instead.',
          variant: 'error',
        });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await connectorApi.rotateToken(state.activeOrgId, connectorId);
          const rotated = res.data;
          setState((prev) => ({
            ...prev,
            connectors: prev.connectors.map((c) => (c.id === connectorId ? rotated.connector : c)),
          }));
          addToast({
            title: 'Agent credential rotated',
            description: 'Previous agent token invalidated. Copy the new one-time token now.',
            variant: 'success',
          });
          return rotated;
        } catch (err) {
          addToast({
            title: 'Could not rotate token',
            description: err instanceof Error ? err.message : 'Server rejected token rotation.',
            variant: 'error',
          });
          return null;
        }
      }

      const hex = Math.random().toString(16).slice(2, 10);
      const tail = `${Math.random().toString(16).slice(2, 14)}${Math.random().toString(16).slice(2, 14)}`;
      const agentToken = `mql_agt_${hex}${tail}`;
      const tokenPrefix = agentToken.slice(0, 14);
      const nowIso = new Date().toISOString();

      const updated: Connector = {
        ...existing,
        tokenPrefix,
        credentialRotatedAt: nowIso,
        updatedAt: nowIso,
      };
      const demoEvent: ConnectorEvent = {
        id: `cev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        connectorId,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: 'connector.token_rotated',
        status: updated.status,
        message: `[DEMO] Agent credential rotated; previous token hash invalidated (new prefix ${tokenPrefix}).`,
        createdAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        connectors: prev.connectors.map((c) => (c.id === connectorId ? updated : c)),
        connectorEvents: [demoEvent, ...prev.connectorEvents],
        auditLogs: pushAudit(prev, 'connector.token_rotated', connectorId),
      }));
      addToast({
        title: 'Agent credential rotated (Demo)',
        description: 'Copy the new one-time agent token before closing.',
        variant: 'success',
      });
      return {
        connector: updated,
        agentToken,
        tokenPrefix,
        rotatedAt: nowIso,
        message:
          'New agent token issued and previous token invalidated. This secret is shown only once.',
      };
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.connectors, state.currentUser, addToast],
  );

  const deleteConnector = useCallback(
    async (connectorId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'connectors:delete')) {
        addToast({
          title: 'Permission denied',
          description: 'Only Organization Admins can delete connectors.',
          variant: 'error',
        });
        return false;
      }
      const existing = state.connectors.find(
        (c) => c.id === connectorId && c.organizationId === state.activeOrgId,
      );
      if (!existing) return false;

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          await connectorApi.delete(state.activeOrgId, connectorId);
          setState((prev) => ({
            ...prev,
            connectors: prev.connectors.filter((c) => c.id !== connectorId),
            connectorEvents: prev.connectorEvents.filter((ev) => ev.connectorId !== connectorId),
            tunnels: prev.tunnels.map((t) =>
              t.connectorId === connectorId
                ? {
                    ...t,
                    connectorId: '',
                    connectorName: 'No connector assigned',
                    observedState: deriveObservedState(t.desiredState || 'running', ''),
                  }
                : t,
            ),
          }));
          addToast({
            title: `Connector "${existing.name}" deleted`,
            description: 'Associated tunnels were safely unbound.',
            variant: 'warning',
          });
          return true;
        } catch (err) {
          addToast({
            title: 'Could not delete connector',
            description: err instanceof Error ? err.message : 'Server rejected deletion.',
            variant: 'error',
          });
          return false;
        }
      }

      setState((prev) => ({
        ...prev,
        connectors: prev.connectors.filter((c) => c.id !== connectorId),
        connectorEvents: prev.connectorEvents.filter((ev) => ev.connectorId !== connectorId),
        tunnels: prev.tunnels.map((t) =>
          t.connectorId === connectorId
            ? {
                ...t,
                connectorId: '',
                connectorName: 'No connector assigned',
                observedState: deriveObservedState(t.desiredState || 'running', ''),
              }
            : t,
        ),
        auditLogs: pushAudit(prev, 'connector.deleted', connectorId),
      }));
      addToast({
        title: `Connector "${existing.name}" removed`,
        description: 'Associated tunnels were safely unbound.',
        variant: 'warning',
      });
      return true;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.connectors, state.currentUser.role, addToast],
  );

  const fetchConnectorEvents = useCallback(
    async (connectorId: string): Promise<ConnectorEvent[]> => {
      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        const res = await connectorApi.listEvents(state.activeOrgId, connectorId, { page: 1, pageSize: 50 }, true);
        return res.data;
      }
      return state.connectorEvents.filter(
        (ev) => ev.organizationId === state.activeOrgId && ev.connectorId === connectorId,
      );
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.connectorEvents],
  );

  const simulateConnectorHeartbeat = useCallback(
    async (connectorId: string): Promise<Connector | null> => {
      const existing = state.connectors.find(
        (c) => c.id === connectorId && c.organizationId === state.activeOrgId,
      );
      if (!existing) return null;
      if (existing.status === 'Revoked' || existing.revokedAt) {
        addToast({
          title: 'Heartbeat rejected',
          description: 'Revoked connectors cannot authenticate or send heartbeats.',
          variant: 'error',
        });
        return null;
      }

      const nowIso = new Date().toISOString();
      const updated: Connector = {
        ...existing,
        status: 'Online',
        version:
          existing.version && existing.version !== 'Pending enrollment'
            ? existing.version
            : '0.5.0-mcqueen-agent',
        ipAddress:
          existing.ipAddress && existing.ipAddress !== 'Awaiting enrollment'
            ? existing.ipAddress
            : '192.168.10.55',
        hostname: existing.hostname || `${existing.name.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}.local`,
        lastSeen: nowIso,
        lastHeartbeatAt: nowIso,
        updatedAt: nowIso,
      };
      const demoEvent: ConnectorEvent = {
        id: `cev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        connectorId,
        actorId: connectorId,
        actorEmail: 'agent-heartbeat-simulator',
        actorRole: 'Agent',
        eventType: 'connector.heartbeat',
        status: 'Online',
        message: `[DEMO PREVIEW] Verified agent heartbeat recorded (${updated.version}, ${updated.hostname}). Status transitioned to Online.`,
        createdAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        connectors: prev.connectors.map((c) => (c.id === connectorId ? updated : c)),
        connectorEvents: [demoEvent, ...prev.connectorEvents],
      }));
      addToast({
        title: 'Simulated agent heartbeat recorded',
        description: `${updated.name} transitioned to Online with a fresh heartbeat timestamp.`,
        variant: 'info',
      });
      return updated;
    },
    [state.activeOrgId, state.connectors, addToast],
  );

  const createDomain = useCallback(
    async (input: CreateDomainInput): Promise<DomainDetail | null> => {
      if (!hasPermission(state.currentUser.role, 'dns:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot register domains.',
          variant: 'error',
        });
        return null;
      }
      const check = validateDomainInput(input.domainName);
      if (!check.valid) {
        addToast({ title: 'Invalid domain', description: check.error, variant: 'error' });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await domainApi.create(state.activeOrgId, {
            domainName: check.normalized,
            dnsProvider: input.dnsProvider?.trim() || 'Manual Customer DNS',
          });
          const detail = res.data;
          setDomainProviderDiagnostics(detail.providerDiagnostics);
          setState((prev) => ({
            ...prev,
            domains: [detail.domain, ...prev.domains.filter((d) => d.id !== detail.domain.id)],
            domainChallenges: detail.activeChallenge
              ? [
                  detail.activeChallenge,
                  ...prev.domainChallenges.filter((c) => c.domainId !== detail.domain.id),
                ]
              : prev.domainChallenges,
            certificates: [
              ...detail.certificates,
              ...prev.certificates.filter((c) => c.domainId !== detail.domain.id),
            ],
            domainEvents: [
              ...detail.events,
              ...prev.domainEvents.filter((e) => e.domainId !== detail.domain.id),
            ],
          }));
          addToast({
            title: `Domain "${detail.domain.domainName}" registered`,
            description: 'Publish the TXT verification record, then run ownership verification.',
            variant: 'success',
          });
          return detail;
        } catch (err) {
          addToast({
            title: 'Could not register domain',
            description: err instanceof Error ? err.message : 'Server rejected domain registration.',
            variant: 'error',
          });
          return null;
        }
      }

      const duplicate = state.domains.some(
        (d) =>
          d.organizationId === state.activeOrgId &&
          d.domainName.toLowerCase() === check.normalized,
      );
      if (duplicate) {
        addToast({
          title: 'Domain already registered',
          description: `${check.normalized} already exists in ${activeOrg.name}.`,
          variant: 'error',
        });
        return null;
      }

      const nowIso = new Date().toISOString();
      const domainId = `dom_${Date.now().toString(36)}`;
      const randomHex = `${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}`.slice(0, 32);
      const challengeVal = `mcqueenlink-verify=${randomHex}`;

      const domain: Domain = {
        id: domainId,
        organizationId: state.activeOrgId,
        domainName: check.normalized,
        status: 'Pending Verification',
        verificationToken: challengeVal,
        certificateStatus: 'Not Configured',
        certificateExpiry: 'Not issued',
        routedTunnels: 0,
        createdAt: nowIso.slice(0, 10),
        dnsProvider: input.dnsProvider?.trim() || 'Manual Customer DNS',
        providerMode: 'manual',
        dnsConfigured: false,
        dnsStatusDetail: `Add _mcqueenlink-verification.${check.normalized} TXT record and run ownership verification.`,
      };
      const challenge: DomainVerificationChallenge = {
        id: `dch_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        domainId,
        recordName: `_mcqueenlink-verification.${check.normalized}`,
        recordType: 'TXT',
        challengeValue: challengeVal,
        expiresAt: new Date(Date.now() + 24 * 3600_000).toISOString(),
        attemptCount: 0,
        maxAttempts: 25,
        createdAt: nowIso,
      };
      const cert: CertificateMetadata = {
        id: `cert_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        domainId,
        hostname: check.normalized,
        status: 'Not Configured',
        provider: 'ACME Unconfigured',
        issuer: 'Not configured',
        subjectCommonName: check.normalized,
        sanDomains: [check.normalized],
        renewalStatus: 'ACME Provider Configuration Required',
        lastError: 'Server ACME_DIRECTORY_URL and ACME_CONTACT_EMAIL are not configured.',
        createdAt: nowIso,
        updatedAt: nowIso,
        privateKeyStored: false,
      };
      const ev: DomainEvent = {
        id: `dev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        domainId,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: 'domain.created',
        status: 'Pending Verification',
        message: `[DEMO] Domain ${check.normalized} registered. TXT verification challenge generated.`,
        createdAt: nowIso,
      };

      setState((prev) => ({
        ...prev,
        domains: [domain, ...prev.domains],
        domainChallenges: [challenge, ...prev.domainChallenges],
        certificates: [cert, ...prev.certificates],
        domainEvents: [ev, ...prev.domainEvents],
        auditLogs: pushAudit(prev, 'domain.added', domain.domainName),
      }));
      addToast({
        title: `Domain "${domain.domainName}" registered (Demo)`,
        description: 'TXT challenge generated. Connect the Go backend for live DNS lookup checks.',
        variant: 'success',
      });
      return {
        domain,
        activeChallenge: challenge,
        dnsRecords: [],
        hostnames: [],
        certificates: [cert],
        events: [ev],
        providerDiagnostics: domainProviderDiagnostics,
      };
    },
    [
      apiStatus,
      isLiveBackendMode,
      state.currentUser,
      state.activeOrgId,
      state.domains,
      activeOrg.name,
      domainProviderDiagnostics,
      addToast,
    ],
  );

  const fetchDomainDetail = useCallback(
    async (domainId: string): Promise<DomainDetail | null> => {
      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await domainApi.get(state.activeOrgId, domainId);
          const detail = res.data;
          setDomainProviderDiagnostics(detail.providerDiagnostics);
          setState((prev) => ({
            ...prev,
            domains: prev.domains.some((d) => d.id === domainId)
              ? prev.domains.map((d) => (d.id === domainId ? detail.domain : d))
              : [detail.domain, ...prev.domains],
            domainChallenges: detail.activeChallenge
              ? [
                  detail.activeChallenge,
                  ...prev.domainChallenges.filter((c) => c.domainId !== domainId),
                ]
              : prev.domainChallenges,
            dnsRecords: [
              ...prev.dnsRecords.filter((r) => r.domainId !== domainId),
              ...detail.dnsRecords,
            ],
            tunnelHostnames: [
              ...prev.tunnelHostnames.filter((h) => h.domainId !== domainId),
              ...detail.hostnames,
            ],
            certificates: [
              ...prev.certificates.filter((c) => c.domainId !== domainId),
              ...detail.certificates,
            ],
            domainEvents: [
              ...prev.domainEvents.filter((e) => e.domainId !== domainId),
              ...detail.events,
            ],
          }));
          return detail;
        } catch (err) {
          addToast({
            title: 'Could not load domain details',
            description: err instanceof Error ? err.message : 'Server rejected domain detail request.',
            variant: 'error',
          });
          return null;
        }
      }

      const dom = state.domains.find(
        (d) => d.id === domainId && d.organizationId === state.activeOrgId,
      );
      if (!dom) return null;
      return {
        domain: dom,
        activeChallenge:
          state.domainChallenges.find((c) => c.domainId === domainId && !c.revokedAt) || null,
        dnsRecords: state.dnsRecords.filter((r) => r.domainId === domainId),
        hostnames: state.tunnelHostnames.filter((h) => h.domainId === domainId),
        certificates: state.certificates.filter((c) => c.domainId === domainId),
        events: state.domainEvents.filter((e) => e.domainId === domainId),
        providerDiagnostics: domainProviderDiagnostics,
      };
    },
    [
      apiStatus,
      isLiveBackendMode,
      state.activeOrgId,
      state.domains,
      state.domainChallenges,
      state.dnsRecords,
      state.tunnelHostnames,
      state.certificates,
      state.domainEvents,
      domainProviderDiagnostics,
      addToast,
    ],
  );

  const verifyDomain = useCallback(
    async (domainId: string, regenerate = false): Promise<DomainVerifyResult | null> => {
      if (!hasPermission(state.currentUser.role, 'dns:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot verify domain ownership.',
          variant: 'error',
        });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await domainApi.verify(state.activeOrgId, domainId, regenerate);
          const result = res.data;
          setState((prev) => ({
            ...prev,
            domains: prev.domains.map((d) => (d.id === domainId ? result.domain : d)),
            domainChallenges: result.challenge
              ? [
                  result.challenge,
                  ...prev.domainChallenges.filter((c) => c.domainId !== domainId),
                ]
              : prev.domainChallenges,
          }));
          addToast({
            title: regenerate
              ? 'Verification token rotated'
              : result.verified
                ? `Domain "${result.domain.domainName}" verified`
                : 'Ownership TXT record not found yet',
            description: result.message,
            variant: regenerate ? 'info' : result.verified ? 'success' : 'warning',
          });
          return result;
        } catch (err) {
          addToast({
            title: 'Verification check failed',
            description: err instanceof Error ? err.message : 'Server rejected verification.',
            variant: 'error',
          });
          return null;
        }
      }

      const target = state.domains.find(
        (d) => d.id === domainId && d.organizationId === state.activeOrgId,
      );
      if (!target) return null;

      const nowIso = new Date().toISOString();
      const existingChallenge = state.domainChallenges.find(
        (c) => c.domainId === domainId && !c.revokedAt,
      );

      if (regenerate) {
        const randomHex = `${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}`.slice(0, 32);
        const challengeValue = `mcqueenlink-verify=${randomHex}`;
        const rotatedChallenge: DomainVerificationChallenge = {
          id: `dch_${Date.now().toString(36)}`,
          organizationId: state.activeOrgId,
          domainId,
          recordName: `_mcqueenlink-verification.${target.domainName}`,
          recordType: 'TXT',
          challengeValue,
          expiresAt: new Date(Date.now() + 24 * 3600_000).toISOString(),
          attemptCount: 0,
          maxAttempts: 25,
          createdAt: nowIso,
        };
        const updatedDom: Domain = {
          ...target,
          status: 'Pending Verification',
          verificationToken: challengeValue,
          verifiedAt: undefined,
          lastCheckedAt: nowIso,
          dnsStatusDetail: 'Verification token rotated in demo mode.',
        };
        const ev: DomainEvent = {
          id: `dev_${Date.now().toString(36)}`,
          organizationId: state.activeOrgId,
          domainId,
          actorId: state.currentUser.userId || state.currentUser.id,
          actorEmail: state.currentUser.email,
          actorRole: state.currentUser.role,
          eventType: 'domain.challenge_rotated',
          status: 'Pending Verification',
          message: '[DEMO] Verification TXT token rotated.',
          createdAt: nowIso,
        };
        setState((prev) => ({
          ...prev,
          domains: prev.domains.map((d) => (d.id === domainId ? updatedDom : d)),
          domainChallenges: [
            rotatedChallenge,
            ...prev.domainChallenges.filter((c) => c.domainId !== domainId),
          ],
          domainEvents: [ev, ...prev.domainEvents],
        }));
        addToast({
          title: 'Verification token rotated (Demo)',
          description: 'Publish the new TXT token before checking ownership.',
          variant: 'info',
        });
        return {
          domain: updatedDom,
          challenge: rotatedChallenge,
          verified: false,
          recordsObserved: [],
          message: '[DEMO] New TXT challenge token generated.',
          checkedAt: nowIso,
        };
      }

      const verifiedDomain: Domain = {
        ...target,
        status: 'Verified',
        verifiedAt: target.verifiedAt || nowIso,
        lastCheckedAt: nowIso,
        ownershipLockedAt: target.ownershipLockedAt || nowIso,
        lastVerificationError: undefined,
        dnsStatusDetail:
          '[DEMO PREVIEW] Marked Verified in local demo mode. Connect Go backend for real DNS TXT lookups.',
      };
      const updatedChallenge: DomainVerificationChallenge | undefined = existingChallenge
        ? {
            ...existingChallenge,
            attemptCount: existingChallenge.attemptCount + 1,
            lastAttemptAt: nowIso,
            verifiedAt: nowIso,
            lastError: undefined,
          }
        : undefined;
      const ev: DomainEvent = {
        id: `dev_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        domainId,
        actorId: state.currentUser.userId || state.currentUser.id,
        actorEmail: state.currentUser.email,
        actorRole: state.currentUser.role,
        eventType: 'domain.verified',
        status: 'Verified',
        message: `[DEMO] Ownership marked Verified in offline demo preview for _mcqueenlink-verification.${target.domainName}.`,
        createdAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        domains: prev.domains.map((d) => (d.id === domainId ? verifiedDomain : d)),
        domainChallenges: updatedChallenge
          ? prev.domainChallenges.map((c) => (c.id === updatedChallenge.id ? updatedChallenge : c))
          : prev.domainChallenges,
        domainEvents: [ev, ...prev.domainEvents],
        auditLogs: pushAudit(prev, 'domain.verified', target.domainName),
      }));
      addToast({
        title: `Domain "${target.domainName}" verified (Demo)`,
        description: 'Offline demo preview updated. Real DNS TXT lookups run against the Go backend.',
        variant: 'success',
      });
      return {
        domain: verifiedDomain,
        challenge: updatedChallenge || null,
        verified: true,
        recordsObserved: [target.verificationToken],
        message: '[DEMO PREVIEW] Local demo ownership verification completed.',
        checkedAt: nowIso,
      };
    },
    [
      apiStatus,
      isLiveBackendMode,
      state.currentUser,
      state.activeOrgId,
      state.domains,
      state.domainChallenges,
      addToast,
    ],
  );

  const deleteDomain = useCallback(
    async (domainId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'dns:delete')) {
        addToast({
          title: 'Permission denied',
          description: 'Only Organization Admins can delete domains.',
          variant: 'error',
        });
        return false;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          await domainApi.delete(state.activeOrgId, domainId);
          setState((prev) => ({
            ...prev,
            domains: prev.domains.filter((d) => d.id !== domainId),
            dnsRecords: prev.dnsRecords.filter((r) => r.domainId !== domainId),
            domainChallenges: prev.domainChallenges.filter((c) => c.domainId !== domainId),
            tunnelHostnames: prev.tunnelHostnames.filter((h) => h.domainId !== domainId),
            certificates: prev.certificates.filter((c) => c.domainId !== domainId),
            domainEvents: prev.domainEvents.filter((e) => e.domainId !== domainId),
          }));
          addToast({ title: 'Domain removed safely', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Cannot remove domain',
            description: err instanceof Error ? err.message : 'Server rejected domain deletion.',
            variant: 'error',
          });
          return false;
        }
      }

      const hasTunnels = state.tunnels.some(
        (t) => t.organizationId === state.activeOrgId && t.domainId === domainId,
      );
      const hasBindings = state.tunnelHostnames.some(
        (h) => h.organizationId === state.activeOrgId && h.domainId === domainId,
      );
      if (hasTunnels || hasBindings) {
        addToast({
          title: 'Domain in use',
          description: 'Detach or delete all tunnel hostnames using this domain before removing it.',
          variant: 'error',
        });
        return false;
      }

      const target = state.domains.find((d) => d.id === domainId);
      setState((prev) => ({
        ...prev,
        domains: prev.domains.filter((d) => d.id !== domainId),
        dnsRecords: prev.dnsRecords.filter((r) => r.domainId !== domainId),
        domainChallenges: prev.domainChallenges.filter((c) => c.domainId !== domainId),
        certificates: prev.certificates.filter((c) => c.domainId !== domainId),
        domainEvents: prev.domainEvents.filter((e) => e.domainId !== domainId),
        auditLogs: pushAudit(prev, 'domain.deleted', target?.domainName || domainId),
      }));
      addToast({ title: 'Domain removed from workspace', variant: 'warning' });
      return true;
    },
    [
      apiStatus,
      isLiveBackendMode,
      state.currentUser.role,
      state.activeOrgId,
      state.tunnels,
      state.tunnelHostnames,
      state.domains,
      addToast,
    ],
  );

  const fetchDomainDnsRecords = useCallback(
    async (domainId: string): Promise<DnsRecord[]> => {
      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await dnsApi.list(state.activeOrgId, domainId, true);
          setState((prev) => ({
            ...prev,
            dnsRecords: [
              ...prev.dnsRecords.filter((r) => r.domainId !== domainId),
              ...res.data,
            ],
          }));
          return res.data;
        } catch {
          return state.dnsRecords.filter((r) => r.domainId === domainId);
        }
      }
      return state.dnsRecords.filter(
        (r) => r.organizationId === state.activeOrgId && r.domainId === domainId,
      );
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.dnsRecords],
  );

  const createDnsRecord = useCallback(
    async (domainId: string, input: CreateDnsRecordInput): Promise<DnsRecord | null> => {
      if (!hasPermission(state.currentUser.role, 'dns:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot manage DNS records.',
          variant: 'error',
        });
        return null;
      }
      const check = validatePhase6DnsRecord({
        type: input.type,
        name: input.name,
        content: input.content,
        ttl: input.ttl,
        priority: input.priority,
      });
      if (!check.valid) {
        addToast({
          title: 'Invalid DNS record',
          description: Object.values(check.errors)[0],
          variant: 'error',
        });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await dnsApi.create(state.activeOrgId, domainId, input);
          const created = res.data;
          setState((prev) => ({
            ...prev,
            dnsRecords: [created, ...prev.dnsRecords.filter((r) => r.id !== created.id)],
          }));
          addToast({
            title: `${created.type} record saved`,
            description:
              created.managedBy === 'provider_managed'
                ? 'Applied via configured DNS provider.'
                : 'Saved as a customer DNS configuration instruction.',
            variant: 'success',
          });
          return created;
        } catch (err) {
          addToast({
            title: 'Could not save DNS record',
            description: err instanceof Error ? err.message : 'Server rejected DNS record.',
            variant: 'error',
          });
          return null;
        }
      }

      const domain = state.domains.find((d) => d.id === domainId);
      const nowIso = new Date().toISOString();
      const record: DnsRecord = {
        id: `dns_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        domainId,
        domainName: domain?.domainName || 'unknown',
        type: input.type,
        name: input.name.trim().toLowerCase(),
        content: input.content.trim(),
        ttl: input.ttl,
        priority: input.type === 'MX' ? input.priority ?? 10 : input.priority,
        proxied: Boolean(input.proxied),
        managedBy: 'customer_instruction',
        validationStatus: 'Provider Required',
        validationDetail: 'Saved as a customer DNS instruction (no external DNS mutation performed).',
        syncState: 'Customer Instruction',
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        dnsRecords: [record, ...prev.dnsRecords],
        auditLogs: pushAudit(prev, 'dns.record.created', `${record.type} ${record.name}.${record.domainName}`),
      }));
      addToast({
        title: `${record.type} DNS instruction saved (Demo)`,
        description: 'External DNS is NOT modified without a configured DNS provider.',
        variant: 'info',
      });
      return record;
    },
    [apiStatus, isLiveBackendMode, state.currentUser.role, state.activeOrgId, state.domains, addToast],
  );

  const updateDnsRecord = useCallback(
    async (
      domainId: string,
      recordId: string,
      patch: UpdateDnsRecordInput,
    ): Promise<DnsRecord | null> => {
      if (!hasPermission(state.currentUser.role, 'dns:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return null;
      }
      const existing = state.dnsRecords.find(
        (r) => r.id === recordId && r.domainId === domainId,
      );
      if (!existing) return null;

      const merged = {
        type: patch.type ?? existing.type,
        name: patch.name ?? existing.name,
        content: patch.content ?? existing.content,
        ttl: patch.ttl ?? existing.ttl,
        priority: patch.priority ?? existing.priority,
      };
      const check = validatePhase6DnsRecord(merged);
      if (!check.valid) {
        addToast({
          title: 'Invalid DNS record',
          description: Object.values(check.errors)[0],
          variant: 'error',
        });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await dnsApi.update(state.activeOrgId, domainId, recordId, patch);
          setState((prev) => ({
            ...prev,
            dnsRecords: prev.dnsRecords.map((r) => (r.id === recordId ? res.data : r)),
          }));
          addToast({ title: 'DNS record updated', variant: 'success' });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Update failed',
            description: err instanceof Error ? err.message : 'Server rejected DNS update.',
            variant: 'error',
          });
          return null;
        }
      }

      const nowIso = new Date().toISOString();
      const updated: DnsRecord = {
        ...existing,
        ...merged,
        name: merged.name.trim().toLowerCase(),
        content: merged.content.trim(),
        proxied: patch.proxied ?? existing.proxied,
        updatedAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        dnsRecords: prev.dnsRecords.map((r) => (r.id === recordId ? updated : r)),
        auditLogs: pushAudit(prev, 'dns.record.updated', `${updated.type} ${updated.name}`),
      }));
      addToast({ title: 'DNS instruction updated (Demo)', variant: 'info' });
      return updated;
    },
    [apiStatus, isLiveBackendMode, state.currentUser.role, state.activeOrgId, state.dnsRecords, addToast],
  );

  const deleteDnsRecord = useCallback(
    async (domainId: string, recordId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'dns:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return false;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          await dnsApi.delete(state.activeOrgId, domainId, recordId);
          setState((prev) => ({
            ...prev,
            dnsRecords: prev.dnsRecords.filter((r) => r.id !== recordId),
          }));
          addToast({ title: 'DNS record deleted', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Delete failed',
            description: err instanceof Error ? err.message : 'Server rejected DNS deletion.',
            variant: 'error',
          });
          return false;
        }
      }

      setState((prev) => ({
        ...prev,
        dnsRecords: prev.dnsRecords.filter((r) => r.id !== recordId),
        auditLogs: pushAudit(prev, 'dns.record.deleted', recordId),
      }));
      addToast({ title: 'DNS record removed', variant: 'warning' });
      return true;
    },
    [apiStatus, isLiveBackendMode, state.currentUser.role, state.activeOrgId, addToast],
  );

  const assignTunnelHostname = useCallback(
    async (
      tunnelId: string,
      input: AssignTunnelHostnameInput,
    ): Promise<TunnelHostnameBinding | null> => {
      if (!hasPermission(state.currentUser.role, 'tunnels:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Your current role cannot assign tunnel hostnames.',
          variant: 'error',
        });
        return null;
      }

      const dom = state.domains.find(
        (d) => d.id === input.domainId && d.organizationId === state.activeOrgId,
      );
      if (!dom) {
        addToast({ title: 'Domain not found', variant: 'error' });
        return null;
      }
      if (!isDomainOwnershipVerified(dom.status)) {
        addToast({
          title: 'Domain not verified',
          description: `Verify ownership of ${dom.domainName} before assigning tunnel hostnames.`,
          variant: 'error',
        });
        return null;
      }

      const subCheck = validateSubdomainInput(input.subdomain);
      if (!subCheck.valid) {
        addToast({ title: 'Invalid subdomain', description: subCheck.error, variant: 'error' });
        return null;
      }
      const fqdn = composeDomainHostname(subCheck.normalized, dom.domainName);
      const conflict = checkHostnameConflict(fqdn, state.tunnels, state.tunnelHostnames, tunnelId);
      if (conflict.conflict) {
        addToast({
          title: 'Hostname already assigned',
          description: conflict.reason,
          variant: 'error',
        });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await tunnelHostnameApi.assign(state.activeOrgId, tunnelId, {
            domainId: input.domainId,
            subdomain: subCheck.normalized,
            isPrimary: input.isPrimary ?? true,
          });
          const binding = res.data;
          setState((prev) => ({
            ...prev,
            tunnelHostnames: [
              binding,
              ...prev.tunnelHostnames.filter((h) => h.id !== binding.id),
            ],
            tunnels: prev.tunnels.map((t) =>
              t.id === tunnelId && binding.isPrimary
                ? {
                    ...t,
                    hostname: binding.hostname,
                    domainId: binding.domainId,
                    subdomain: binding.subdomain,
                    dnsReadinessStatus: 'Domain Verified (Pending Relay)',
                  }
                : t,
            ),
          }));
          addToast({
            title: `Assigned ${binding.hostname}`,
            description: 'Configure the CNAME instruction at your DNS provider.',
            variant: 'success',
          });
          return binding;
        } catch (err) {
          addToast({
            title: 'Hostname assignment failed',
            description: err instanceof Error ? err.message : 'Server rejected hostname assignment.',
            variant: 'error',
          });
          return null;
        }
      }

      const targetTunnel = state.tunnels.find((t) => t.id === tunnelId);
      const nowIso = new Date().toISOString();
      const binding: TunnelHostnameBinding = {
        id: `thn_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        tunnelId,
        tunnelName: targetTunnel?.name || tunnelId,
        domainId: dom.id,
        domainName: dom.domainName,
        subdomain: subCheck.normalized,
        hostname: fqdn,
        status: 'Pending DNS',
        isPrimary: input.isPrimary ?? true,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        tunnelHostnames: [binding, ...prev.tunnelHostnames],
        tunnels: prev.tunnels.map((t) =>
          t.id === tunnelId && binding.isPrimary
            ? {
                ...t,
                hostname: fqdn,
                domainId: dom.id,
                subdomain: subCheck.normalized,
                dnsReadinessStatus: 'Domain Verified (Pending Relay)',
              }
            : t,
        ),
        domains: prev.domains.map((d) =>
          d.id === dom.id ? { ...d, routedTunnels: d.routedTunnels + 1 } : d,
        ),
        auditLogs: pushAudit(prev, 'tunnel.hostname.assigned', fqdn),
      }));
      addToast({
        title: `Assigned ${fqdn} (Demo)`,
        description: 'Tunnel hostname binding saved.',
        variant: 'success',
      });
      return binding;
    },
    [
      apiStatus,
      isLiveBackendMode,
      state.currentUser.role,
      state.activeOrgId,
      state.domains,
      state.tunnels,
      state.tunnelHostnames,
      addToast,
    ],
  );

  const removeTunnelHostname = useCallback(
    async (tunnelId: string, hostnameId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'tunnels:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return false;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          await tunnelHostnameApi.remove(state.activeOrgId, tunnelId, hostnameId);
          setState((prev) => ({
            ...prev,
            tunnelHostnames: prev.tunnelHostnames.filter((h) => h.id !== hostnameId),
          }));
          addToast({ title: 'Hostname binding removed', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Removal failed',
            description: err instanceof Error ? err.message : 'Server rejected binding removal.',
            variant: 'error',
          });
          return false;
        }
      }

      const binding = state.tunnelHostnames.find((h) => h.id === hostnameId);
      setState((prev) => ({
        ...prev,
        tunnelHostnames: prev.tunnelHostnames.filter((h) => h.id !== hostnameId),
        domains: binding
          ? prev.domains.map((d) =>
              d.id === binding.domainId
                ? { ...d, routedTunnels: Math.max(0, d.routedTunnels - 1) }
                : d,
            )
          : prev.domains,
        auditLogs: pushAudit(prev, 'tunnel.hostname.removed', binding?.hostname || hostnameId),
      }));
      addToast({ title: 'Hostname binding removed', variant: 'warning' });
      return true;
    },
    [
      apiStatus,
      isLiveBackendMode,
      state.currentUser.role,
      state.activeOrgId,
      state.tunnelHostnames,
      addToast,
    ],
  );

  const requestDomainCertificate = useCallback(
    async (domainId: string, hostname?: string): Promise<CertificateMetadata | null> => {
      if (!hasPermission(state.currentUser.role, 'dns:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return null;
      }

      const liveMode = apiStatus === 'connected' || isLiveBackendMode;
      if (liveMode) {
        try {
          const res = await domainApi.requestCertificate(state.activeOrgId, domainId, hostname);
          const cert = res.data;
          setState((prev) => ({
            ...prev,
            certificates: [
              cert,
              ...prev.certificates.filter((c) => c.id !== cert.id && c.hostname !== cert.hostname),
            ],
          }));
          addToast({
            title: 'Certificate lifecycle checked',
            description: cert.lastError || `Status: ${cert.status} (${cert.renewalStatus})`,
            variant: cert.status === 'Issued' || cert.status === 'Active' ? 'success' : 'info',
          });
          return cert;
        } catch (err) {
          addToast({
            title: 'Certificate request failed',
            description: err instanceof Error ? err.message : 'Server rejected certificate check.',
            variant: 'error',
          });
          return null;
        }
      }

      const dom = state.domains.find((d) => d.id === domainId);
      if (!dom) return null;
      const nowIso = new Date().toISOString();
      const targetHost = (hostname || dom.domainName).trim().toLowerCase();
      const cert: CertificateMetadata = {
        id: `cert_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        domainId,
        hostname: targetHost,
        status: 'Not Configured',
        provider: 'ACME Unconfigured',
        issuer: 'Not configured',
        subjectCommonName: targetHost,
        sanDomains: [targetHost],
        renewalStatus: 'ACME Provider Configuration Required',
        lastError:
          'Server ACME_DIRECTORY_URL and ACME_CONTACT_EMAIL are not configured. MCQUEENLINK will not fabricate a TLS certificate without a real CA integration.',
        lastCheckedAt: nowIso,
        createdAt: nowIso,
        updatedAt: nowIso,
        privateKeyStored: false,
      };
      setState((prev) => ({
        ...prev,
        certificates: [
          cert,
          ...prev.certificates.filter((c) => !(c.domainId === domainId && c.hostname === targetHost)),
        ],
      }));
      addToast({
        title: 'ACME provider not configured',
        description: 'Certificate status remains Not Configured until a real ACME CA provider is configured on the server.',
        variant: 'info',
      });
      return cert;
    },
    [apiStatus, isLiveBackendMode, state.currentUser.role, state.activeOrgId, state.domains, addToast],
  );

  const refreshSecurityData = useCallback(async (): Promise<void> => {
    if (apiStatus === 'connected' || isLiveBackendMode) {
      const [ov, pol, ip, rl, tok, sess, ev, aud] = await Promise.all([
        securityApi.getOverview(state.activeOrgId, true).catch(() => null),
        securityApi.listPolicies(state.activeOrgId, true).catch(() => null),
        securityApi.listIpRules(state.activeOrgId, true).catch(() => null),
        securityApi.listRateLimits(state.activeOrgId, true).catch(() => null),
        apiTokenApi.list(state.activeOrgId, true).catch(() => null),
        sessionApi.list(true).catch(() => null),
        securityApi.listEvents(state.activeOrgId, { page: 1, pageSize: 50 }, true).catch(() => null),
        securityApi.listAuditLogs(state.activeOrgId, { page: 1, pageSize: 50 }, true).catch(() => null),
      ]);
      if (ov?.data) setSecurityOverview(ov.data);
      if (sess?.data) setActiveSessions(sess.data);
      setState((prev) => ({
        ...prev,
        accessPolicies: pol
          ? [...prev.accessPolicies.filter((p) => p.organizationId !== state.activeOrgId), ...pol.data]
          : prev.accessPolicies,
        ipRules: ip
          ? [...prev.ipRules.filter((r) => r.organizationId !== state.activeOrgId), ...ip.data]
          : prev.ipRules,
        rateLimits: rl
          ? [...prev.rateLimits.filter((r) => r.organizationId !== state.activeOrgId), ...rl.data]
          : prev.rateLimits,
        apiTokens: tok
          ? [...prev.apiTokens.filter((t) => t.organizationId !== state.activeOrgId), ...tok.data]
          : prev.apiTokens,
        securityEvents: ev
          ? [...prev.securityEvents.filter((e) => e.organizationId !== state.activeOrgId), ...ev.data]
          : prev.securityEvents,
        auditLogs: aud
          ? [...prev.auditLogs.filter((a) => a.organizationId !== state.activeOrgId), ...aud.data]
          : prev.auditLogs,
      }));
    }
  }, [apiStatus, isLiveBackendMode, state.activeOrgId]);

  const createAccessPolicy = useCallback(
    async (input: CreateAccessPolicyInput): Promise<AccessPolicy | null> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({
          title: 'Permission denied',
          description: 'Only Organization Admins can create access policies.',
          variant: 'error',
        });
        return null;
      }
      const check = validateAccessPolicyInput(input);
      if (!check.valid) {
        addToast({ title: 'Validation error', description: Object.values(check.errors)[0], variant: 'error' });
        return null;
      }

      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await securityApi.createPolicy(state.activeOrgId, input);
          setState((prev) => ({
            ...prev,
            accessPolicies: [res.data, ...prev.accessPolicies],
          }));
          void refreshSecurityData();
          addToast({
            title: 'Access policy saved',
            description: `Priority ${res.data.priority} (${res.data.enforcementStatus})`,
            variant: 'success',
          });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Failed to create access policy',
            description: err instanceof Error ? err.message : 'Server rejected access policy.',
            variant: 'error',
          });
          return null;
        }
      }

      const nowIso = new Date().toISOString();
      const linkedTunnel = state.tunnels.find((t) => t.id === input.tunnelId);
      const policy: AccessPolicy = {
        id: `pol_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        tunnelId: input.tunnelId || undefined,
        tunnelName: linkedTunnel?.name,
        name: input.name.trim(),
        description: input.description?.trim() || '',
        targetHostname: input.targetHostname?.trim().toLowerCase() || '',
        authMode: input.authMode,
        action: input.action,
        allowedIdentities: input.allowedIdentities || [],
        requireOrgMembership: input.requireOrgMembership !== false,
        ipAllowCidrs: input.ipAllowCidrs || [],
        ipDenyCidrs: input.ipDenyCidrs || [],
        priority: input.priority ?? 100,
        enabled: input.enabled !== false,
        createdByEmail: state.currentUser.email,
        enforcementStatus: input.authMode === 'idp_unavailable' ? 'Unavailable' : 'Configured',
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      setState((prev) => ({
        ...prev,
        accessPolicies: [policy, ...prev.accessPolicies],
        auditLogs: pushAudit(prev, 'security.policy_created', policy.name),
      }));
      addToast({ title: 'Access policy saved (Demo)', variant: 'info' });
      return policy;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser, state.tunnels, addToast, refreshSecurityData],
  );

  const updateAccessPolicy = useCallback(
    async (policyId: string, patch: UpdateAccessPolicyInput): Promise<AccessPolicy | null> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return null;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await securityApi.updatePolicy(state.activeOrgId, policyId, patch);
          setState((prev) => ({
            ...prev,
            accessPolicies: prev.accessPolicies.map((p) => (p.id === policyId ? res.data : p)),
          }));
          void refreshSecurityData();
          addToast({ title: 'Access policy updated', variant: 'success' });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Update failed',
            description: err instanceof Error ? err.message : 'Server rejected update.',
            variant: 'error',
          });
          return null;
        }
      }

      let updatedPolicy: AccessPolicy | null = null;
      setState((prev) => ({
        ...prev,
        accessPolicies: prev.accessPolicies.map((p) => {
          if (p.id !== policyId) return p;
          const nextMode = patch.authMode ?? p.authMode;
          updatedPolicy = {
            ...p,
            ...patch,
            enforcementStatus: nextMode === 'idp_unavailable' ? 'Unavailable' : 'Configured',
            updatedAt: new Date().toISOString(),
          };
          return updatedPolicy;
        }),
        auditLogs: pushAudit(prev, 'security.policy_updated', policyId),
      }));
      addToast({ title: 'Access policy updated', variant: 'info' });
      return updatedPolicy;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const toggleAccessPolicy = useCallback(
    async (policyId: string) => {
      const target = state.accessPolicies.find((p) => p.id === policyId);
      if (!target) return;
      await updateAccessPolicy(policyId, { enabled: !target.enabled });
    },
    [state.accessPolicies, updateAccessPolicy],
  );

  const deleteAccessPolicy = useCallback(
    async (policyId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return false;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          await securityApi.deletePolicy(state.activeOrgId, policyId);
          setState((prev) => ({
            ...prev,
            accessPolicies: prev.accessPolicies.filter((p) => p.id !== policyId),
          }));
          void refreshSecurityData();
          addToast({ title: 'Access policy deleted', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Delete failed',
            description: err instanceof Error ? err.message : 'Server rejected policy deletion.',
            variant: 'error',
          });
          return false;
        }
      }

      setState((prev) => ({
        ...prev,
        accessPolicies: prev.accessPolicies.filter((p) => p.id !== policyId),
        auditLogs: pushAudit(prev, 'security.policy_deleted', policyId),
      }));
      addToast({ title: 'Access policy deleted', variant: 'warning' });
      return true;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const fetchAccessPolicyEvents = useCallback(
    async (policyId: string): Promise<AccessPolicyEvent[]> => {
      if (apiStatus === 'connected' || isLiveBackendMode) {
        const res = await securityApi.listPolicyEvents(state.activeOrgId, policyId);
        return res.data;
      }
      return [];
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId],
  );

  const evaluateAccessPolicy = useCallback(
    async (req: PolicyEvaluationRequest): Promise<PolicyEvaluationResult | null> => {
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await securityApi.evaluatePolicy(state.activeOrgId, req, true);
          return res.data;
        } catch (err) {
          addToast({
            title: 'Policy evaluation failed',
            description: err instanceof Error ? err.message : 'Unable to evaluate policy.',
            variant: 'error',
          });
          return null;
        }
      }
      return evaluateAccessPolicyDeterministic({
        policies: state.accessPolicies.filter((p) => p.organizationId === state.activeOrgId),
        ipRules: state.ipRules.filter((r) => r.organizationId === state.activeOrgId),
        request: req,
        idpStatus: DEMO_SECURITY_OVERVIEW_META.identityProvider,
      });
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.accessPolicies, state.ipRules, addToast],
  );

  const createIpRule = useCallback(
    async (input: CreateIpRuleInput): Promise<IpRule | null> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return null;
      }
      const check = validateIpRuleInput(input);
      if (!check.valid || !check.normalizedCidr || !check.ipVersion) {
        addToast({ title: 'Invalid CIDR rule', description: Object.values(check.errors)[0], variant: 'error' });
        return null;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await securityApi.createIpRule(state.activeOrgId, {
            ...input,
            cidr: check.normalizedCidr,
          });
          setState((prev) => ({
            ...prev,
            ipRules: [...prev.ipRules, res.data],
          }));
          void refreshSecurityData();
          addToast({
            title: `IPv${res.data.ipVersion} ${res.data.mode} rule created`,
            description: res.data.cidr,
            variant: 'success',
          });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Failed to create IP rule',
            description: err instanceof Error ? err.message : 'Server rejected IP rule.',
            variant: 'error',
          });
          return null;
        }
      }
      const rule: IpRule = {
        id: `ip_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        cidr: check.normalizedCidr,
        ipVersion: check.ipVersion,
        mode: input.mode,
        description: input.description?.trim() || '',
        note: input.description?.trim() || 'Manual entry',
        sortOrder: input.sortOrder ?? 100,
        enabled: input.enabled !== false,
        createdAt: new Date().toISOString(),
      };
      setState((prev) => ({
        ...prev,
        ipRules: [...prev.ipRules, rule],
        auditLogs: pushAudit(prev, 'security.ip_rule_created', `${rule.mode}:${rule.cidr}`),
      }));
      addToast({ title: `IPv${rule.ipVersion} ${rule.mode} rule saved`, variant: 'info' });
      return rule;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const updateIpRule = useCallback(
    async (ruleId: string, patch: UpdateIpRuleInput): Promise<IpRule | null> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return null;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await securityApi.updateIpRule(state.activeOrgId, ruleId, patch);
          setState((prev) => ({
            ...prev,
            ipRules: prev.ipRules.map((r) => (r.id === ruleId ? res.data : r)),
          }));
          void refreshSecurityData();
          return res.data;
        } catch (err) {
          addToast({
            title: 'Failed to update IP rule',
            description: err instanceof Error ? err.message : 'Server rejected update.',
            variant: 'error',
          });
          return null;
        }
      }
      let out: IpRule | null = null;
      setState((prev) => ({
        ...prev,
        ipRules: prev.ipRules.map((r) => {
          if (r.id !== ruleId) return r;
          out = { ...r, ...patch, updatedAt: new Date().toISOString() };
          return out;
        }),
      }));
      return out;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const deleteIpRule = useCallback(
    async (ruleId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return false;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          await securityApi.deleteIpRule(state.activeOrgId, ruleId);
          setState((prev) => ({
            ...prev,
            ipRules: prev.ipRules.filter((r) => r.id !== ruleId),
          }));
          void refreshSecurityData();
          addToast({ title: 'IP rule removed', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Delete failed',
            description: err instanceof Error ? err.message : 'Server rejected deletion.',
            variant: 'error',
          });
          return false;
        }
      }
      setState((prev) => ({
        ...prev,
        ipRules: prev.ipRules.filter((r) => r.id !== ruleId),
        auditLogs: pushAudit(prev, 'security.ip_rule_deleted', ruleId),
      }));
      addToast({ title: 'IP rule removed', variant: 'warning' });
      return true;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const createRateLimitRule = useCallback(
    async (input: CreateRateLimitRuleInput): Promise<RateLimitRule | null> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return null;
      }
      const check = validateRateLimitRuleInput(input);
      if (!check.valid) {
        addToast({ title: 'Validation error', description: Object.values(check.errors)[0], variant: 'error' });
        return null;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await securityApi.createRateLimit(state.activeOrgId, input);
          setState((prev) => ({
            ...prev,
            rateLimits: [res.data, ...prev.rateLimits],
          }));
          void refreshSecurityData();
          addToast({ title: 'Rate limit rule saved', description: res.data.enforcementStatus, variant: 'success' });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Failed to create rate limit rule',
            description: err instanceof Error ? err.message : 'Server rejected rate limit rule.',
            variant: 'error',
          });
          return null;
        }
      }
      const linkedTunnel = state.tunnels.find((t) => t.id === input.tunnelId);
      const rule: RateLimitRule = {
        id: `rlr_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        tunnelId: input.tunnelId || undefined,
        tunnelName: linkedTunnel?.name,
        name: input.name.trim(),
        scope: input.scope,
        pathPattern: input.pathPattern?.trim() || '/*',
        requestsPerMinute: input.requestsPerMinute,
        windowSec: input.windowSec ?? 60,
        burst: input.burst ?? 20,
        action: input.action,
        enabled: input.enabled !== false,
        enforcementStatus: input.scope === 'per_ip' && !input.tunnelId ? 'Control API Enforced' : 'Edge Data Plane Pending',
        createdAt: new Date().toISOString(),
      };
      setState((prev) => ({
        ...prev,
        rateLimits: [rule, ...prev.rateLimits],
        auditLogs: pushAudit(prev, 'security.rate_limit_created', rule.name),
      }));
      addToast({ title: 'Rate limit rule created (Demo)', variant: 'info' });
      return rule;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, state.tunnels, addToast, refreshSecurityData],
  );

  const updateRateLimitRule = useCallback(
    async (ruleId: string, patch: UpdateRateLimitRuleInput): Promise<RateLimitRule | null> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return null;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await securityApi.updateRateLimit(state.activeOrgId, ruleId, patch);
          setState((prev) => ({
            ...prev,
            rateLimits: prev.rateLimits.map((r) => (r.id === ruleId ? res.data : r)),
          }));
          void refreshSecurityData();
          return res.data;
        } catch (err) {
          addToast({
            title: 'Rate limit update failed',
            description: err instanceof Error ? err.message : 'Server rejected update.',
            variant: 'error',
          });
          return null;
        }
      }
      let out: RateLimitRule | null = null;
      setState((prev) => ({
        ...prev,
        rateLimits: prev.rateLimits.map((r) => {
          if (r.id !== ruleId) return r;
          out = { ...r, ...patch, updatedAt: new Date().toISOString() };
          return out;
        }),
      }));
      return out;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const toggleRateLimit = useCallback(
    async (ruleId: string) => {
      const target = state.rateLimits.find((r) => r.id === ruleId);
      if (!target) return;
      await updateRateLimitRule(ruleId, { enabled: !target.enabled });
    },
    [state.rateLimits, updateRateLimitRule],
  );

  const deleteRateLimitRule = useCallback(
    async (ruleId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'security:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return false;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          await securityApi.deleteRateLimit(state.activeOrgId, ruleId);
          setState((prev) => ({
            ...prev,
            rateLimits: prev.rateLimits.filter((r) => r.id !== ruleId),
          }));
          void refreshSecurityData();
          addToast({ title: 'Rate limit rule deleted', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Delete failed',
            description: err instanceof Error ? err.message : 'Server rejected deletion.',
            variant: 'error',
          });
          return false;
        }
      }
      setState((prev) => ({
        ...prev,
        rateLimits: prev.rateLimits.filter((r) => r.id !== ruleId),
        auditLogs: pushAudit(prev, 'security.rate_limit_deleted', ruleId),
      }));
      addToast({ title: 'Rate limit rule deleted', variant: 'warning' });
      return true;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const inviteMember = useCallback(
    async (email: string, role: TeamAssignableRole): Promise<OrganizationInvitation | null> => {
      if (!isOrgAdmin(state.currentUser.role)) {
        addToast({
          title: 'Permission denied',
          description: 'Only Organization Admins can invite new members.',
          variant: 'error',
        });
        return null;
      }

      const check = validateInvitationInput({ email, role });
      if (!check.valid) {
        addToast({
          title: 'Invalid invitation',
          description: Object.values(check.errors)[0],
          variant: 'error',
        });
        return null;
      }

      const normalizedEmail = email.trim().toLowerCase();
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await organizationApi.createInvitation(state.activeOrgId, normalizedEmail, role);
          setState((prev) => ({
            ...prev,
            invitations: [res.data, ...prev.invitations],
          }));
          addToast({
            title: `Invitation created for ${normalizedEmail}`,
            description: res.data.devInviteToken
              ? 'Single-use token generated (dev/test preview token available on Invitations page).'
              : 'Single-use expiring invitation token stored securely.',
            variant: 'success',
          });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Invitation failed',
            description: err instanceof Error ? err.message : 'Server rejected invitation.',
            variant: 'error',
          });
          return null;
        }
      }

      const alreadyMember = state.users.some(
        (u) => u.organizationId === state.activeOrgId && u.email.toLowerCase() === normalizedEmail,
      );
      if (alreadyMember) {
        addToast({
          title: 'Already a member',
          description: `${normalizedEmail} is already in ${activeOrg.name}.`,
          variant: 'warning',
        });
        return null;
      }
      const alreadyPending = state.invitations.some(
        (i) =>
          i.organizationId === state.activeOrgId &&
          i.email.toLowerCase() === normalizedEmail &&
          i.status === 'Pending',
      );
      if (alreadyPending) {
        addToast({
          title: 'Pending invitation exists',
          description: `Resend or revoke the existing invite for ${normalizedEmail} instead.`,
          variant: 'warning',
        });
        return null;
      }

      const now = new Date();
      const expires = new Date(now.getTime() + 7 * 86400_000);
      const token = `demo_inv_${Math.random().toString(16).slice(2, 14)}${Math.random().toString(16).slice(2, 10)}`;
      const created: OrganizationInvitation = {
        id: `inv_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        organizationName: activeOrg.name,
        email: normalizedEmail,
        role,
        status: 'Pending',
        invitedByEmail: state.currentUser.email,
        expiresAt: expires.toISOString(),
        createdAt: now.toISOString(),
        devInviteToken: token,
      };
      setState((prev) => ({
        ...prev,
        invitations: [created, ...prev.invitations],
        auditLogs: pushAudit(prev, 'invitation.created', `${normalizedEmail} (${role})`),
      }));
      addToast({
        title: `Invitation created for ${normalizedEmail}`,
        description: 'Single-use expiring token ready (SMTP email delivery connects when configured).',
        variant: 'success',
      });
      return created;
    },
    [apiStatus, activeOrg.name, state.activeOrgId, state.currentUser, state.users, state.invitations, addToast],
  );

  const inviteUser = useCallback(
    (_name: string, email: string, role: Role) => {
      const safeRole: TeamAssignableRole =
        role === 'Organization Admin' || role === 'Developer' || role === 'Viewer'
          ? role
          : 'Developer';
      void inviteMember(email, safeRole);
    },
    [inviteMember],
  );

  const resendInvitation = useCallback(
    async (invitationId: string): Promise<OrganizationInvitation | null> => {
      if (!isOrgAdmin(state.currentUser.role)) {
        addToast({ title: 'Permission denied', description: 'Only Organization Admins can resend invitations.', variant: 'error' });
        return null;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await organizationApi.resendInvitation(state.activeOrgId, invitationId);
          setState((prev) => ({
            ...prev,
            invitations: prev.invitations.map((i) => (i.id === invitationId ? res.data : i)),
          }));
          addToast({
            title: 'Invitation resent',
            description: 'Previous token invalidated and new single-use token issued.',
            variant: 'info',
          });
          return res.data;
        } catch (err) {
          addToast({
            title: 'Resend failed',
            description: err instanceof Error ? err.message : 'Server rejected resend.',
            variant: 'error',
          });
          return null;
        }
      }

      const target = state.invitations.find((i) => i.id === invitationId);
      if (!target || target.status !== 'Pending') return null;
      const rotated: OrganizationInvitation = {
        ...target,
        expiresAt: new Date(Date.now() + 7 * 86400_000).toISOString(),
        devInviteToken: `demo_inv_${Math.random().toString(16).slice(2, 14)}${Math.random().toString(16).slice(2, 10)}`,
      };
      setState((prev) => ({
        ...prev,
        invitations: prev.invitations.map((i) => (i.id === invitationId ? rotated : i)),
        auditLogs: pushAudit(prev, 'invitation.resent', target.email),
      }));
      addToast({
        title: `Invitation resent to ${target.email}`,
        description: 'Previous token invalidated and expiry extended by 7 days.',
        variant: 'info',
      });
      return rotated;
    },
    [apiStatus, state.activeOrgId, state.currentUser.role, state.invitations, addToast],
  );

  const revokeInvitation = useCallback(
    async (invitationId: string): Promise<boolean> => {
      if (!isOrgAdmin(state.currentUser.role)) {
        addToast({ title: 'Permission denied', description: 'Only Organization Admins can revoke invitations.', variant: 'error' });
        return false;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await organizationApi.revokeInvitation(state.activeOrgId, invitationId);
          setState((prev) => ({
            ...prev,
            invitations: prev.invitations.map((i) => (i.id === invitationId ? res.data : i)),
          }));
          addToast({ title: 'Invitation revoked', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Revoke failed',
            description: err instanceof Error ? err.message : 'Server rejected revoke.',
            variant: 'error',
          });
          return false;
        }
      }

      setState((prev) => ({
        ...prev,
        invitations: prev.invitations.map((i) =>
          i.id === invitationId ? { ...i, status: 'Revoked', devInviteToken: undefined } : i,
        ),
        auditLogs: pushAudit(prev, 'invitation.revoked', invitationId),
      }));
      addToast({ title: 'Invitation revoked', description: 'Token can no longer be redeemed.', variant: 'warning' });
      return true;
    },
    [apiStatus, state.activeOrgId, state.currentUser.role, addToast],
  );

  const acceptInvitation = useCallback(
    async (token: string): Promise<boolean> => {
      const trimmed = token.trim();
      if (!trimmed) return false;
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await invitationApi.accept(trimmed);
          await hydrateFromBackend(res.data.organization?.id || state.activeOrgId);
          addToast({ title: 'Invitation accepted', description: res.data.message, variant: 'success' });
          return true;
        } catch (err) {
          addToast({
            title: 'Could not accept invitation',
            description: err instanceof Error ? err.message : 'Invalid or expired invitation token.',
            variant: 'error',
          });
          return false;
        }
      }

      const match = state.invitations.find((i) => i.devInviteToken === trimmed);
      if (!match) {
        addToast({ title: 'Invalid token', description: 'Invitation token was not found.', variant: 'error' });
        return false;
      }
      if (match.status !== 'Pending') {
        addToast({ title: 'Invitation unavailable', description: `Invitation is already ${match.status.toLowerCase()}.`, variant: 'error' });
        return false;
      }
      if (match.email.toLowerCase() !== state.currentUser.email.toLowerCase()) {
        addToast({
          title: 'Email mismatch',
          description: `This invitation was issued to ${match.email}, not ${state.currentUser.email}.`,
          variant: 'error',
        });
        return false;
      }

      setState((prev) => {
        const orgExists = prev.organizations.some((o) => o.id === match.organizationId);
        const joinedOrg: Organization = orgExists
          ? prev.organizations.find((o) => o.id === match.organizationId)!
          : {
              id: match.organizationId,
              name: match.organizationName || 'Shared Team Organization',
              slug: (match.organizationName || 'shared-team').toLowerCase().replace(/[^a-z0-9]+/g, '-'),
              description: 'Joined via verified single-use invitation token.',
              plan: 'Free Public Platform',
              region: 'Public Relay / Debian Linux',
              status: 'Active',
              isPersonal: false,
              ownerUserId: 'usr_ext_owner',
              role: match.role,
              createdAt: new Date().toISOString().slice(0, 10),
              memberCount: 2,
            };

        const membership: User = {
          id: `${prev.currentUser.id}_${joinedOrg.id}`,
          userId: prev.currentUser.userId || prev.currentUser.id,
          name: prev.currentUser.name,
          email: prev.currentUser.email,
          role: match.role,
          status: 'Active',
          isOwner: false,
          joinedAt: new Date().toISOString().slice(0, 10),
          lastActive: 'Active now',
          mfaEnabled: prev.currentUser.mfaEnabled,
          organizationId: joinedOrg.id,
        };

        return {
          ...prev,
          organizations: orgExists ? prev.organizations : [...prev.organizations, joinedOrg],
          users: [...prev.users, membership],
          invitations: prev.invitations.map((i) =>
            i.id === match.id
              ? { ...i, status: 'Accepted', respondedAt: new Date().toISOString(), devInviteToken: undefined }
              : i,
          ),
          auditLogs: pushAudit(prev, 'invitation.accepted', joinedOrg.name),
        };
      });
      addToast({
        title: `Joined ${match.organizationName || 'organization'}`,
        description: `Added as ${match.role}. Use the organization switcher to open it.`,
        variant: 'success',
      });
      return true;
    },
    [apiStatus, hydrateFromBackend, state.activeOrgId, state.invitations, state.currentUser, addToast],
  );

  const rejectInvitation = useCallback(
    async (token: string): Promise<boolean> => {
      const trimmed = token.trim();
      if (!trimmed) return false;
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await invitationApi.reject(trimmed);
          setState((prev) => ({
            ...prev,
            invitations: prev.invitations.map((i) =>
              i.id === res.data.invitation.id ? res.data.invitation : i,
            ),
          }));
          addToast({ title: 'Invitation declined', description: res.data.message, variant: 'info' });
          return true;
        } catch (err) {
          addToast({
            title: 'Could not decline invitation',
            description: err instanceof Error ? err.message : 'Server rejected request.',
            variant: 'error',
          });
          return false;
        }
      }

      const match = state.invitations.find((i) => i.devInviteToken === trimmed);
      if (!match || match.status !== 'Pending') {
        addToast({ title: 'Invitation unavailable', description: 'Invitation token is invalid or no longer pending.', variant: 'error' });
        return false;
      }
      if (match.email.toLowerCase() !== state.currentUser.email.toLowerCase()) {
        addToast({ title: 'Email mismatch', description: 'Only the invited recipient can reject this invitation.', variant: 'error' });
        return false;
      }

      setState((prev) => ({
        ...prev,
        invitations: prev.invitations.map((i) =>
          i.id === match.id
            ? { ...i, status: 'Rejected', respondedAt: new Date().toISOString(), devInviteToken: undefined }
            : i,
        ),
        auditLogs: pushAudit(prev, 'invitation.rejected', match.organizationName || match.organizationId),
      }));
      addToast({ title: 'Invitation declined', variant: 'info' });
      return true;
    },
    [apiStatus, state.invitations, state.currentUser.email, addToast],
  );

  const updateUserRole = useCallback(
    (userId: string, role: Role) => {
      const orgMembers = state.users.filter((u) => u.organizationId === state.activeOrgId);
      const target = orgMembers.find((u) => u.id === userId || u.userId === userId);
      if (!target) return;

      const activeAdminCount = orgMembers.filter(
        (u) => u.status === 'Active' && isOrgAdmin(u.role),
      ).length;
      const perm = canChangeMemberRole({
        actorId: state.currentUser.userId || state.currentUser.id,
        actorRole: state.currentUser.role,
        target,
        org: activeOrg,
        activeAdminCount,
        nextRole: role,
      });
      if (!perm.allowed) {
        addToast({ title: 'Role change blocked', description: perm.reason, variant: 'error' });
        return;
      }

      const safeRole = role as TeamAssignableRole;
      const targetUserId = target.userId || target.id;
      const prevRole = target.role;

      setState((prev) => ({
        ...prev,
        users: prev.users.map((u) =>
          u.organizationId === prev.activeOrgId && (u.id === userId || u.userId === targetUserId)
            ? { ...u, role: safeRole }
            : u,
        ),
        auditLogs: pushAudit(prev, 'member.role_updated', `${target.email} -> ${safeRole}`),
      }));

      if (apiStatus === 'connected' || isLiveBackendMode) {
        void organizationApi
          .updateMemberRole(state.activeOrgId, targetUserId, safeRole)
          .then(() => {
            addToast({ title: 'Member role saved', description: `${target.name} is now ${safeRole}.`, variant: 'success' });
          })
          .catch((err) => {
            setState((prev) => ({
              ...prev,
              users: prev.users.map((u) =>
                u.organizationId === prev.activeOrgId && (u.id === userId || u.userId === targetUserId)
                  ? { ...u, role: prevRole }
                  : u,
              ),
            }));
            addToast({
              title: 'Role update rejected',
              description: err instanceof Error ? err.message : 'Server rejected role update.',
              variant: 'error',
            });
          });
      } else {
        addToast({ title: 'Member role updated', description: `${target.name} is now ${safeRole}.`, variant: 'info' });
      }
    },
    [apiStatus, activeOrg, state.activeOrgId, state.currentUser, state.users, addToast],
  );

  const removeUser = useCallback(
    (userId: string) => {
      const orgMembers = state.users.filter((u) => u.organizationId === state.activeOrgId);
      const target = orgMembers.find((u) => u.id === userId || u.userId === userId);
      if (!target) return;

      const activeAdminCount = orgMembers.filter(
        (u) => u.status === 'Active' && isOrgAdmin(u.role),
      ).length;
      const perm = canRemoveMember({
        actorId: state.currentUser.userId || state.currentUser.id,
        actorRole: state.currentUser.role,
        target,
        org: activeOrg,
        activeAdminCount,
      });
      if (!perm.allowed) {
        addToast({ title: 'Removal blocked', description: perm.reason, variant: 'error' });
        return;
      }

      const targetUserId = target.userId || target.id;
      setState((prev) => ({
        ...prev,
        users: prev.users.filter(
          (u) => !(u.organizationId === prev.activeOrgId && (u.id === userId || u.userId === targetUserId)),
        ),
        organizations: prev.organizations.map((o) =>
          o.id === prev.activeOrgId ? { ...o, memberCount: Math.max(1, o.memberCount - 1) } : o,
        ),
        auditLogs: pushAudit(prev, 'member.removed', target.email),
      }));

      if (apiStatus === 'connected' || isLiveBackendMode) {
        void organizationApi
          .removeMember(state.activeOrgId, targetUserId)
          .then(() => {
            addToast({ title: 'Member removed', description: `${target.name} removed from ${activeOrg.name}.`, variant: 'warning' });
          })
          .catch((err) => {
            setState((prev) => ({
              ...prev,
              users: [...prev.users, target],
            }));
            addToast({
              title: 'Removal rejected',
              description: err instanceof Error ? err.message : 'Server rejected member removal.',
              variant: 'error',
            });
          });
      } else {
        addToast({ title: 'Member removed from organization', variant: 'warning' });
      }
    },
    [apiStatus, activeOrg, state.activeOrgId, state.currentUser, state.users, addToast],
  );

  const createApiToken = useCallback(
    async (
      name: string,
      scopes: string[],
      expiresDays: number,
    ): Promise<{ token: ApiToken; plainSecret: string; notice?: string } | null> => {
      if (!hasPermission(state.currentUser.role, 'tokens:write')) {
        addToast({ title: 'Permission denied', description: 'Viewer role cannot issue API tokens.', variant: 'error' });
        return null;
      }
      const check = validateApiTokenInput({ name, scopes, expiresDays });
      if (!check.valid) {
        addToast({ title: 'Validation error', description: Object.values(check.errors)[0], variant: 'error' });
        return null;
      }

      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await apiTokenApi.create(state.activeOrgId, {
            name: name.trim(),
            scopes,
            expiresDays,
          });
          setState((prev) => ({
            ...prev,
            apiTokens: [res.data.token, ...prev.apiTokens],
          }));
          void refreshSecurityData();
          addToast({
            title: 'API token issued',
            description: 'Shown once only. Store this credential securely.',
            variant: 'success',
          });
          return {
            token: res.data.token,
            plainSecret: res.data.plaintextToken,
            notice: res.data.notice,
          };
        } catch (err) {
          addToast({
            title: 'Token creation failed',
            description: err instanceof Error ? err.message : 'Server rejected token request.',
            variant: 'error',
          });
          return null;
        }
      }

      const hex = Math.random().toString(16).slice(2, 6);
      const secretTail = `${Math.random().toString(16).slice(2, 14)}${Math.random().toString(16).slice(2, 14)}`;
      const prefix = `mql_tok_${hex}`;
      const plainSecret = `${prefix}${secretTail}`;
      const exp = new Date(Date.now() + expiresDays * 86400_000).toISOString();
      const token: ApiToken = {
        id: `tok_${Date.now().toString(36)}`,
        organizationId: state.activeOrgId,
        name: name.trim(),
        tokenPrefix: prefix,
        prefix,
        scopes,
        createdByEmail: state.currentUser.email,
        createdAt: new Date().toISOString(),
        expiresAt: exp,
        lastUsed: 'Never',
        status: 'Active',
        revoked: false,
      };
      setState((prev) => ({
        ...prev,
        apiTokens: [token, ...prev.apiTokens],
        auditLogs: pushAudit(prev, 'api_token.created', token.prefix),
      }));
      addToast({ title: 'API token generated (Demo)', description: 'Shown once only. Store securely.', variant: 'success' });
      return { token, plainSecret };
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser, addToast, refreshSecurityData],
  );

  const revokeApiToken = useCallback(
    async (tokenId: string): Promise<boolean> => {
      if (!hasPermission(state.currentUser.role, 'tokens:write')) {
        addToast({ title: 'Permission denied', variant: 'error' });
        return false;
      }
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          const res = await apiTokenApi.revoke(state.activeOrgId, tokenId);
          setState((prev) => ({
            ...prev,
            apiTokens: prev.apiTokens.map((t) => (t.id === tokenId ? res.data : t)),
          }));
          void refreshSecurityData();
          addToast({ title: 'API token revoked', description: 'Requests with this credential are now rejected.', variant: 'warning' });
          return true;
        } catch (err) {
          addToast({
            title: 'Revocation failed',
            description: err instanceof Error ? err.message : 'Server rejected token revocation.',
            variant: 'error',
          });
          return false;
        }
      }

      const nowIso = new Date().toISOString();
      setState((prev) => ({
        ...prev,
        apiTokens: prev.apiTokens.map((t) =>
          t.id === tokenId ? { ...t, revoked: true, status: 'Revoked', revokedAt: nowIso } : t,
        ),
        auditLogs: pushAudit(prev, 'api_token.revoked', tokenId),
      }));
      addToast({ title: 'API token revoked', variant: 'warning' });
      return true;
    },
    [apiStatus, isLiveBackendMode, state.activeOrgId, state.currentUser.role, addToast, refreshSecurityData],
  );

  const revokeSession = useCallback(
    async (sessionId: string): Promise<boolean> => {
      const target = activeSessions.find((s) => s.id === sessionId);
      if (apiStatus === 'connected' || isLiveBackendMode) {
        try {
          await sessionApi.revoke(sessionId);
          setActiveSessions((prev) => prev.filter((s) => s.id !== sessionId));
          void refreshSecurityData();
          addToast({ title: 'Session revoked', description: 'Session family invalidated immediately.', variant: 'warning' });
          if (target?.isCurrent) {
            await auth.logout();
          }
          return true;
        } catch (err) {
          addToast({
            title: 'Session revocation failed',
            description: err instanceof Error ? err.message : 'Unable to revoke session.',
            variant: 'error',
          });
          return false;
        }
      }
      setActiveSessions((prev) => prev.filter((s) => s.id !== sessionId));
      setState((prev) => ({
        ...prev,
        auditLogs: pushAudit(prev, 'session.revoked', sessionId),
      }));
      addToast({ title: 'Session revoked (Demo)', variant: 'warning' });
      return true;
    },
    [activeSessions, apiStatus, isLiveBackendMode, auth, refreshSecurityData, addToast],
  );

  const revokeOtherSessions = useCallback(async (): Promise<number> => {
    if (apiStatus === 'connected' || isLiveBackendMode) {
      try {
        const res = await sessionApi.revokeOthers();
        setActiveSessions((prev) => prev.filter((s) => s.isCurrent));
        void refreshSecurityData();
        addToast({
          title: 'Other sessions revoked',
          description: `${res.data.revokedCount} session(s) invalidated immediately.`,
          variant: 'warning',
        });
        return res.data.revokedCount;
      } catch (err) {
        addToast({
          title: 'Revocation failed',
          description: err instanceof Error ? err.message : 'Unable to revoke other sessions.',
          variant: 'error',
        });
        return 0;
      }
    }
    const othersCount = activeSessions.filter((s) => !s.isCurrent).length;
    setActiveSessions((prev) => prev.filter((s) => s.isCurrent));
    setState((prev) => ({
      ...prev,
      auditLogs: pushAudit(prev, 'session.revoked_others', `${othersCount} session(s)`),
    }));
    addToast({ title: 'Other sessions revoked (Demo)', variant: 'warning' });
    return othersCount;
  }, [activeSessions, apiStatus, isLiveBackendMode, refreshSecurityData, addToast]);

  const fetchConnectorMonitoring = useCallback(
    async (params?: { range?: AnalyticsTimeRangePreset; from?: string; to?: string }): Promise<ConnectorMonitoringData | null> => {
      const live = Boolean(API_CONFIG.baseUrl) && (apiStatus === 'connected' || isLiveBackendMode);
      try {
        const res = await analyticsApi.getConnectors(state.activeOrgId, params, live);
        setConnectorMonitoring(res.data);
        return res.data;
      } catch {
        return null;
      }
    },
    [state.activeOrgId, apiStatus, isLiveBackendMode],
  );

  const fetchSystemHealth = useCallback(async (): Promise<SystemHealthComponentsData | null> => {
    const live = Boolean(API_CONFIG.baseUrl) && (apiStatus === 'connected' || isLiveBackendMode);
    try {
      const res = await healthApi.getComponents(state.activeOrgId, live);
      setSystemHealthComponents(res.data);
      return res.data;
    } catch {
      return null;
    }
  }, [state.activeOrgId, apiStatus, isLiveBackendMode]);

  const manualReconnectWs = useCallback(() => {
    if (!wsClientRef.current) {
      addToast({
        title: 'WebSocket connection unavailable',
        description: API_CONFIG.baseUrl
          ? 'Sign in to establish an authenticated organization WebSocket stream.'
          : 'Live WebSocket reconnection requires a running backend server.',
        variant: 'info',
      });
      return;
    }
    wsClientRef.current.manualReconnect();
    addToast({
      title: 'WebSocket reconnecting',
      description: 'Re-establishing organization-scoped real-time monitoring stream.',
      variant: 'info',
    });
  }, [addToast]);

  const markAllNotificationsRead = useCallback(() => {
    setState((prev) => ({
      ...prev,
      notifications: prev.notifications.map((n) => ({ ...n, read: true })),
    }));
  }, []);

  const resetDemoData = useCallback(() => {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
    setActiveSessions(DEMO_ACTIVE_SESSIONS);
    setSecurityOverview(null);
    setState({
      isAuthenticated: true,
      currentUser: DEMO_USERS[0],
      activeOrgId: DEMO_ORGANIZATIONS[0].id,
      organizations: DEMO_ORGANIZATIONS,
      tunnels: DEMO_TUNNELS,
      tunnelEvents: DEMO_TUNNEL_EVENTS,
      connectors: DEMO_CONNECTORS,
      connectorEvents: DEMO_CONNECTOR_EVENTS,
      domains: DEMO_DOMAINS,
      domainChallenges: DEMO_DOMAIN_CHALLENGES,
      tunnelHostnames: DEMO_TUNNEL_HOSTNAMES,
      certificates: DEMO_CERTIFICATES,
      domainEvents: DEMO_DOMAIN_EVENTS,
      dnsRecords: DEMO_DNS_RECORDS,
      users: DEMO_USERS,
      invitations: DEMO_INVITATIONS,
      accessPolicies: DEMO_ACCESS_POLICIES,
      ipRules: DEMO_IP_RULES,
      rateLimits: DEMO_RATE_LIMITS,
      securityEvents: DEMO_SECURITY_EVENTS,
      auditLogs: DEMO_AUDIT_LOGS,
      apiTokens: DEMO_API_TOKENS,
      logs: DEMO_LOGS,
      notifications: DEMO_NOTIFICATIONS,
    });
    addToast({ title: 'Demo fixtures reset', description: 'Restored initial seed data.', variant: 'info' });
  }, [addToast]);

  const value = useMemo<AppStateContextValue>(
    () => ({
      apiStatus,
      wsStatus,
      wsDiagnostics,
      manualReconnectWs,
      backendVersion,
      apiError,
      isLoadingData,
      overviewAnalytics,
      connectorMonitoring,
      systemHealthComponents,
      fetchConnectorMonitoring,
      fetchSystemHealth,
      refreshBackendData: () => hydrateFromBackend(state.activeOrgId),
      isAuthenticated: state.isAuthenticated,
      currentUser: state.currentUser,
      activeOrg,
      organizations: state.organizations,
      tunnels: state.tunnels.filter((t) => t.organizationId === state.activeOrgId),
      allTunnels: state.tunnels,
      connectors: state.connectors
        .filter((c) => c.organizationId === state.activeOrgId)
        .map((c) => {
          const boundCount = state.tunnels.filter(
            (t) => t.organizationId === state.activeOrgId && t.connectorId === c.id,
          ).length;
          return { ...c, assignedTunnels: boundCount };
        }),
      domains: state.domains.filter((d) => d.organizationId === state.activeOrgId),
      domainChallenges: state.domainChallenges.filter((c) => c.organizationId === state.activeOrgId),
      tunnelHostnames: state.tunnelHostnames.filter((h) => h.organizationId === state.activeOrgId),
      certificates: state.certificates.filter((c) => c.organizationId === state.activeOrgId),
      domainEvents: state.domainEvents.filter((e) => e.organizationId === state.activeOrgId),
      domainProviderDiagnostics,
      dnsRecords: state.dnsRecords.filter((r) => r.organizationId === state.activeOrgId),
      users: state.users.filter((u) => u.organizationId === state.activeOrgId),
      invitations: state.invitations.filter((i) => i.organizationId === state.activeOrgId),
      myInvitations: state.invitations.filter(
        (i) =>
          (i.email || '').toLowerCase() === (state.currentUser?.email || '').toLowerCase() &&
          i.status === 'Pending',
      ),
      accessPolicies: state.accessPolicies.filter((p) => p.organizationId === state.activeOrgId),
      ipRules: state.ipRules.filter((r) => r.organizationId === state.activeOrgId),
      rateLimits: state.rateLimits.filter((r) => r.organizationId === state.activeOrgId),
      securityEvents: state.securityEvents.filter((e) => e.organizationId === state.activeOrgId),
      auditLogs: state.auditLogs.filter((a) => a.organizationId === state.activeOrgId),
      apiTokens: state.apiTokens.filter((t) => t.organizationId === state.activeOrgId),
      activeSessions,
      securityOverview,
      logs: state.logs.filter((l) => l.organizationId === state.activeOrgId),
      notifications: state.notifications,
      toasts,
      addToast,
      dismissToast,
      loginDemo,
      registerDemo,
      logout,
      switchOrganization,
      createOrganization,
      updateOrganization,
      deleteOrganization,
      transferOwnership,
      switchCurrentRole,
      createTunnel,
      updateTunnel,
      startTunnel,
      stopTunnel,
      restartTunnel,
      fetchTunnelEvents,
      toggleTunnelEnabled,
      deleteTunnel,
      addTunnelRoute,
      deleteTunnelRoute,
      registerConnector,
      createConnectorEnrollment,
      updateConnector,
      revokeConnector,
      rotateConnectorToken,
      deleteConnector,
      fetchConnectorEvents,
      simulateConnectorHeartbeat,
      createDomain,
      fetchDomainDetail,
      verifyDomain,
      deleteDomain,
      fetchDomainDnsRecords,
      createDnsRecord,
      updateDnsRecord,
      deleteDnsRecord,
      assignTunnelHostname,
      removeTunnelHostname,
      requestDomainCertificate,
      createAccessPolicy,
      updateAccessPolicy,
      toggleAccessPolicy,
      deleteAccessPolicy,
      fetchAccessPolicyEvents,
      evaluateAccessPolicy,
      createIpRule,
      updateIpRule,
      deleteIpRule,
      createRateLimitRule,
      updateRateLimitRule,
      toggleRateLimit,
      deleteRateLimitRule,
      inviteUser,
      inviteMember,
      resendInvitation,
      revokeInvitation,
      acceptInvitation,
      rejectInvitation,
      updateUserRole,
      removeUser,
      createApiToken,
      revokeApiToken,
      revokeSession,
      revokeOtherSessions,
      refreshSecurityData,
      markAllNotificationsRead,
      resetDemoData,
    }),
    [
      apiStatus,
      wsStatus,
      wsDiagnostics,
      manualReconnectWs,
      backendVersion,
      apiError,
      isLoadingData,
      overviewAnalytics,
      connectorMonitoring,
      systemHealthComponents,
      fetchConnectorMonitoring,
      fetchSystemHealth,
      hydrateFromBackend,
      state,
      activeOrg,
      domainProviderDiagnostics,
      activeSessions,
      securityOverview,
      toasts,
      addToast,
      dismissToast,
      loginDemo,
      registerDemo,
      logout,
      switchOrganization,
      createOrganization,
      updateOrganization,
      deleteOrganization,
      transferOwnership,
      switchCurrentRole,
      createTunnel,
      updateTunnel,
      startTunnel,
      stopTunnel,
      restartTunnel,
      fetchTunnelEvents,
      toggleTunnelEnabled,
      deleteTunnel,
      addTunnelRoute,
      deleteTunnelRoute,
      registerConnector,
      createConnectorEnrollment,
      updateConnector,
      revokeConnector,
      rotateConnectorToken,
      deleteConnector,
      fetchConnectorEvents,
      simulateConnectorHeartbeat,
      createDomain,
      fetchDomainDetail,
      verifyDomain,
      deleteDomain,
      fetchDomainDnsRecords,
      createDnsRecord,
      updateDnsRecord,
      deleteDnsRecord,
      assignTunnelHostname,
      removeTunnelHostname,
      requestDomainCertificate,
      createAccessPolicy,
      updateAccessPolicy,
      toggleAccessPolicy,
      deleteAccessPolicy,
      fetchAccessPolicyEvents,
      evaluateAccessPolicy,
      createIpRule,
      updateIpRule,
      deleteIpRule,
      createRateLimitRule,
      updateRateLimitRule,
      toggleRateLimit,
      deleteRateLimitRule,
      inviteUser,
      inviteMember,
      resendInvitation,
      revokeInvitation,
      acceptInvitation,
      rejectInvitation,
      updateUserRole,
      removeUser,
      createApiToken,
      revokeApiToken,
      revokeSession,
      revokeOtherSessions,
      refreshSecurityData,
      markAllNotificationsRead,
      resetDemoData,
    ],
  );

  return <AppStateContext.Provider value={value}>{children}</AppStateContext.Provider>;
};

export function useAppState(): AppStateContextValue {
  const ctx = useContext(AppStateContext);
  if (!ctx) throw new Error('useAppState must be used inside AppStateProvider');
  return ctx;
}
