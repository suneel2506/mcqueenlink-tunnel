export type Role = 'Super Admin' | 'Organization Admin' | 'Developer' | 'Viewer';

export type TunnelProtocol = 'HTTP' | 'HTTPS' | 'WebSocket' | 'HTTP/HTTPS' | 'TCP';

export type TunnelDesiredState = 'running' | 'stopped';

export type TunnelObservedState =
  | 'Configured'
  | 'Waiting for connector'
  | 'Pending'
  | 'Offline';

export type DnsReadinessStatus =
  | 'Pending DNS'
  | 'Domain Verified (Pending Relay)'
  | 'Unconfigured';

export type TunnelStatus =
  | 'Connected'
  | 'Disconnected'
  | 'Connecting'
  | 'Error'
  | 'Disabled'
  | TunnelObservedState;

export type ConnectorStatus =
  | 'Pending'
  | 'Online'
  | 'Offline'
  | 'Revoked'
  | 'Error'
  | 'Degraded'
  | 'Connecting';

export type ConnectorOS = 'Windows' | 'Linux';

export type ConnectorArch = 'amd64' | 'arm64';

export type ConnectorPlatform =
  | 'Linux amd64'
  | 'Linux arm64'
  | 'Windows amd64'
  | 'Debian Linux (amd64)'
  | 'Debian Linux (arm64)'
  | 'Windows (amd64)'
  | 'Windows'
  | 'Linux';

export type ConnectorSortField =
  | 'name'
  | 'createdAt'
  | 'lastSeenAt'
  | 'status'
  | 'assignedTunnels';

export type DomainStatus =
  | 'Pending Verification'
  | 'Verified'
  | 'DNS Misconfigured'
  | 'Active'
  | 'Disabled'
  | 'Error'
  | 'Verified (Demo)';

export type CertificateStatus =
  | 'Not Configured'
  | 'Pending'
  | 'Issued'
  | 'Active'
  | 'Renewal Required'
  | 'Expired'
  | 'Failed'
  | 'Issued (Simulated)'
  | 'Pending DNS'
  | 'Expiring Soon'
  | 'Not Provisioned';

export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'TXT' | 'MX' | 'SRV';

export type DnsValidationStatus =
  | 'Pending Check'
  | 'Valid'
  | 'Mismatch'
  | 'Unconfigured'
  | 'Provider Required';

export type DnsManagedBy = 'customer_instruction' | 'provider_managed';

export type LogLevel = 'INFO' | 'WARN' | 'ERROR' | 'DEBUG';

export type TeamAssignableRole = 'Organization Admin' | 'Developer' | 'Viewer';

export interface User {
  id: string;
  userId?: string;
  name: string;
  email: string;
  role: Role;
  status: 'Active' | 'Invited' | 'Suspended';
  isOwner?: boolean;
  joinedAt?: string;
  lastActive: string;
  mfaEnabled: boolean;
  organizationId: string;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  description?: string;
  avatarUrl?: string;
  plan:
    | 'Free Public Platform'
    | 'Free Community Workspace'
    | 'Self-Hosted Community'
    | 'Team Operations'
    | 'Enterprise Relay';
  region: string;
  status: 'Active' | 'Suspended';
  isPersonal?: boolean;
  ownerUserId?: string;
  role?: Role;
  createdAt: string;
  memberCount: number;
}

export interface OrganizationMember {
  id: string;
  userId: string;
  organizationId: string;
  name: string;
  email: string;
  role: Role;
  status: 'Active' | 'Invited' | 'Suspended';
  isOwner: boolean;
  mfaEnabled: boolean;
  joinedAt: string;
  lastActive: string;
}

export interface OrganizationDetail extends Organization {
  ownerName?: string;
  ownerEmail?: string;
  tunnelCount: number;
  connectorCount: number;
  domainCount: number;
  pendingInvites: number;
}

export type InvitationStatus = 'Pending' | 'Accepted' | 'Rejected' | 'Revoked' | 'Expired';

export interface OrganizationInvitation {
  id: string;
  organizationId: string;
  organizationName?: string;
  email: string;
  role: TeamAssignableRole;
  status: InvitationStatus;
  invitedByEmail: string;
  expiresAt: string;
  respondedAt?: string;
  createdAt: string;
  devInviteToken?: string;
}

export interface CreateOrganizationInput {
  name: string;
  description?: string;
  avatarUrl?: string;
  region?: string;
}

export interface UpdateOrganizationInput {
  name?: string;
  description?: string;
  avatarUrl?: string;
  region?: string;
}

export interface InvitationDecisionResult {
  invitation: OrganizationInvitation;
  organization?: Organization;
  message: string;
}

export interface TunnelRoute {
  id: string;
  hostname: string;
  pathPrefix: string;
  originAddress: string;
  enabled: boolean;
}

export interface Tunnel {
  id: string;
  organizationId: string;
  name: string;
  description?: string;
  connectorId: string;
  connectorName: string;
  hostname: string;
  domainId?: string;
  subdomain?: string;
  dnsReadinessStatus?: DnsReadinessStatus;
  localOrigin: string;
  serviceAddress?: string;
  servicePort?: number;
  servicePath?: string;
  protocol: TunnelProtocol;
  status: TunnelStatus;
  desiredState?: TunnelDesiredState;
  observedState?: TunnelObservedState;
  enabled: boolean;
  requests24h: number;
  bandwidthGb: number;
  errorRate: number;
  latencyMs: number;
  lastHeartbeat: string;
  lastConnectedAt?: string;
  startedAt?: string;
  stoppedAt?: string;
  restartedAt?: string;
  createdAt: string;
  updatedAt?: string;
  routes: TunnelRoute[];
}

export type TunnelEventType =
  | 'tunnel.created'
  | 'tunnel.updated'
  | 'tunnel.hostname_updated'
  | 'tunnel.connector_changed'
  | 'tunnel.start_requested'
  | 'tunnel.stop_requested'
  | 'tunnel.restart_requested'
  | 'tunnel.deleted';

export interface TunnelEvent {
  id: string;
  organizationId: string;
  tunnelId: string;
  actorId?: string;
  actorEmail: string;
  actorRole: Role;
  eventType: TunnelEventType;
  desiredState: TunnelDesiredState;
  observedState: TunnelObservedState;
  message: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface Connector {
  id: string;
  organizationId: string;
  name: string;
  description?: string;
  os?: ConnectorOS;
  arch?: ConnectorArch;
  platform: ConnectorPlatform;
  hostname?: string;
  version: string;
  transport: 'QUIC / TLS 1.3';
  status: ConnectorStatus;
  ipAddress: string;
  publicKeyId: string;
  tokenPrefix?: string;
  assignedTunnels: number;
  lastSeen: string;
  lastSeenAt?: string;
  lastHeartbeatAt?: string;
  heartbeatTimeoutSec?: number;
  registeredAt?: string;
  credentialIssuedAt?: string;
  credentialRotatedAt?: string;
  revokedAt?: string;
  revokedReason?: string;
  createdAt?: string;
  updatedAt?: string;
  cpuPercent?: number;
  memoryMb?: number;
  uptime?: string;
}

export interface ConnectorInstallExamples {
  notice: string;
  windowsCommand: string;
  windowsService: string;
  linuxCommand: string;
  linuxSystemd: string;
  windowsPowerShell: string;
  windowsServiceCmd: string;
  linuxShell: string;
  linuxSystemdUnit: string;
}

export interface ConnectorEnrollmentResult {
  connector: Connector;
  enrollmentId: string;
  enrollmentToken: string;
  tokenPrefix: string;
  expiresAt: string;
  installExamples: ConnectorInstallExamples;
  message?: string;
}

export interface ConnectorRotateTokenResult {
  connector: Connector;
  agentToken: string;
  tokenPrefix: string;
  rotatedAt: string;
  message: string;
}

export type ConnectorEventType =
  | 'connector.enrollment_created'
  | 'connector.enrolled'
  | 'connector.heartbeat'
  | 'connector.updated'
  | 'connector.token_rotated'
  | 'connector.revoked'
  | 'connector.deleted';

export interface ConnectorEvent {
  id: string;
  organizationId: string;
  connectorId: string;
  actorId?: string;
  actorEmail: string;
  actorRole: Role | 'Agent';
  eventType: ConnectorEventType | string;
  status: ConnectorStatus;
  message: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface CreateConnectorEnrollmentInput {
  name: string;
  description?: string;
  os: ConnectorOS;
  arch?: ConnectorArch;
  platform?: ConnectorPlatform;
}

export interface UpdateConnectorInput {
  name?: string;
  description?: string;
}

export interface AgentEnrollInput {
  enrollmentToken: string;
  organizationId?: string;
  connectorId?: string;
  os?: ConnectorOS;
  arch?: ConnectorArch;
  platform?: ConnectorPlatform;
  hostname?: string;
  version?: string;
  publicKeyId?: string;
}

export interface AgentEnrollResult {
  connector: Connector;
  agentToken: string;
  tokenPrefix: string;
  heartbeatIntervalSec: number;
  heartbeatTimeoutSec: number;
  message: string;
}

export interface AgentHeartbeatInput {
  organizationId?: string;
  connectorId?: string;
  os?: ConnectorOS;
  arch?: ConnectorArch;
  platform?: ConnectorPlatform;
  hostname?: string;
  version?: string;
}

export interface AgentHeartbeatResult {
  connector: Connector;
  status?: ConnectorStatus;
  recordedAt?: string;
  nextHeartbeatWithinSec?: number;
  serverTimestamp?: string;
  heartbeatTimeoutSec?: number;
  nextHeartbeatInSec?: number;
}

export interface Domain {
  id: string;
  organizationId: string;
  domainName: string;
  status: DomainStatus;
  verificationToken: string;
  certificateStatus: CertificateStatus;
  certificateExpiry: string;
  routedTunnels: number;
  createdAt: string;
  dnsProvider: string;
  providerMode?: 'manual' | 'provider_configured';
  dnsConfigured?: boolean;
  dnsStatusDetail?: string;
  verifiedAt?: string;
  lastCheckedAt?: string;
  lastVerificationError?: string;
  ownershipLockedAt?: string;
}

export interface DomainVerificationChallenge {
  id: string;
  organizationId: string;
  domainId: string;
  recordName: string;
  recordType: 'TXT';
  challengeValue: string;
  expiresAt: string;
  attemptCount: number;
  maxAttempts: number;
  lastAttemptAt?: string;
  lastError?: string;
  verifiedAt?: string;
  revokedAt?: string;
  createdAt: string;
}

export interface DnsRecord {
  id: string;
  organizationId: string;
  domainId: string;
  domainName: string;
  type: DnsRecordType;
  name: string;
  content: string;
  ttl: number;
  priority?: number;
  proxied: boolean;
  managedBy?: DnsManagedBy;
  validationStatus?: DnsValidationStatus;
  validationDetail?: string;
  lastCheckedAt?: string;
  createdAt?: string;
  syncState?: string;
  updatedAt: string;
}

export interface TunnelHostnameBinding {
  id: string;
  organizationId: string;
  tunnelId: string;
  tunnelName?: string;
  domainId: string;
  domainName?: string;
  subdomain: string;
  hostname: string;
  status: 'Pending DNS' | 'Configured' | 'Active' | 'DNS Misconfigured' | 'Disabled';
  isPrimary: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CertificateMetadata {
  id: string;
  organizationId: string;
  domainId: string;
  hostname: string;
  status: CertificateStatus;
  provider: string;
  issuer: string;
  subjectCommonName?: string;
  sanDomains?: string[];
  serialNumber?: string;
  renewalStatus: string;
  lastError?: string;
  issuedAt?: string;
  expiresAt?: string;
  lastCheckedAt?: string;
  createdAt: string;
  updatedAt: string;
  privateKeyStored: boolean;
}

export interface DomainEvent {
  id: string;
  organizationId: string;
  domainId: string;
  actorId?: string;
  actorEmail: string;
  actorRole: Role | 'System';
  eventType: string;
  status: DomainStatus | CertificateStatus | string;
  message: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface DomainProviderDiagnostics {
  dnsProviderMode: 'manual' | 'provider_configured' | string;
  dnsProviderConfigured: boolean;
  acmeProviderConfigured: boolean;
  acmeProviderName: string;
  notice: string;
}

export interface DomainDetail {
  domain: Domain;
  activeChallenge?: DomainVerificationChallenge | null;
  dnsRecords: DnsRecord[];
  hostnames: TunnelHostnameBinding[];
  certificates: CertificateMetadata[];
  events: DomainEvent[];
  providerDiagnostics: DomainProviderDiagnostics;
}

export interface DomainVerifyResult {
  domain: Domain;
  challenge?: DomainVerificationChallenge | null;
  verified: boolean;
  recordsObserved: string[];
  message: string;
  checkedAt: string;
}

export interface CreateDomainInput {
  domainName: string;
  dnsProvider?: string;
}

export interface CreateDnsRecordInput {
  type: DnsRecordType;
  name: string;
  content: string;
  ttl: number;
  priority?: number;
  proxied?: boolean;
}

export interface UpdateDnsRecordInput {
  type?: DnsRecordType;
  name?: string;
  content?: string;
  ttl?: number;
  priority?: number;
  proxied?: boolean;
}

export interface AssignTunnelHostnameInput {
  domainId: string;
  subdomain: string;
  isPrimary?: boolean;
}

export type PolicyAuthMode = 'public' | 'authenticated' | 'token' | 'idp_unavailable';
export type PolicyAction = 'allow' | 'deny' | 'require_auth';
export type ProtectionStatusLevel = 'Enforced' | 'Configured' | 'Simulated' | 'Unavailable';

export interface AccessPolicy {
  id: string;
  organizationId: string;
  tunnelId?: string;
  tunnelName?: string;
  name: string;
  description?: string;
  targetHostname?: string;
  authMode: PolicyAuthMode;
  action: PolicyAction | 'Allow' | 'Deny' | 'Require Auth';
  allowedIdentities: string[];
  requireOrgMembership: boolean;
  ipAllowCidrs: string[];
  ipDenyCidrs: string[];
  priority: number;
  enabled: boolean;
  createdByUserId?: string;
  createdByEmail?: string;
  enforcementStatus: ProtectionStatusLevel;
  createdAt: string;
  updatedAt?: string;
  identityScope?: string;
}

export interface AccessPolicyEvent {
  id: string;
  organizationId: string;
  policyId: string;
  actorId?: string;
  actorEmail: string;
  eventType: string;
  message: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface CreateAccessPolicyInput {
  tunnelId?: string;
  name: string;
  description?: string;
  targetHostname?: string;
  authMode: PolicyAuthMode;
  action: PolicyAction;
  allowedIdentities?: string[];
  requireOrgMembership?: boolean;
  ipAllowCidrs?: string[];
  ipDenyCidrs?: string[];
  priority?: number;
  enabled?: boolean;
}

export interface UpdateAccessPolicyInput {
  tunnelId?: string;
  name?: string;
  description?: string;
  targetHostname?: string;
  authMode?: PolicyAuthMode;
  action?: PolicyAction;
  allowedIdentities?: string[];
  requireOrgMembership?: boolean;
  ipAllowCidrs?: string[];
  ipDenyCidrs?: string[];
  priority?: number;
  enabled?: boolean;
}

export interface PolicyEvaluationRequest {
  tunnelId?: string;
  hostname?: string;
  sourceIp: string;
  authenticatedUser?: string;
  userEmail?: string;
  isOrgMember: boolean;
  hasValidToken: boolean;
  tokenScopeValid: boolean;
  authProvider?: '' | 'mcqueenlink' | 'token' | 'oidc' | 'saml';
  path?: string;
}

export interface PolicyEvaluationStep {
  stage: string;
  outcome: 'pass' | 'deny' | 'skip' | 'match' | 'unavailable';
  detail: string;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  decision: 'allow' | 'deny' | 'require_auth';
  reason: string;
  enforcementMode: 'enforced' | 'configured' | 'unavailable' | 'simulated';
  failClosed: boolean;
  matchedPolicyId?: string;
  matchedPolicyName?: string;
  matchedRule?: string;
  clientIp: string;
  resolvedIdentity?: string;
  idpStatus?: string;
  evaluatedSteps: PolicyEvaluationStep[];
}

export interface IpRule {
  id: string;
  organizationId: string;
  cidr: string;
  ipVersion: 4 | 6;
  mode: 'Allowlist' | 'Blocklist';
  description?: string;
  note: string;
  sortOrder: number;
  createdAt: string;
  updatedAt?: string;
  enabled: boolean;
}

export interface CreateIpRuleInput {
  cidr: string;
  mode: 'Allowlist' | 'Blocklist';
  description?: string;
  sortOrder?: number;
  enabled?: boolean;
}

export interface UpdateIpRuleInput {
  cidr?: string;
  mode?: 'Allowlist' | 'Blocklist';
  description?: string;
  sortOrder?: number;
  enabled?: boolean;
}

export type RateLimitScope = 'per_ip' | 'per_tunnel';
export type RateLimitAction = 'block_429' | 'log_only';

export interface RateLimitRule {
  id: string;
  organizationId: string;
  tunnelId?: string;
  tunnelName?: string;
  name: string;
  scope: RateLimitScope;
  pathPattern: string;
  requestsPerMinute: number;
  windowSec: number;
  burst: number;
  action: RateLimitAction | 'Throttle (429)' | 'Log Only';
  enabled: boolean;
  enforcementStatus: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface CreateRateLimitRuleInput {
  tunnelId?: string;
  name: string;
  scope: RateLimitScope;
  pathPattern?: string;
  requestsPerMinute: number;
  windowSec?: number;
  burst?: number;
  action: RateLimitAction;
  enabled?: boolean;
}

export interface UpdateRateLimitRuleInput {
  tunnelId?: string;
  name?: string;
  scope?: RateLimitScope;
  pathPattern?: string;
  requestsPerMinute?: number;
  windowSec?: number;
  burst?: number;
  action?: RateLimitAction;
  enabled?: boolean;
}

export interface SecurityEvent {
  id: string;
  organizationId?: string;
  actorId?: string;
  actorEmail?: string;
  category: 'auth' | 'policy' | 'ip_rule' | 'rate_limit' | 'api_token' | 'session' | 'idp' | string;
  severity: 'info' | 'warning' | 'critical' | 'High' | 'Medium' | 'Low';
  eventType: string;
  sourceIp: string;
  target: string;
  outcome: string;
  enforcementMode: 'enforced' | 'configured' | 'simulated' | 'unavailable';
  message: string;
  metadata?: Record<string, unknown>;
  timestamp: string;
  createdAt?: string;
}

export interface AuditLog {
  id: string;
  organizationId: string;
  actorId?: string;
  actorEmail?: string;
  actorRole?: Role;
  timestamp: string;
  createdAt?: string;
  actor: string;
  role: Role;
  action: string;
  target: string;
  correlationId?: string;
  sourceIp: string;
  metadata?: Record<string, unknown>;
}

export interface ApiToken {
  id: string;
  organizationId: string;
  userId?: string;
  name: string;
  tokenPrefix: string;
  prefix: string;
  scopes: string[];
  createdByEmail?: string;
  createdAt: string;
  expiresAt: string;
  lastUsedAt?: string;
  lastUsed: string;
  revokedAt?: string;
  status: 'Active' | 'Revoked' | 'Expired';
  revoked: boolean;
}

export interface CreateApiTokenInput {
  name: string;
  scopes: string[];
  expiresDays: number;
}

export interface CreateApiTokenResult {
  token: ApiToken;
  plaintextToken: string;
  notice: string;
}

export interface ActiveSession {
  id: string;
  familyId: string;
  ipAddress: string;
  userAgent: string;
  isCurrent: boolean;
  status: 'Active' | 'Revoked';
  createdAt: string;
  lastUsedAt?: string;
  expiresAt: string;
}

export interface ProtectionStatusItem {
  key: string;
  label: string;
  category: string;
  status: ProtectionStatusLevel;
  enforcementScope: string;
  summary: string;
}

export interface IdentityProviderStatus {
  mode: string;
  issuer?: string;
  status: 'Unavailable' | 'Configured';
  supportedAuthModes: string[];
  message: string;
}

export interface SecuritySummaryCounts {
  activePolicies: number;
  totalPolicies: number;
  enabledIpRules: number;
  enabledRateLimits: number;
  activeApiTokens: number;
  activeSessions: number;
  suspiciousAlerts7d: number;
}

export interface SecurityOverviewResponse {
  organizationId: string;
  summary: SecuritySummaryCounts;
  protectionMatrix: ProtectionStatusItem[];
  identityProvider: IdentityProviderStatus;
  recentSecurityEvents: SecurityEvent[];
  recentLogins: SecurityEvent[];
  suspiciousAlerts: SecurityEvent[];
  activeSessions: ActiveSession[];
  recentAuditEvents: AuditLog[];
}

export type LogCategory =
  | 'authentication'
  | 'organization'
  | 'tunnel'
  | 'connector'
  | 'domain_dns'
  | 'security'
  | 'api'
  | 'system';

export interface LogEntry {
  id: string;
  organizationId: string;
  tunnelId?: string;
  tunnelName?: string;
  connectorId?: string;
  connectorName?: string;
  actorId?: string;
  actorEmail?: string;
  sourceIp?: string;
  timestamp: string;
  level: LogLevel;
  category?: LogCategory;
  component: string;
  action?: string;
  correlationId: string;
  message: string;
  metadata?: Record<string, unknown>;
}

export interface TrafficPoint {
  time: string;
  requests: number;
  inboundMbps: number;
  outboundMbps: number;
  errors: number;
}

export interface StatusDistribution {
  code: string;
  label: string;
  count: number;
  color: string;
}

export interface NotificationItem {
  id: string;
  title: string;
  message: string;
  timestamp: string;
  read: boolean;
  category: 'tunnel' | 'connector' | 'security' | 'system';
}

export interface ApiMeta {
  mode: 'demo-fixture' | 'live-backend';
  timestamp: string;
  requestId: string;
  notice?: string;
}

export interface PaginationMeta {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}

export interface ApiResponse<T> {
  ok: boolean;
  data: T;
  pagination?: PaginationMeta;
  meta: ApiMeta;
  error?: {
    code: string;
    message: string;
    field?: string;
  };
}

export interface HealthStatus {
  status: 'healthy' | 'degraded';
  service: string;
  version: string;
  environment: string;
  database: 'connected' | 'unreachable' | 'unconfigured';
  redis?: string;
  websocket?: string;
  relay?: string;
  uptimeSec: number;
}

export interface OverviewAnalytics {
  organizationId: string;
  activeTunnels: number;
  totalTunnels: number;
  connectedAgents: number;
  totalAgents: number;
  totalRequests24h: number;
  bandwidthGb24h: number;
  failedRequests24h: number;
  averageErrorRate: number;
  averageLatencyMs: number;
  serverUptimeSec: number;
  generatedAt: string;
}

export type AnalyticsTimeRangePreset = '1h' | '24h' | '7d' | '30d' | 'custom';

export interface AnalyticsRangeWindow {
  rangeKey: AnalyticsTimeRangePreset | string;
  from: string;
  to: string;
}

export interface TrafficSeriesPoint {
  timestamp: string;
  time: string;
  requests: number;
  successfulRequests: number;
  failedRequests: number;
  bytesIn: number;
  bytesOut: number;
  inboundMbps: number;
  outboundMbps: number;
  errors: number;
}

export interface RequestMethodBucket {
  method: string;
  count: number;
}

export interface GeoTrafficBucket {
  region: string;
  requests: number;
}

export interface TrafficSummaryTotals {
  available: boolean;
  dataSource: 'relay_measurements' | 'relay_unavailable' | 'demo_fixture' | string;
  totalRequests: number;
  successfulRequests: number;
  failedRequests: number;
  bytesIn: number;
  bytesOut: number;
  bandwidthGb: number;
  errorRatePercent: number;
  averageLatencyMs: number;
  notice: string;
}

export interface TunnelTrafficSummary {
  tunnelId: string;
  tunnelName: string;
  hostname: string;
  protocol: string;
  desiredState: string;
  observedState: string;
  connectorId?: string;
  connectorName?: string;
  requests: number;
  successfulRequests: number;
  failedRequests: number;
  bytesIn: number;
  bytesOut: number;
  bandwidthGb: number;
  errorRatePercent: number;
  telemetryAvailable: boolean;
}

export interface Phase8AnalyticsOverview extends OverviewAnalytics {
  range: AnalyticsRangeWindow;
  onlineConnectors: number;
  totalConnectors: number;
  connectorAvailability: number;
  controlPlaneEventsCount: number;
  relayTraffic: TrafficSummaryTotals;
  requestTrends: TrafficSeriesPoint[];
  trafficTrends: TrafficSeriesPoint[];
  recentEvents: LogEntry[];
}

export interface TrafficAnalyticsData {
  organizationId: string;
  range: AnalyticsRangeWindow;
  tunnelId?: string;
  summary: TrafficSummaryTotals;
  series: TrafficSeriesPoint[];
  statusDistribution: StatusDistribution[];
  methodDistribution: RequestMethodBucket[];
  perTunnelUsage: TunnelTrafficSummary[];
  organizationUsage: {
    organizationId: string;
    configuredTunnels: number;
    measuredRequests: number;
    measuredBytesIn: number;
    measuredBytesOut: number;
    bandwidthGb: number;
    telemetryAvailable: boolean;
  };
  geoAnalytics: {
    available: boolean;
    source: string;
    notice: string;
    regions: GeoTrafficBucket[];
  };
  generatedAt: string;
}

export interface TunnelAnalyticsData {
  organizationId: string;
  range: AnalyticsRangeWindow;
  telemetryState: 'available' | 'unavailable' | string;
  notice: string;
  totalTunnels: number;
  activeTunnels: number;
  tunnels: TunnelTrafficSummary[];
  generatedAt: string;
}

export interface ConnectorHeartbeatRecord {
  id: string;
  organizationId: string;
  connectorId: string;
  connectorName?: string;
  status: string;
  previousStatus?: string;
  eventKind: 'heartbeat' | 'offline_transition' | 'reconnected' | 'enrolled' | 'revoked' | string;
  version?: string;
  os?: string;
  hostname?: string;
  sourceIp?: string;
  recordedAt: string;
}

export interface ConnectorMonitoringItem {
  connectorId: string;
  name: string;
  os: string;
  arch: string;
  platform: string;
  version: string;
  status: ConnectorStatus | string;
  hostname?: string;
  ipAddress?: string;
  assignedTunnels: number;
  heartbeatTimeoutSec: number;
  lastHeartbeatAt?: string;
  lastSeen: string;
  offlineTransitions: number;
  reconnectionEvents: number;
  heartbeatCount: number;
}

export interface ConnectorMonitoringData {
  organizationId: string;
  range: AnalyticsRangeWindow;
  heartbeatTimeoutSec: number;
  totalConnectors: number;
  onlineConnectors: number;
  offlineConnectors: number;
  pendingConnectors: number;
  revokedConnectors: number;
  availabilityPercent: number;
  connectors: ConnectorMonitoringItem[];
  heartbeatHistory: ConnectorHeartbeatRecord[];
  offlineTransitions: number;
  reconnectionEvents: number;
  resourceStatsNotice: string;
  generatedAt: string;
}

export type ComponentHealthStatus =
  | 'Operational'
  | 'Degraded'
  | 'Offline'
  | 'Not configured'
  | 'Unknown';

export interface ComponentHealthItem {
  key: string;
  name: string;
  status: ComponentHealthStatus;
  detail: string;
  checkedAt: string;
}

export interface SystemHealthComponentsData {
  overallStatus: ComponentHealthStatus;
  service: string;
  version: string;
  environment: string;
  uptimeSec: number;
  components: ComponentHealthItem[];
  checkedAt: string;
}

export type ApiConnectionStatus = 'checking' | 'connected' | 'demo-fallback' | 'error';

export type WSEventType =
  | 'system.connected'
  | 'tunnel.status'
  | 'connector.health'
  | 'traffic.update'
  | 'notification.created'
  | 'log.entry'
  | 'security.event'
  | 'dashboard.refresh';

export interface WSDiagnostics {
  state: 'disconnected' | 'connecting' | 'connected';
  reconnectAttempts: number;
  lastConnectedAt?: string;
  lastEventAt?: string;
  lastEventType?: string;
  lastError?: string;
}

export interface WSEvent<T = unknown> {
  version: string;
  type: WSEventType;
  organizationId: string;
  timestamp: string;
  payload: T;
}

export interface CreateTunnelInput {
  id?: string;
  name: string;
  description?: string;
  connectorId: string;
  hostname: string;
  domainId?: string;
  subdomain?: string;
  localOrigin: string;
  serviceAddress?: string;
  servicePort?: number;
  servicePath?: string;
  protocol: TunnelProtocol;
  desiredState?: TunnelDesiredState;
  enabled: boolean;
}

export interface UpdateTunnelInput {
  name?: string;
  description?: string;
  connectorId?: string;
  hostname?: string;
  domainId?: string;
  subdomain?: string;
  localOrigin?: string;
  serviceAddress?: string;
  servicePort?: number;
  servicePath?: string;
  protocol?: TunnelProtocol;
  desiredState?: TunnelDesiredState;
  enabled?: boolean;
  status?: TunnelStatus;
}

export interface ToastMessage {
  id: string;
  title: string;
  description?: string;
  variant: 'success' | 'error' | 'info' | 'warning';
}

// Phase 2 Customer Authentication Contracts
export type AuthMode = 'live' | 'demo' | 'anonymous';

export interface AuthUser {
  id: string;
  name: string;
  email: string;
  role: Role;
  status: 'Active' | 'Invited' | 'Suspended';
  emailVerified: boolean;
  emailVerifiedAt?: string;
  mfaEnabled: boolean;
  organizationId: string;
  lastActive: string;
  createdAt?: string;
}

export interface AuthMembership {
  organizationId: string;
  organizationName: string;
  slug: string;
  role: Role;
  plan: string;
}

export interface RegisterPayload {
  fullName: string;
  email: string;
  password: string;
  confirmPassword: string;
  workspaceName?: string;
  acceptTerms: boolean;
}

export interface RegisterResult {
  user: AuthUser;
  organization: Organization;
  emailVerificationRequired: boolean;
  message: string;
  devVerificationToken?: string;
}

export interface AuthSessionData {
  accessToken: string;
  tokenType: string;
  expiresInSeconds: number;
  user: AuthUser;
  organizations: Organization[];
}

export interface MeData {
  user: AuthUser;
  organizations: Organization[];
  memberships: AuthMembership[];
  authMethod: string;
}

export interface VerifyEmailResult {
  verified: boolean;
  email: string;
  message: string;
}

export interface ForgotPasswordResult {
  submitted: boolean;
  message: string;
  devResetToken?: string;
}

export interface ResetPasswordPayload {
  token: string;
  password: string;
  confirmPassword: string;
}

export interface ResetPasswordResult {
  reset: boolean;
  message: string;
}
