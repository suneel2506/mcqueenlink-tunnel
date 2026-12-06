import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  History,
  KeyRound,
  Laptop,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { DEMO_SECURITY_OVERVIEW_META } from '../../services/demoFixtures';
import type {
  AccessPolicy,
  AccessPolicyEvent,
  IpRule,
  PolicyAction,
  PolicyAuthMode,
  PolicyEvaluationResult,
  RateLimitAction,
  RateLimitRule,
  RateLimitScope,
} from '../../types';
import {
  normalizePolicyAction,
  normalizePolicyAuthMode,
  normalizeRateLimitAction,
  parseAndNormalizeCIDR,
  validateAccessPolicyInput,
  validateCIDRListInput,
  validateIpRuleInput,
  validateRateLimitRuleInput,
} from '../../utils/securityPolicies';
import { hasPermission } from '../../utils/tunnelState';
import { ApiTokensPanel } from '../../components/security/ApiTokensPanel';
import {
  ApiErrorBanner,
  Button,
  DemoNoticeStrip,
  EmptyState,
  HonestNote,
  LoadingRows,
  Panel,
} from '../../components/ui/Primitives';
import { ConfirmDialog, Modal } from '../../components/ui/Modal';

export type SecurityTab =
  | 'overview'
  | 'policies'
  | 'ip'
  | 'ratelimit'
  | 'tokens'
  | 'sessions'
  | 'events'
  | 'audit';

interface SecurityPageProps {
  initialTab?: SecurityTab;
}

function formatIsoCompact(raw?: string): string {
  if (!raw) return '—';
  if (raw.length <= 19 && !raw.includes('T')) return raw;
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) return raw;
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function summarizeUserAgent(ua: string): string {
  const browser = ua.includes('Firefox/')
    ? 'Firefox'
    : ua.includes('Edg/')
      ? 'Edge'
      : ua.includes('Chrome/')
        ? 'Chrome'
        : ua.includes('Safari/')
          ? 'Safari'
          : ua.includes('curl/')
            ? 'curl CLI'
            : 'HTTP Client';
  const os = ua.includes('Linux')
    ? 'Linux'
    : ua.includes('Windows')
      ? 'Windows'
      : ua.includes('Mac OS') || ua.includes('Macintosh')
        ? 'macOS'
        : ua.includes('Android')
          ? 'Android'
          : ua.includes('iPhone') || ua.includes('iPad')
            ? 'iOS'
            : 'Unknown OS';
  return `${browser} · ${os}`;
}

function ProtectionBadge({ status }: { status: 'Enforced' | 'Configured' | 'Simulated' | 'Unavailable' }) {
  const tone =
    status === 'Enforced'
      ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
      : status === 'Configured'
        ? 'border-cyan-500/35 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300'
        : status === 'Unavailable'
          ? 'border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300'
          : 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300';

  const Icon =
    status === 'Enforced'
      ? CheckCircle2
      : status === 'Configured'
        ? ShieldCheck
        : status === 'Unavailable'
          ? ShieldAlert
          : AlertTriangle;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-mono font-semibold whitespace-nowrap ${tone}`}
    >
      <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />
      <span>{status}</span>
    </span>
  );
}

export const SecurityPage: React.FC<SecurityPageProps> = ({ initialTab = 'overview' }) => {
  const {
    apiStatus,
    apiError,
    isLoadingData,
    currentUser,
    tunnels,
    securityOverview,
    accessPolicies,
    ipRules,
    rateLimits,
    apiTokens,
    activeSessions,
    securityEvents,
    auditLogs,
    refreshSecurityData,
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
    revokeSession,
    revokeOtherSessions,
  } = useAppState();

  const [tab, setTab] = useState<SecurityTab>(initialTab);
  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const canWriteSecurity = hasPermission(currentUser.role, 'security:write');
  const isLive = apiStatus === 'connected';

  // Policy Filters & CRUD State
  const [policySearch, setPolicySearch] = useState('');
  const [policyAuthFilter, setPolicyAuthFilter] = useState<'all' | PolicyAuthMode>('all');
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<AccessPolicy | null>(null);
  const [polName, setPolName] = useState('');
  const [polDesc, setPolDesc] = useState('');
  const [polTunnelId, setPolTunnelId] = useState('');
  const [polHost, setPolHost] = useState('');
  const [polAuthMode, setPolAuthMode] = useState<PolicyAuthMode>('authenticated');
  const [polAction, setPolAction] = useState<PolicyAction>('require_auth');
  const [polPriority, setPolPriority] = useState(100);
  const [polIdentities, setPolIdentities] = useState('*@mcqueenlink.local');
  const [polRequireMembership, setPolRequireMembership] = useState(true);
  const [polAllowCidrs, setPolAllowCidrs] = useState('');
  const [polDenyCidrs, setPolDenyCidrs] = useState('');
  const [polEnabled, setPolEnabled] = useState(true);
  const [polError, setPolError] = useState('');
  const [polSaving, setPolSaving] = useState(false);
  const [deletePolicyTarget, setDeletePolicyTarget] = useState<AccessPolicy | null>(null);

  // Policy Events Modal State
  const [policyHistoryTarget, setPolicyHistoryTarget] = useState<AccessPolicy | null>(null);
  const [policyEventsList, setPolicyEventsList] = useState<AccessPolicyEvent[]>([]);
  const [policyEventsLoading, setPolicyEventsLoading] = useState(false);

  // Policy Evaluation Tester Modal State
  const [evalModalOpen, setEvalModalOpen] = useState(false);
  const [evalTunnelId, setEvalTunnelId] = useState('');
  const [evalHostname, setEvalHostname] = useState('app.mcqueen-demo.internal');
  const [evalSourceIp, setEvalSourceIp] = useState('192.168.10.25');
  const [evalProvider, setEvalProvider] = useState<'' | 'mcqueenlink' | 'token' | 'oidc' | 'saml'>('mcqueenlink');
  const [evalEmail, setEvalEmail] = useState(currentUser.email);
  const [evalOrgMember, setEvalOrgMember] = useState(true);
  const [evalHasToken, setEvalHasToken] = useState(false);
  const [evalTokenScopeValid, setEvalTokenScopeValid] = useState(true);
  const [evalResult, setEvalResult] = useState<PolicyEvaluationResult | null>(null);
  const [evalRunning, setEvalRunning] = useState(false);

  // IP Rules Filter & CRUD State
  const [ipModeFilter, setIpModeFilter] = useState<'All' | 'Allowlist' | 'Blocklist'>('All');
  const [ipModalOpen, setIpModalOpen] = useState(false);
  const [editingIpRule, setEditingIpRule] = useState<IpRule | null>(null);
  const [ipCidr, setIpCidr] = useState('');
  const [ipMode, setIpMode] = useState<'Allowlist' | 'Blocklist'>('Allowlist');
  const [ipSortOrder, setIpSortOrder] = useState(100);
  const [ipDescription, setIpDescription] = useState('');
  const [ipEnabled, setIpEnabled] = useState(true);
  const [ipError, setIpError] = useState('');
  const [ipSaving, setIpSaving] = useState(false);
  const [deleteIpTarget, setDeleteIpTarget] = useState<IpRule | null>(null);

  // Rate Limits CRUD State
  const [rlModalOpen, setRlModalOpen] = useState(false);
  const [editingRl, setEditingRl] = useState<RateLimitRule | null>(null);
  const [rlName, setRlName] = useState('');
  const [rlScope, setRlScope] = useState<RateLimitScope>('per_ip');
  const [rlTunnelId, setRlTunnelId] = useState('');
  const [rlPath, setRlPath] = useState('/*');
  const [rlLimit, setRlLimit] = useState(120);
  const [rlWindowSec, setRlWindowSec] = useState(60);
  const [rlBurst, setRlBurst] = useState(30);
  const [rlAction, setRlAction] = useState<RateLimitAction>('block_429');
  const [rlEnabled, setRlEnabled] = useState(true);
  const [rlError, setRlError] = useState('');
  const [rlSaving, setRlSaving] = useState(false);
  const [deleteRlTarget, setDeleteRlTarget] = useState<RateLimitRule | null>(null);

  // Sessions State
  const [revokeSessionTargetId, setRevokeSessionTargetId] = useState<string | null>(null);
  const [revokeOthersConfirm, setRevokeOthersConfirm] = useState(false);

  // Security Events Filters
  const [eventSearch, setEventSearch] = useState('');
  const [eventCategoryFilter, setEventCategoryFilter] = useState('all');
  const [eventSeverityFilter, setEventSeverityFilter] = useState('all');

  // Audit Log Filters
  const [auditSearch, setAuditSearch] = useState('');
  const [auditActionFilter, setAuditActionFilter] = useState('all');

  const tabs: Array<{ id: SecurityTab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'policies', label: `Access Policies (${accessPolicies.length})` },
    { id: 'ip', label: `IP Rules (${ipRules.length})` },
    { id: 'ratelimit', label: `Rate Limits (${rateLimits.length})` },
    { id: 'tokens', label: `API Tokens (${apiTokens.length})` },
    { id: 'sessions', label: `Sessions (${activeSessions.length})` },
    { id: 'events', label: 'Security Events' },
    { id: 'audit', label: 'Audit Logs' },
  ];

  // Derived Security Overview data
  const overviewSummary = useMemo(() => {
    if (securityOverview?.summary) return securityOverview.summary;
    return {
      activePolicies: accessPolicies.filter((p) => p.enabled).length,
      totalPolicies: accessPolicies.length,
      enabledIpRules: ipRules.filter((r) => r.enabled).length,
      enabledRateLimits: rateLimits.filter((r) => r.enabled).length,
      activeApiTokens: apiTokens.filter((t) => (t.status ? t.status === 'Active' : !t.revoked)).length,
      activeSessions: activeSessions.filter((s) => s.status === 'Active').length,
      suspiciousAlerts7d: securityEvents.filter(
        (e) => e.severity === 'warning' || e.severity === 'critical' || e.severity === 'High',
      ).length,
    };
  }, [securityOverview, accessPolicies, ipRules, rateLimits, apiTokens, activeSessions, securityEvents]);

  const protectionMatrix = securityOverview?.protectionMatrix || DEMO_SECURITY_OVERVIEW_META.protectionMatrix;
  const idpStatus = securityOverview?.identityProvider || DEMO_SECURITY_OVERVIEW_META.identityProvider;

  const recentLogins = useMemo(() => {
    if (securityOverview?.recentLogins && securityOverview.recentLogins.length > 0) {
      return securityOverview.recentLogins;
    }
    return securityEvents.filter((e) => e.category === 'auth' || e.eventType.startsWith('auth.')).slice(0, 6);
  }, [securityOverview, securityEvents]);

  const suspiciousAlerts = useMemo(() => {
    if (securityOverview?.suspiciousAlerts && securityOverview.suspiciousAlerts.length > 0) {
      return securityOverview.suspiciousAlerts;
    }
    return securityEvents
      .filter((e) => e.severity === 'warning' || e.severity === 'critical' || e.severity === 'High' || e.severity === 'Medium')
      .slice(0, 6);
  }, [securityOverview, securityEvents]);

  const filteredPolicies = useMemo(() => {
    const q = policySearch.trim().toLowerCase();
    return [...accessPolicies]
      .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))
      .filter((p) => {
        if (policyAuthFilter !== 'all' && normalizePolicyAuthMode(p) !== policyAuthFilter) return false;
        if (!q) return true;
        return (
          p.name.toLowerCase().includes(q) ||
          (p.targetHostname || '').toLowerCase().includes(q) ||
          (p.tunnelName || '').toLowerCase().includes(q) ||
          (p.description || '').toLowerCase().includes(q)
        );
      });
  }, [accessPolicies, policySearch, policyAuthFilter]);

  const sortedIpRules = useMemo(() => {
    return [...ipRules]
      .sort((a, b) => (a.sortOrder ?? 100) - (b.sortOrder ?? 100))
      .filter((r) => ipModeFilter === 'All' || r.mode === ipModeFilter);
  }, [ipRules, ipModeFilter]);

  const cidrLiveCheck = useMemo(() => parseAndNormalizeCIDR(ipCidr), [ipCidr]);

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    return securityEvents.filter((ev) => {
      if (eventCategoryFilter !== 'all' && ev.category !== eventCategoryFilter) return false;
      if (eventSeverityFilter !== 'all' && ev.severity.toLowerCase() !== eventSeverityFilter) return false;
      if (!q) return true;
      return (
        ev.eventType.toLowerCase().includes(q) ||
        ev.message.toLowerCase().includes(q) ||
        ev.sourceIp.toLowerCase().includes(q) ||
        ev.target.toLowerCase().includes(q) ||
        (ev.actorEmail || '').toLowerCase().includes(q)
      );
    });
  }, [securityEvents, eventSearch, eventCategoryFilter, eventSeverityFilter]);

  const auditActions = useMemo(() => {
    const set = new Set<string>();
    auditLogs.forEach((a) => set.add(a.action));
    return ['all', ...Array.from(set)];
  }, [auditLogs]);

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((a) => {
      if (auditActionFilter !== 'all' && a.action !== auditActionFilter) return false;
      if (!q) return true;
      return (
        a.actor.toLowerCase().includes(q) ||
        a.action.toLowerCase().includes(q) ||
        a.target.toLowerCase().includes(q) ||
        a.sourceIp.toLowerCase().includes(q) ||
        (a.correlationId || '').toLowerCase().includes(q)
      );
    });
  }, [auditLogs, auditSearch, auditActionFilter]);

  // Handlers
  const openCreatePolicyModal = () => {
    setEditingPolicy(null);
    setPolName('');
    setPolDesc('');
    setPolTunnelId('');
    setPolHost('');
    setPolAuthMode('authenticated');
    setPolAction('require_auth');
    setPolPriority(100);
    setPolIdentities('*@mcqueenlink.local');
    setPolRequireMembership(true);
    setPolAllowCidrs('');
    setPolDenyCidrs('');
    setPolEnabled(true);
    setPolError('');
    setPolicyModalOpen(true);
  };

  const openEditPolicyModal = (pol: AccessPolicy) => {
    setEditingPolicy(pol);
    setPolName(pol.name);
    setPolDesc(pol.description || '');
    setPolTunnelId(pol.tunnelId || '');
    setPolHost(pol.targetHostname || '');
    setPolAuthMode(normalizePolicyAuthMode(pol));
    setPolAction(normalizePolicyAction(pol.action));
    setPolPriority(pol.priority ?? 100);
    setPolIdentities((pol.allowedIdentities || []).join(', '));
    setPolRequireMembership(pol.requireOrgMembership);
    setPolAllowCidrs((pol.ipAllowCidrs || []).join('\n'));
    setPolDenyCidrs((pol.ipDenyCidrs || []).join('\n'));
    setPolEnabled(pol.enabled);
    setPolError('');
    setPolicyModalOpen(true);
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const allowCidrsCheck = validateCIDRListInput(polAllowCidrs);
    if (!allowCidrsCheck.valid) {
      setPolError(allowCidrsCheck.error || 'Invalid allowlist CIDR.');
      return;
    }
    const denyCidrsCheck = validateCIDRListInput(polDenyCidrs);
    if (!denyCidrsCheck.valid) {
      setPolError(denyCidrsCheck.error || 'Invalid denylist CIDR.');
      return;
    }
    const allowedIdentities = polIdentities
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    const payload = {
      tunnelId: polTunnelId || undefined,
      name: polName.trim(),
      description: polDesc.trim() || undefined,
      targetHostname: polHost.trim() || undefined,
      authMode: polAuthMode,
      action: polAction,
      allowedIdentities,
      requireOrgMembership: polRequireMembership,
      ipAllowCidrs: allowCidrsCheck.cidrs,
      ipDenyCidrs: denyCidrsCheck.cidrs,
      priority: Number(polPriority),
      enabled: polEnabled,
    };
    const check = validateAccessPolicyInput(payload);
    if (!check.valid) {
      setPolError(Object.values(check.errors)[0] || 'Invalid access policy settings.');
      return;
    }

    setPolSaving(true);
    setPolError('');
    try {
      const saved = editingPolicy
        ? await updateAccessPolicy(editingPolicy.id, {
            ...payload,
            tunnelId: polTunnelId,
          })
        : await createAccessPolicy(payload);
      if (saved) {
        setPolicyModalOpen(false);
      }
    } finally {
      setPolSaving(false);
    }
  };

  const handleOpenPolicyHistory = async (pol: AccessPolicy) => {
    setPolicyHistoryTarget(pol);
    setPolicyEventsLoading(true);
    try {
      const list = await fetchAccessPolicyEvents(pol.id);
      setPolicyEventsList(list);
    } finally {
      setPolicyEventsLoading(false);
    }
  };

  const handleRunEvaluator = async (e: React.FormEvent) => {
    e.preventDefault();
    setEvalRunning(true);
    try {
      const res = await evaluateAccessPolicy({
        tunnelId: evalTunnelId || undefined,
        hostname: evalHostname.trim() || undefined,
        sourceIp: evalSourceIp.trim(),
        authenticatedUser: evalEmail.trim() || undefined,
        userEmail: evalEmail.trim() || undefined,
        isOrgMember: evalOrgMember,
        hasValidToken: evalHasToken,
        tokenScopeValid: evalTokenScopeValid,
        authProvider: evalProvider,
      });
      if (res) {
        setEvalResult(res);
      }
    } finally {
      setEvalRunning(false);
    }
  };

  const openCreateIpModal = () => {
    setEditingIpRule(null);
    setIpCidr('');
    setIpMode('Allowlist');
    setIpSortOrder(100);
    setIpDescription('');
    setIpEnabled(true);
    setIpError('');
    setIpModalOpen(true);
  };

  const openEditIpModal = (rule: IpRule) => {
    setEditingIpRule(rule);
    setIpCidr(rule.cidr);
    setIpMode(rule.mode);
    setIpSortOrder(rule.sortOrder ?? 100);
    setIpDescription(rule.description || rule.note || '');
    setIpEnabled(rule.enabled);
    setIpError('');
    setIpModalOpen(true);
  };

  const handleSaveIpRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateIpRuleInput({
      cidr: ipCidr,
      mode: ipMode,
      sortOrder: Number(ipSortOrder),
      description: ipDescription,
      enabled: ipEnabled,
    });
    if (!check.valid || !check.normalizedCidr) {
      setIpError(Object.values(check.errors)[0] || 'Invalid IP rule.');
      return;
    }
    setIpSaving(true);
    setIpError('');
    try {
      const saved = editingIpRule
        ? await updateIpRule(editingIpRule.id, {
            cidr: check.normalizedCidr,
            mode: ipMode,
            sortOrder: Number(ipSortOrder),
            description: ipDescription.trim() || undefined,
            enabled: ipEnabled,
          })
        : await createIpRule({
            cidr: check.normalizedCidr,
            mode: ipMode,
            sortOrder: Number(ipSortOrder),
            description: ipDescription.trim() || undefined,
            enabled: ipEnabled,
          });
      if (saved) {
        setIpModalOpen(false);
      }
    } finally {
      setIpSaving(false);
    }
  };

  const openCreateRlModal = () => {
    setEditingRl(null);
    setRlName('');
    setRlScope('per_ip');
    setRlTunnelId('');
    setRlPath('/*');
    setRlLimit(120);
    setRlWindowSec(60);
    setRlBurst(30);
    setRlAction('block_429');
    setRlEnabled(true);
    setRlError('');
    setRlModalOpen(true);
  };

  const openEditRlModal = (rule: RateLimitRule) => {
    setEditingRl(rule);
    setRlName(rule.name);
    setRlScope(rule.scope || 'per_ip');
    setRlTunnelId(rule.tunnelId || '');
    setRlPath(rule.pathPattern || '/*');
    setRlLimit(rule.requestsPerMinute);
    setRlWindowSec(rule.windowSec || 60);
    setRlBurst(rule.burst || 20);
    setRlAction(normalizeRateLimitAction(rule.action));
    setRlEnabled(rule.enabled);
    setRlError('');
    setRlModalOpen(true);
  };

  const handleSaveRateLimit = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload = {
      name: rlName.trim(),
      scope: rlScope,
      tunnelId: rlTunnelId || undefined,
      pathPattern: rlPath.trim() || '/*',
      requestsPerMinute: Number(rlLimit),
      windowSec: Number(rlWindowSec),
      burst: Number(rlBurst),
      action: rlAction,
      enabled: rlEnabled,
    };
    const check = validateRateLimitRuleInput(payload);
    if (!check.valid) {
      setRlError(Object.values(check.errors)[0] || 'Invalid rate limit settings.');
      return;
    }
    setRlSaving(true);
    setRlError('');
    try {
      const saved = editingRl
        ? await updateRateLimitRule(editingRl.id, { ...payload, tunnelId: rlTunnelId })
        : await createRateLimitRule(payload);
      if (saved) {
        setRlModalOpen(false);
      }
    } finally {
      setRlSaving(false);
    }
  };

  const otherActiveSessionsCount = activeSessions.filter((s) => !s.isCurrent).length;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Security &amp; Access Control
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Access policies, IPv4/IPv6 CIDR rules, Control API rate limits, scoped API tokens, active sessions, and immutable audit logs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void refreshSecurityData()}
            disabled={isLoadingData}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoadingData ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </Button>
          <Button variant="secondary" size="sm" onClick={() => setEvalModalOpen(true)}>
            <FlaskConical className="w-3.5 h-3.5" />
            <span>Test Policy Evaluator</span>
          </Button>
          {tab === 'policies' && (
            <Button size="sm" disabled={!canWriteSecurity} onClick={openCreatePolicyModal}>
              <Plus className="w-3.5 h-3.5" />
              <span>New Access Policy</span>
            </Button>
          )}
          {tab === 'ip' && (
            <Button size="sm" disabled={!canWriteSecurity} onClick={openCreateIpModal}>
              <Plus className="w-3.5 h-3.5" />
              <span>Add IP Rule</span>
            </Button>
          )}
          {tab === 'ratelimit' && (
            <Button size="sm" disabled={!canWriteSecurity} onClick={openCreateRlModal}>
              <Plus className="w-3.5 h-3.5" />
              <span>Add Rate Limit</span>
            </Button>
          )}
          {tab === 'sessions' && (
            <Button
              variant="danger"
              size="sm"
              disabled={otherActiveSessionsCount === 0}
              onClick={() => setRevokeOthersConfirm(true)}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Revoke Other Sessions ({otherActiveSessionsCount})</span>
            </Button>
          )}
        </div>
      </div>

      {apiError && <ApiErrorBanner message={apiError} onRetry={() => void refreshSecurityData()} />}

      {!isLive && (
        <DemoNoticeStrip
          title="Local Preview Mode"
          detail="Policy evaluation and inventory below use local preview data. Connect the Go + PostgreSQL backend to enforce Control Plane rate limits, SHA-256 API tokens, session invalidation, and immutable PostgreSQL audit triggers."
        />
      )}

      {/* Navigation Tabs */}
      <div
        role="tablist"
        aria-label="Security & Access Control sections"
        className="flex flex-wrap gap-1 p-1 rounded-xl bg-slate-200/75 dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 w-fit max-w-full"
      >
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-lg cursor-pointer whitespace-nowrap shrink-0 ${
              tab === t.id
                ? 'bg-white dark:bg-[#192642] text-slate-900 dark:text-white shadow-2xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: OVERVIEW */}
      {tab === 'overview' && (
        <div className="space-y-6">
          {/* KPI Summary Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            {[
              { label: 'Active Policies', value: `${overviewSummary.activePolicies} / ${overviewSummary.totalPolicies}`, tabTarget: 'policies' as SecurityTab },
              { label: 'IP CIDR Rules', value: String(overviewSummary.enabledIpRules), tabTarget: 'ip' as SecurityTab },
              { label: 'Rate Limit Rules', value: String(overviewSummary.enabledRateLimits), tabTarget: 'ratelimit' as SecurityTab },
              { label: 'Active API Tokens', value: String(overviewSummary.activeApiTokens), tabTarget: 'tokens' as SecurityTab },
              { label: 'Active Sessions', value: String(overviewSummary.activeSessions), tabTarget: 'sessions' as SecurityTab },
              { label: 'Security Alerts (7d)', value: String(overviewSummary.suspiciousAlerts7d), tabTarget: 'events' as SecurityTab },
            ].map((kpi) => (
              <button
                key={kpi.label}
                type="button"
                onClick={() => setTab(kpi.tabTarget)}
                className="text-left p-4 rounded-xl bg-white dark:bg-[#0E1628]/92 border border-slate-200 dark:border-slate-800/90 hover:border-orange-500/50 transition-colors cursor-pointer"
              >
                <p className="text-xs text-slate-500 dark:text-slate-400 truncate">{kpi.label}</p>
                <p className="mt-1.5 font-mono text-xl font-bold tabular-nums text-slate-900 dark:text-white">
                  {kpi.value}
                </p>
              </button>
            ))}
          </div>

          {/* Honest External Identity Provider Status Banner */}
          <Panel className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-lg border border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400 shrink-0">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="font-display text-sm font-bold text-slate-900 dark:text-white">
                    External Identity Provider Adapter (OIDC / SAML)
                  </h2>
                  <ProtectionBadge status={idpStatus.status === 'Configured' ? 'Enforced' : 'Unavailable'} />
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-300 leading-relaxed max-w-3xl">
                  {idpStatus.message}
                </p>
              </div>
            </div>
            <div className="text-xs font-mono text-slate-500 dark:text-slate-400 shrink-0">
              Active modes: {idpStatus.supportedAuthModes.join(', ')}
            </div>
          </Panel>

          {/* Protection Status Matrix */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  Protection Enforcement Matrix
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Honest boundary between enforced Go Control API controls, configured Phase 8 policies, and unconfigured external providers.
                </p>
              </div>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {protectionMatrix.map((item) => (
                <div
                  key={item.key}
                  className="px-5 py-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {item.label}
                      </span>
                      <span className="text-xs text-slate-400" aria-hidden="true">·</span>
                      <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {item.enforcementScope}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                      {item.summary}
                    </p>
                  </div>
                  <div className="shrink-0">
                    <ProtectionBadge status={item.status} />
                  </div>
                </div>
              ))}
            </div>
          </Panel>

          {/* Recent Login Activity + Suspicious Alerts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Panel className="overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <h2 className="font-display text-sm font-bold text-slate-900 dark:text-white">
                  Recent Login &amp; Session Activity
                </h2>
                <button
                  type="button"
                  onClick={() => setTab('sessions')}
                  className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                >
                  Manage Sessions
                </button>
              </div>
              {recentLogins.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
                  No recent login events recorded for this organization yet.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {recentLogins.map((ev) => (
                    <div key={ev.id} className="px-5 py-3 text-xs flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {ev.eventType} · {ev.target || ev.actorEmail || 'Account'}
                        </p>
                        <p className="mt-0.5 text-slate-600 dark:text-slate-400">{ev.message}</p>
                      </div>
                      <div className="text-right shrink-0 font-mono tabular-nums text-[11px] text-slate-500">
                        <p>{ev.sourceIp || '—'}</p>
                        <p>{formatIsoCompact(ev.createdAt || ev.timestamp)}</p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Panel>

            <Panel className="overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <h2 className="font-display text-sm font-bold text-slate-900 dark:text-white">
                  Suspicious Activity &amp; Policy Alerts
                </h2>
                <button
                  type="button"
                  onClick={() => setTab('events')}
                  className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                >
                  All Security Events
                </button>
              </div>
              {suspiciousAlerts.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
                  No warning or critical security alerts recorded.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {suspiciousAlerts.map((ev) => (
                    <div key={ev.id} className="px-5 py-3 text-xs flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="font-mono font-semibold text-rose-600 dark:text-rose-400">
                          [{ev.severity.toUpperCase()}] {ev.eventType}
                        </p>
                        <p className="mt-0.5 text-slate-700 dark:text-slate-300">{ev.message}</p>
                      </div>
                      <div className="text-right shrink-0 font-mono tabular-nums text-[11px] text-slate-500">
                        <p>{ev.sourceIp || '—'}</p>
                        <p>{formatIsoCompact(ev.createdAt || ev.timestamp)}</p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 2: ACCESS POLICIES */}
      {tab === 'policies' && (
        <div className="space-y-4">
          <HonestNote>
            Policies execute in deterministic priority order (lowest number first) and fail closed. External OIDC/SAML policies refuse to downgrade while Identity Providers remain unconfigured; full public HTTP/QUIC edge enforcement activates in Phase 8.
          </HonestNote>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-sm">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={policySearch}
                onChange={(e) => setPolicySearch(e.target.value)}
                placeholder="Search policies, hostnames, tunnels..."
                className="w-full pl-9 pr-3 py-2 text-xs rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {(['all', 'authenticated', 'public', 'token', 'idp_unavailable'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setPolicyAuthFilter(m)}
                  className={`px-2.5 py-1.5 text-xs font-mono rounded-lg cursor-pointer whitespace-nowrap shrink-0 ${
                    policyAuthFilter === m
                      ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 font-semibold'
                      : 'bg-slate-100 dark:bg-[#131E35] text-slate-600 dark:text-slate-300'
                  }`}
                >
                  {m === 'all' ? 'All Modes' : m}
                </button>
              ))}
            </div>
          </div>

          <Panel className="overflow-hidden">
            {isLoadingData && accessPolicies.length === 0 ? (
              <LoadingRows />
            ) : filteredPolicies.length === 0 ? (
              <EmptyState
                icon={<Shield className="w-5 h-5" />}
                title="No access policies match this filter"
                description="Create a priority-ordered access policy binding authentication mode, IP CIDRs, and allowed identities to a tunnel or hostname."
                action={
                  canWriteSecurity ? (
                    <Button size="sm" onClick={openCreatePolicyModal}>
                      <Plus className="w-4 h-4" />
                      <span>New Access Policy</span>
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4 font-medium">Priority</th>
                      <th className="py-3 px-4 font-medium">Policy Name</th>
                      <th className="py-3 px-4 font-medium">Scope (Tunnel / Hostname)</th>
                      <th className="py-3 px-4 font-medium">Auth Mode</th>
                      <th className="py-3 px-4 font-medium">Action</th>
                      <th className="py-3 px-4 font-medium">Status</th>
                      <th className="py-3 px-4 font-medium text-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {filteredPolicies.map((p) => {
                      const authMode = normalizePolicyAuthMode(p);
                      const action = normalizePolicyAction(p.action);
                      return (
                        <tr key={p.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/35">
                          <td className="py-3.5 px-4 font-mono font-bold tabular-nums text-slate-700 dark:text-slate-300">
                            {p.priority ?? 100}
                          </td>
                          <td className="py-3.5 px-4">
                            <p className="font-semibold text-slate-900 dark:text-slate-100">{p.name}</p>
                            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 max-w-xs truncate">
                              {p.description || p.identityScope || 'Organization rule'}
                            </p>
                          </td>
                          <td className="py-3.5 px-4 font-mono text-slate-700 dark:text-slate-300">
                            <p>{p.targetHostname || '*'}</p>
                            <p className="text-[11px] text-slate-500">{p.tunnelName || (p.tunnelId ? p.tunnelId : 'All Tunnels')}</p>
                          </td>
                          <td className="py-3.5 px-4 font-mono">
                            <span
                              className={
                                authMode === 'idp_unavailable'
                                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                                  : 'text-cyan-700 dark:text-cyan-400'
                              }
                            >
                              {authMode}
                            </span>
                          </td>
                          <td className="py-3.5 px-4 font-mono font-semibold text-orange-600 dark:text-orange-400">
                            {action}
                          </td>
                          <td className="py-3.5 px-4">
                            <ProtectionBadge status={p.enabled ? p.enforcementStatus : 'Simulated'} />
                            {!p.enabled && (
                              <span className="block text-[11px] text-slate-500 mt-0.5">Disabled</span>
                            )}
                          </td>
                          <td className="py-3.5 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() => void handleOpenPolicyHistory(p)}
                                aria-label={`View activity history for ${p.name}`}
                                title="Activity History"
                                className="p-1 text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 cursor-pointer"
                              >
                                <History className="w-4 h-4" />
                              </button>
                              <button
                                type="button"
                                disabled={!canWriteSecurity}
                                onClick={() => openEditPolicyModal(p)}
                                aria-label={`Edit policy ${p.name}`}
                                title="Edit policy"
                                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white disabled:opacity-40 cursor-pointer"
                              >
                                <Pencil className="w-4 h-4" />
                              </button>
                              <button
                                type="button"
                                disabled={!canWriteSecurity}
                                onClick={() => void toggleAccessPolicy(p.id)}
                                className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline disabled:opacity-40 cursor-pointer"
                              >
                                {p.enabled ? 'Disable' : 'Enable'}
                              </button>
                              <button
                                type="button"
                                disabled={!canWriteSecurity}
                                onClick={() => setDeletePolicyTarget(p)}
                                aria-label={`Delete policy ${p.name}`}
                                className="p-1 text-slate-500 hover:text-rose-500 disabled:opacity-40 cursor-pointer"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 3: IP ACCESS CONTROL */}
      {tab === 'ip' && (
        <div className="space-y-4">
          <HonestNote>
            Supports both IPv4 (/0–/32) and IPv6 (/0–/128) CIDRs validated canonically by Go net.ParseCIDR. Blocklists evaluate before Allowlists by sort order; server client IP extraction respects TRUSTED_PROXY_CIDRS only.
          </HonestNote>

          <div className="flex flex-wrap items-center gap-1.5">
            {(['All', 'Allowlist', 'Blocklist'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setIpModeFilter(m)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg cursor-pointer whitespace-nowrap shrink-0 ${
                  ipModeFilter === m
                    ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950'
                    : 'bg-slate-100 dark:bg-[#131E35] text-slate-600 dark:text-slate-300'
                }`}
              >
                {m}
              </button>
            ))}
          </div>

          <Panel className="overflow-hidden">
            {sortedIpRules.length === 0 ? (
              <EmptyState
                icon={<ShieldCheck className="w-5 h-5" />}
                title="No IP access rules configured"
                description="Add IPv4 or IPv6 CIDR blocks to enforce organization-level allowlists or denylists during policy evaluation."
                action={
                  canWriteSecurity ? (
                    <Button size="sm" onClick={openCreateIpModal}>
                      <Plus className="w-4 h-4" />
                      <span>Add IP Rule</span>
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4 font-medium">Order</th>
                      <th className="py-3 px-4 font-medium">CIDR Block</th>
                      <th className="py-3 px-4 font-medium">Family</th>
                      <th className="py-3 px-4 font-medium">Mode</th>
                      <th className="py-3 px-4 font-medium">Description</th>
                      <th className="py-3 px-4 font-medium">State</th>
                      <th className="py-3 px-4 font-medium text-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {sortedIpRules.map((r) => (
                      <tr key={r.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/35">
                        <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400">
                          {r.sortOrder ?? 100}
                        </td>
                        <td className="py-3 px-4 font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {r.cidr}
                        </td>
                        <td className="py-3 px-4 font-mono text-cyan-700 dark:text-cyan-400">
                          IPv{r.ipVersion || (r.cidr.includes(':') ? 6 : 4)}
                        </td>
                        <td
                          className={`py-3 px-4 font-semibold ${
                            r.mode === 'Allowlist'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-rose-600 dark:text-rose-400'
                          }`}
                        >
                          {r.mode}
                        </td>
                        <td className="py-3 px-4 text-slate-600 dark:text-slate-300">
                          {r.description || r.note || '—'}
                        </td>
                        <td className="py-3 px-4 font-mono">
                          <span className={r.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}>
                            {r.enabled ? 'Enabled' : 'Disabled'}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              disabled={!canWriteSecurity}
                              onClick={() => openEditIpModal(r)}
                              aria-label={`Edit IP rule ${r.cidr}`}
                              className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white disabled:opacity-40 cursor-pointer"
                            >
                              <Pencil className="w-4 h-4" />
                            </button>
                            <button
                              type="button"
                              disabled={!canWriteSecurity}
                              onClick={() => void updateIpRule(r.id, { enabled: !r.enabled })}
                              className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline disabled:opacity-40 cursor-pointer"
                            >
                              {r.enabled ? 'Disable' : 'Enable'}
                            </button>
                            <button
                              type="button"
                              disabled={!canWriteSecurity}
                              onClick={() => setDeleteIpTarget(r)}
                              aria-label={`Delete IP rule ${r.cidr}`}
                              className="p-1 text-slate-500 hover:text-rose-500 disabled:opacity-40 cursor-pointer"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 4: RATE LIMITING */}
      {tab === 'ratelimit' && (
        <div className="space-y-4">
          <HonestNote>
            Control API rules enforcing organization/IP quotas execute actively on the Go server and return HTTP 429 Too Many Requests with Retry-After headers. Per-tunnel public ingress paths require Phase 8 edge relay deployment.
          </HonestNote>

          <Panel className="overflow-hidden">
            {rateLimits.length === 0 ? (
              <EmptyState
                icon={<Activity className="w-5 h-5" />}
                title="No rate limit rules defined"
                description="Configure per-IP or per-tunnel sliding window limits with burst capacities and block_429 or log_only actions."
                action={
                  canWriteSecurity ? (
                    <Button size="sm" onClick={openCreateRlModal}>
                      <Plus className="w-4 h-4" />
                      <span>Add Rate Limit</span>
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {rateLimits.map((rl) => {
                  const action = normalizeRateLimitAction(rl.action);
                  const isControlPlaneRule =
                    rl.enforcementStatus === 'Control API Enforced' || rl.pathPattern.startsWith('/api');
                  return (
                    <div
                      key={rl.id}
                      className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <p className="font-semibold text-sm text-slate-900 dark:text-white">{rl.name}</p>
                          <ProtectionBadge
                            status={!rl.enabled ? 'Simulated' : isControlPlaneRule ? 'Enforced' : 'Configured'}
                          />
                        </div>
                        <p className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-300">
                          Scope: {rl.scope} · {rl.tunnelName ? `Tunnel: ${rl.tunnelName}` : 'Org Control / All Tunnels'} · Path:{' '}
                          {rl.pathPattern}
                        </p>
                        <p className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                          Limit: {rl.requestsPerMinute} req / {rl.windowSec || 60}s (burst {rl.burst}) · Action: {action} ·{' '}
                          {rl.enabled ? rl.enforcementStatus || 'Configured' : 'Disabled'}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={!canWriteSecurity}
                          onClick={() => openEditRlModal(rl)}
                        >
                          Edit
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={!canWriteSecurity}
                          onClick={() => void toggleRateLimit(rl.id)}
                        >
                          {rl.enabled ? 'Disable' : 'Enable'}
                        </Button>
                        <button
                          type="button"
                          disabled={!canWriteSecurity}
                          onClick={() => setDeleteRlTarget(rl)}
                          aria-label={`Delete rate limit ${rl.name}`}
                          className="p-2 text-slate-500 hover:text-rose-500 disabled:opacity-40 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 5: API TOKENS */}
      {tab === 'tokens' && <ApiTokensPanel compact />}

      {/* TAB 6: ACTIVE SESSIONS (/app/sessions) */}
      {tab === 'sessions' && (
        <div className="space-y-4">
          <HonestNote>
            {isLive
              ? 'Each active session corresponds to a PostgreSQL refresh session family. Revoking a session immediately blacklists its family ID and rejects active access JWTs bound to that session.'
              : 'Demo session list shown for UI preview. Connect Go + PostgreSQL to inspect and revoke live authenticated device sessions.'}
          </HonestNote>

          <Panel className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  Authenticated Sessions ({activeSessions.length})
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Signed in as {currentUser.email}
                </p>
              </div>
              <span className="text-xs font-mono text-emerald-600 dark:text-emerald-400 shrink-0">
                {isLive ? 'Family Revocation Enforced' : 'Preview Mode'}
              </span>
            </div>

            {activeSessions.length === 0 ? (
              <EmptyState
                icon={<Laptop className="w-5 h-5" />}
                title="No active sessions found"
                description="Sign in again to establish an active authenticated session."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4 font-medium">Client / User-Agent</th>
                      <th className="py-3 px-4 font-medium">IP Address</th>
                      <th className="py-3 px-4 font-medium">Created</th>
                      <th className="py-3 px-4 font-medium">Last Active</th>
                      <th className="py-3 px-4 font-medium">Expires</th>
                      <th className="py-3 px-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {activeSessions.map((ses) => (
                      <tr key={ses.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/35">
                        <td className="py-3.5 px-4">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-slate-900 dark:text-slate-100">
                              {summarizeUserAgent(ses.userAgent)}
                            </span>
                            {ses.isCurrent && (
                              <span className="text-[11px] font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                                · Current Session
                              </span>
                            )}
                          </div>
                          <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 max-w-md truncate">
                            {ses.userAgent || 'User-Agent not reported'}
                          </p>
                        </td>
                        <td className="py-3.5 px-4 font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {ses.ipAddress || 'unknown'}
                        </td>
                        <td className="py-3.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                          {formatIsoCompact(ses.createdAt)}
                        </td>
                        <td className="py-3.5 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                          {formatIsoCompact(ses.lastUsedAt || ses.createdAt)}
                        </td>
                        <td className="py-3.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                          {formatIsoCompact(ses.expiresAt)}
                        </td>
                        <td className="py-3.5 px-4 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setRevokeSessionTargetId(ses.id)}
                            className="text-rose-600 dark:text-rose-400 font-medium hover:underline cursor-pointer"
                          >
                            {ses.isCurrent ? 'Revoke & Sign Out' : 'Revoke'}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 7: SECURITY EVENTS */}
      {tab === 'events' && (
        <div className="space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-sm">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={eventSearch}
                onChange={(e) => setEventSearch(e.target.value)}
                placeholder="Search event type, IP, target, message..."
                className="w-full pl-9 pr-3 py-2 text-xs rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Filter by category"
                value={eventCategoryFilter}
                onChange={(e) => setEventCategoryFilter(e.target.value)}
                className="px-3 py-2 text-xs rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200"
              >
                <option value="all">All Categories</option>
                <option value="auth">Authentication</option>
                <option value="session">Sessions</option>
                <option value="api_token">API Tokens</option>
                <option value="policy">Access Policies</option>
                <option value="ip_rule">IP Rules</option>
                <option value="rate_limit">Rate Limiting</option>
                <option value="idp">External IdP</option>
              </select>
              <select
                aria-label="Filter by severity"
                value={eventSeverityFilter}
                onChange={(e) => setEventSeverityFilter(e.target.value)}
                className="px-3 py-2 text-xs rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="warning">Warning</option>
                <option value="info">Info</option>
              </select>
            </div>
          </div>

          <Panel className="overflow-hidden">
            {filteredEvents.length === 0 ? (
              <EmptyState
                icon={<KeyRound className="w-5 h-5" />}
                title="No security events match"
                description="Authentication attempts, session revocations, token activity, policy evaluations, and HTTP 429 throttles appear here."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4 font-medium">Timestamp</th>
                      <th className="py-3 px-4 font-medium">Severity</th>
                      <th className="py-3 px-4 font-medium">Category</th>
                      <th className="py-3 px-4 font-medium">Event &amp; Detail</th>
                      <th className="py-3 px-4 font-medium">Source IP</th>
                      <th className="py-3 px-4 font-medium text-right">Mode</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {filteredEvents.map((ev) => {
                      const sev = ev.severity.toLowerCase();
                      const sevTone =
                        sev === 'critical' || sev === 'high'
                          ? 'text-rose-600 dark:text-rose-400 font-semibold'
                          : sev === 'warning' || sev === 'medium'
                            ? 'text-amber-600 dark:text-amber-400 font-semibold'
                            : 'text-cyan-700 dark:text-cyan-400';
                      return (
                        <tr key={ev.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/35">
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                            {formatIsoCompact(ev.createdAt || ev.timestamp)}
                          </td>
                          <td className={`py-3 px-4 font-mono uppercase ${sevTone}`}>{ev.severity}</td>
                          <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300">{ev.category}</td>
                          <td className="py-3 px-4">
                            <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                              {ev.eventType} {ev.target ? `· ${ev.target}` : ''}
                            </p>
                            <p className="mt-0.5 text-slate-600 dark:text-slate-300">{ev.message}</p>
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                            {ev.sourceIp || '—'}
                          </td>
                          <td className="py-3 px-4 text-right font-mono text-slate-500 whitespace-nowrap">
                            {ev.enforcementMode} ({ev.outcome})
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 8: IMMUTABLE AUDIT LOGS */}
      {tab === 'audit' && (
        <div className="space-y-4">
          <HonestNote>
            {isLive
              ? 'Audit logs are strictly read-only on the Control API and protected by the PostgreSQL trg_audit_events_immutable BEFORE UPDATE OR DELETE trigger.'
              : 'Audit logs are append-only records of administrative mutations. On PostgreSQL, a database trigger blocks UPDATE and DELETE statements.'}
          </HonestNote>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-sm">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Search actor, action, target, correlation ID..."
                className="w-full pl-9 pr-3 py-2 text-xs rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
            </div>
            <select
              aria-label="Filter by audit action"
              value={auditActionFilter}
              onChange={(e) => setAuditActionFilter(e.target.value)}
              className="px-3 py-2 text-xs rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200"
            >
              {auditActions.map((act) => (
                <option key={act} value={act}>
                  {act === 'all' ? 'All Audit Actions' : act}
                </option>
              ))}
            </select>
          </div>

          <Panel className="overflow-hidden">
            {filteredAuditLogs.length === 0 ? (
              <EmptyState
                icon={<Shield className="w-5 h-5" />}
                title="No audit log entries match"
                description="Administrative actions across policies, IP rules, rate limits, tokens, tunnels, domains, and memberships appear here."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4 font-medium">Timestamp</th>
                      <th className="py-3 px-4 font-medium">Actor</th>
                      <th className="py-3 px-4 font-medium">Action</th>
                      <th className="py-3 px-4 font-medium">Target</th>
                      <th className="py-3 px-4 font-medium">Correlation ID</th>
                      <th className="py-3 px-4 font-medium text-right">Source IP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                    {filteredAuditLogs.map((a) => (
                      <tr key={a.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/35">
                        <td className="py-3 px-4 tabular-nums text-slate-500 whitespace-nowrap">
                          {formatIsoCompact(a.createdAt || a.timestamp)}
                        </td>
                        <td className="py-3 px-4 font-sans text-slate-800 dark:text-slate-200">
                          {a.actorEmail || a.actor} ({a.actorRole || a.role})
                        </td>
                        <td className="py-3 px-4 text-orange-600 dark:text-orange-400">{a.action}</td>
                        <td className="py-3 px-4 text-slate-700 dark:text-slate-300">{a.target}</td>
                        <td className="py-3 px-4 text-slate-500">{a.correlationId || '—'}</td>
                        <td className="py-3 px-4 text-right tabular-nums text-slate-500 whitespace-nowrap">
                          {a.sourceIp || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* MODAL: CREATE / EDIT ACCESS POLICY */}
      <Modal
        open={policyModalOpen}
        onClose={() => setPolicyModalOpen(false)}
        title={editingPolicy ? `Edit Policy: ${editingPolicy.name}` : 'Create Access Policy'}
        description="Configure tunnel binding, authentication mode, priority, allowed identities, and IPv4/IPv6 CIDR filters."
        maxWidthClass="max-w-2xl"
      >
        <form onSubmit={handleSavePolicy} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="sm:col-span-2">
              <label htmlFor="pol-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Policy Name
              </label>
              <input
                id="pol-name"
                type="text"
                value={polName}
                onChange={(e) => setPolName(e.target.value)}
                placeholder="Require Auth on Internal Grafana"
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="pol-priority" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Priority (1 = Highest)
              </label>
              <input
                id="pol-priority"
                type="number"
                min={1}
                max={10000}
                value={polPriority}
                onChange={(e) => setPolPriority(Number(e.target.value))}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <div>
            <label htmlFor="pol-desc" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Description (Optional)
            </label>
            <input
              id="pol-desc"
              type="text"
              value={polDesc}
              onChange={(e) => setPolDesc(e.target.value)}
              placeholder="Allow authenticated team members from homelab subnet"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="pol-tunnel" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Assign to Tunnel
              </label>
              <select
                id="pol-tunnel"
                value={polTunnelId}
                onChange={(e) => setPolTunnelId(e.target.value)}
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                <option value="">All Organization Tunnels</option>
                {tunnels.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.hostname})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="pol-host" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Target Hostname Pattern (Optional)
              </label>
              <input
                id="pol-host"
                type="text"
                value={polHost}
                onChange={(e) => setPolHost(e.target.value)}
                placeholder="*.mcqueen-demo.internal"
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="pol-auth" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Authentication Mode
              </label>
              <select
                id="pol-auth"
                value={polAuthMode}
                onChange={(e) => setPolAuthMode(e.target.value as PolicyAuthMode)}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                <option value="authenticated">authenticated (MCQUEENLINK session)</option>
                <option value="token">token (Scoped API Token)</option>
                <option value="public">public (No auth prompt)</option>
                <option value="idp_unavailable">idp_unavailable (OIDC/SAML — fails closed)</option>
              </select>
            </div>
            <div>
              <label htmlFor="pol-action" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Policy Action
              </label>
              <select
                id="pol-action"
                value={polAction}
                onChange={(e) => setPolAction(e.target.value as PolicyAction)}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                <option value="require_auth">require_auth</option>
                <option value="allow">allow</option>
                <option value="deny">deny</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="pol-identities" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Allowed Identities / Email Patterns (comma or newline separated)
            </label>
            <input
              id="pol-identities"
              type="text"
              value={polIdentities}
              onChange={(e) => setPolIdentities(e.target.value)}
              placeholder="*@mcqueenlink.local, ops@example.com"
              className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="pol-allow-cidrs" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Policy IP Allow CIDRs (IPv4 / IPv6, optional)
              </label>
              <textarea
                id="pol-allow-cidrs"
                rows={2}
                value={polAllowCidrs}
                onChange={(e) => setPolAllowCidrs(e.target.value)}
                placeholder={'192.168.10.0/24\n2001:db8::/32'}
                className="mt-1.5 w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="pol-deny-cidrs" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Policy IP Deny CIDRs (IPv4 / IPv6, optional)
              </label>
              <textarea
                id="pol-deny-cidrs"
                rows={2}
                value={polDenyCidrs}
                onChange={(e) => setPolDenyCidrs(e.target.value)}
                placeholder="198.51.100.74/32"
                className="mt-1.5 w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={polRequireMembership}
                onChange={(e) => setPolRequireMembership(e.target.checked)}
                className="accent-orange-500"
              />
              <span>Require active organization membership</span>
            </label>
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={polEnabled}
                onChange={(e) => setPolEnabled(e.target.checked)}
                className="accent-orange-500"
              />
              <span>Policy enabled</span>
            </label>
          </div>

          {polError && <p className="text-xs text-rose-500">{polError}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setPolicyModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={polSaving}>
              {polSaving ? 'Saving...' : editingPolicy ? 'Update Policy' : 'Create Policy'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* MODAL: POLICY ACTIVITY HISTORY */}
      <Modal
        open={Boolean(policyHistoryTarget)}
        onClose={() => setPolicyHistoryTarget(null)}
        title={policyHistoryTarget ? `Activity History · ${policyHistoryTarget.name}` : 'Policy Activity'}
        maxWidthClass="max-w-xl"
      >
        {policyEventsLoading ? (
          <LoadingRows rows={3} />
        ) : policyEventsList.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            No recorded policy mutation events yet.
          </p>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {policyEventsList.map((ev) => (
              <div key={ev.id} className="py-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-orange-600 dark:text-orange-400">
                    {ev.eventType}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500">{formatIsoCompact(ev.createdAt)}</span>
                </div>
                <p className="text-slate-700 dark:text-slate-300">{ev.message}</p>
                <p className="text-[11px] text-slate-500">Actor: {ev.actorEmail || 'System'}</p>
              </div>
            ))}
          </div>
        )}
      </Modal>

      {/* MODAL: DETERMINISTIC POLICY EVALUATION TESTER */}
      <Modal
        open={evalModalOpen}
        onClose={() => setEvalModalOpen(false)}
        title="Deterministic Access Policy Evaluator"
        description="Simulates or executes the server-side fail-closed evaluation pipeline against organization IP rules, tunnel policies, identities, and external IdP status."
        maxWidthClass="max-w-2xl"
      >
        <div className="space-y-4">
          <form onSubmit={handleRunEvaluator} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="eval-tunnel" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Target Tunnel
                </label>
                <select
                  id="eval-tunnel"
                  value={evalTunnelId}
                  onChange={(e) => setEvalTunnelId(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                >
                  <option value="">Any / Unbound</option>
                  {tunnels.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="eval-host" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Request Hostname
                </label>
                <input
                  id="eval-host"
                  type="text"
                  value={evalHostname}
                  onChange={(e) => setEvalHostname(e.target.value)}
                  placeholder="app.mcqueen-demo.internal"
                  className="mt-1 w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="eval-ip" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Source IP (IPv4 or IPv6)
                </label>
                <input
                  id="eval-ip"
                  type="text"
                  value={evalSourceIp}
                  onChange={(e) => setEvalSourceIp(e.target.value)}
                  placeholder="192.168.10.25 or 2001:db8:cafe::1"
                  className="mt-1 w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="eval-provider" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Auth Provider
                </label>
                <select
                  id="eval-provider"
                  value={evalProvider}
                  onChange={(e) =>
                    setEvalProvider(e.target.value as '' | 'mcqueenlink' | 'token' | 'oidc' | 'saml')
                  }
                  className="mt-1 w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                >
                  <option value="mcqueenlink">mcqueenlink</option>
                  <option value="token">token</option>
                  <option value="oidc">oidc (Unconfigured)</option>
                  <option value="saml">saml (Unconfigured)</option>
                  <option value="">anonymous</option>
                </select>
              </div>
              <div>
                <label htmlFor="eval-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Identity Email
                </label>
                <input
                  id="eval-email"
                  type="text"
                  value={evalEmail}
                  onChange={(e) => setEvalEmail(e.target.value)}
                  placeholder="sanjay@mcqueenlink.local"
                  className="mt-1 w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-5 text-xs">
              <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={evalOrgMember}
                  onChange={(e) => setEvalOrgMember(e.target.checked)}
                  className="accent-orange-500"
                />
                <span>Active org member</span>
              </label>
              <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={evalHasToken}
                  onChange={(e) => setEvalHasToken(e.target.checked)}
                  className="accent-orange-500"
                />
                <span>Valid API token</span>
              </label>
              <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={evalTokenScopeValid}
                  onChange={(e) => setEvalTokenScopeValid(e.target.checked)}
                  className="accent-orange-500"
                />
                <span>Token scope matches</span>
              </label>
            </div>

            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={evalRunning}>
                <FlaskConical className="w-3.5 h-3.5" />
                <span>{evalRunning ? 'Evaluating...' : 'Run Deterministic Evaluation'}</span>
              </Button>
            </div>
          </form>

          {evalResult && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#0B1221] p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span
                    className={`font-mono font-bold uppercase px-2 py-0.5 rounded border ${
                      evalResult.allowed
                        ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : 'border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    {evalResult.allowed ? 'ALLOWED' : `DENIED (${evalResult.decision})`}
                  </span>
                  {evalResult.failClosed && (
                    <span className="font-mono text-rose-600 dark:text-rose-400">Fail-Closed Triggered</span>
                  )}
                </div>
                <span className="font-mono text-slate-500">Mode: {evalResult.enforcementMode}</span>
              </div>
              <p className="text-slate-700 dark:text-slate-200 leading-relaxed">{evalResult.reason}</p>
              {evalResult.matchedPolicyName && (
                <p className="font-mono text-cyan-700 dark:text-cyan-400">
                  Matched Policy: {evalResult.matchedPolicyName}
                </p>
              )}
              <div className="border-t border-slate-200 dark:border-slate-800 pt-2.5 space-y-1.5">
                <p className="font-semibold text-slate-600 dark:text-slate-400">Evaluation Pipeline Trace:</p>
                {evalResult.evaluatedSteps.map((step, idx) => (
                  <div key={`${step.stage}-${idx}`} className="flex items-start gap-2 font-mono text-[11px]">
                    <span className="text-slate-400 tabular-nums">{idx + 1}.</span>
                    <span className="text-orange-600 dark:text-orange-400 shrink-0">{step.stage}</span>
                    <span className="text-slate-500 shrink-0">[{step.outcome}]</span>
                    <span className="font-sans text-slate-700 dark:text-slate-300">{step.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </Modal>

      {/* MODAL: CREATE / EDIT IP RULE */}
      <Modal
        open={ipModalOpen}
        onClose={() => setIpModalOpen(false)}
        title={editingIpRule ? `Edit IP Rule · ${editingIpRule.cidr}` : 'Add IPv4 / IPv6 CIDR Rule'}
      >
        <form onSubmit={handleSaveIpRule} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="ip-cidr" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                IPv4 or IPv6 CIDR
              </label>
              <input
                id="ip-cidr"
                type="text"
                value={ipCidr}
                onChange={(e) => {
                  setIpCidr(e.target.value);
                  setIpError('');
                }}
                placeholder="192.168.10.0/24 or 2001:db8::/32"
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
              {ipCidr.trim() && (
                <p className="mt-1 text-[11px] font-mono">
                  {cidrLiveCheck.valid ? (
                    <span className="text-emerald-600 dark:text-emerald-400">
                      Valid IPv{cidrLiveCheck.ipVersion}: {cidrLiveCheck.normalized}
                    </span>
                  ) : (
                    <span className="text-rose-500">{cidrLiveCheck.error}</span>
                  )}
                </p>
              )}
            </div>
            <div>
              <label htmlFor="ip-mode" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Rule Mode
              </label>
              <select
                id="ip-mode"
                value={ipMode}
                onChange={(e) => setIpMode(e.target.value as 'Allowlist' | 'Blocklist')}
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                <option value="Allowlist">Allowlist</option>
                <option value="Blocklist">Blocklist</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div>
              <label htmlFor="ip-order" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Sort Order
              </label>
              <input
                id="ip-order"
                type="number"
                min={1}
                max={10000}
                value={ipSortOrder}
                onChange={(e) => setIpSortOrder(Number(e.target.value))}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="sm:col-span-2">
              <label htmlFor="ip-note" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Description
              </label>
              <input
                id="ip-note"
                type="text"
                value={ipDescription}
                onChange={(e) => setIpDescription(e.target.value)}
                placeholder="Office WireGuard egress subnet"
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={ipEnabled}
              onChange={(e) => setIpEnabled(e.target.checked)}
              className="accent-orange-500"
            />
            <span>Rule enabled</span>
          </label>

          {ipError && <p className="text-xs text-rose-500">{ipError}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setIpModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={ipSaving}>
              {ipSaving ? 'Saving...' : editingIpRule ? 'Update IP Rule' : 'Save IP Rule'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* MODAL: CREATE / EDIT RATE LIMIT */}
      <Modal
        open={rlModalOpen}
        onClose={() => setRlModalOpen(false)}
        title={editingRl ? `Edit Rate Limit · ${editingRl.name}` : 'Create Rate Limit Rule'}
      >
        <form onSubmit={handleSaveRateLimit} className="space-y-4">
          <div>
            <label htmlFor="rl-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Rule Name
            </label>
            <input
              id="rl-name"
              type="text"
              value={rlName}
              onChange={(e) => setRlName(e.target.value)}
              placeholder="Control API Burst Guard"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="rl-scope" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Enforcement Scope
              </label>
              <select
                id="rl-scope"
                value={rlScope}
                onChange={(e) => setRlScope(e.target.value as RateLimitScope)}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                <option value="per_ip">per_ip</option>
                <option value="per_tunnel">per_tunnel</option>
              </select>
            </div>
            <div>
              <label htmlFor="rl-tunnel" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Target Tunnel (Optional)
              </label>
              <select
                id="rl-tunnel"
                value={rlTunnelId}
                onChange={(e) => setRlTunnelId(e.target.value)}
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                <option value="">All Control / Org Traffic</option>
                {tunnels.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="rl-path" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Path Pattern
              </label>
              <input
                id="rl-path"
                type="text"
                value={rlPath}
                onChange={(e) => setRlPath(e.target.value)}
                placeholder="/api/v1/* or /*"
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="rl-action" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Exceed Action
              </label>
              <select
                id="rl-action"
                value={rlAction}
                onChange={(e) => setRlAction(e.target.value as RateLimitAction)}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                <option value="block_429">block_429 (HTTP 429 + Retry-After)</option>
                <option value="log_only">log_only (Observe &amp; Audit)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div>
              <label htmlFor="rl-limit" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Max Requests
              </label>
              <input
                id="rl-limit"
                type="number"
                min={1}
                max={100000}
                value={rlLimit}
                onChange={(e) => setRlLimit(Number(e.target.value))}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="rl-window" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Window (sec)
              </label>
              <input
                id="rl-window"
                type="number"
                min={1}
                max={86400}
                value={rlWindowSec}
                onChange={(e) => setRlWindowSec(Number(e.target.value))}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="rl-burst" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Burst Allowance
              </label>
              <input
                id="rl-burst"
                type="number"
                min={1}
                max={100000}
                value={rlBurst}
                onChange={(e) => setRlBurst(Number(e.target.value))}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={rlEnabled}
              onChange={(e) => setRlEnabled(e.target.checked)}
              className="accent-orange-500"
            />
            <span>Rule enabled</span>
          </label>

          {rlError && <p className="text-xs text-rose-500">{rlError}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setRlModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={rlSaving}>
              {rlSaving ? 'Saving...' : editingRl ? 'Update Rule' : 'Save Rate Limit'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* CONFIRMATION DIALOGS */}
      <ConfirmDialog
        open={Boolean(deletePolicyTarget)}
        onClose={() => setDeletePolicyTarget(null)}
        onConfirm={() => {
          if (deletePolicyTarget) void deleteAccessPolicy(deletePolicyTarget.id);
        }}
        title="Delete access policy?"
        description={
          deletePolicyTarget
            ? `Permanently delete "${deletePolicyTarget.name}"? Evaluation will immediately stop matching this rule.`
            : ''
        }
        confirmLabel="Delete Policy"
      />

      <ConfirmDialog
        open={Boolean(deleteIpTarget)}
        onClose={() => setDeleteIpTarget(null)}
        onConfirm={() => {
          if (deleteIpTarget) void deleteIpRule(deleteIpTarget.id);
        }}
        title="Delete IP rule?"
        description={
          deleteIpTarget
            ? `Remove ${deleteIpTarget.mode} entry ${deleteIpTarget.cidr}?`
            : ''
        }
        confirmLabel="Delete IP Rule"
      />

      <ConfirmDialog
        open={Boolean(deleteRlTarget)}
        onClose={() => setDeleteRlTarget(null)}
        onConfirm={() => {
          if (deleteRlTarget) void deleteRateLimitRule(deleteRlTarget.id);
        }}
        title="Delete rate limit rule?"
        description={
          deleteRlTarget
            ? `Remove rate limit rule "${deleteRlTarget.name}"?`
            : ''
        }
        confirmLabel="Delete Rule"
      />

      <ConfirmDialog
        open={Boolean(revokeSessionTargetId)}
        onClose={() => setRevokeSessionTargetId(null)}
        onConfirm={() => {
          if (revokeSessionTargetId) void revokeSession(revokeSessionTargetId);
        }}
        title="Revoke authenticated session?"
        description="The session family and active access JWT associated with this device will be invalidated immediately."
        confirmLabel="Revoke Session"
      />

      <ConfirmDialog
        open={revokeOthersConfirm}
        onClose={() => setRevokeOthersConfirm(false)}
        onConfirm={() => {
          void revokeOtherSessions();
        }}
        title="Revoke all other active sessions?"
        description="Every device session except your current session will be signed out and blocked immediately."
        confirmLabel="Revoke Other Sessions"
      />
    </div>
  );
};
