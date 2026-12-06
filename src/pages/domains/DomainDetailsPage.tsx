import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Copy,
  Edit3,
  Globe,
  Lock,
  Network,
  Plus,
  RefreshCw,
  RotateCw,
  Server,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import type {
  CertificateMetadata,
  DnsRecord,
  DnsRecordType,
  DomainDetail,
  DomainVerifyResult,
} from '../../types';
import {
  buildCustomerDnsInstructions,
  checkHostnameConflict,
  composeDomainHostname,
  getCertificateStatusTone,
  getDomainStatusTone,
  isDomainOwnershipVerified,
  splitDnsRecordsByAuthority,
  validatePhase6DnsRecord,
  validateSubdomainInput,
} from '../../utils/domainManagement';
import { hasPermission } from '../../utils/tunnelState';
import {
  Button,
  EmptyState,
  HonestNote,
  LoadingRows,
  Panel,
} from '../../components/ui/Primitives';
import { ConfirmDialog, Modal } from '../../components/ui/Modal';

type DomainDetailTab = 'verification' | 'dns' | 'hostnames' | 'tls' | 'activity';

const TABS: Array<{
  id: DomainDetailTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'verification', label: 'Overview & Verification', icon: ShieldCheck },
  { id: 'dns', label: 'DNS Records', icon: Globe },
  { id: 'hostnames', label: 'Hostnames', icon: Network },
  { id: 'tls', label: 'TLS Certificates', icon: Lock },
  { id: 'activity', label: 'Activity', icon: Activity },
];

function formatTs(raw?: string): string {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

export const DomainDetailsPage: React.FC<{ domainId: string }> = ({ domainId }) => {
  const { navigate } = useRouter();
  const {
    activeOrg,
    currentUser,
    domains,
    tunnels,
    dnsRecords,
    domainChallenges,
    tunnelHostnames,
    certificates,
    domainEvents,
    domainProviderDiagnostics,
    fetchDomainDetail,
    verifyDomain,
    deleteDomain,
    createDnsRecord,
    updateDnsRecord,
    deleteDnsRecord,
    assignTunnelHostname,
    removeTunnelHostname,
    requestDomainCertificate,
    addToast,
  } = useAppState();

  const [activeTab, setActiveTab] = useState<DomainDetailTab>('verification');
  const [loading, setLoading] = useState(true);
  const [detailData, setDetailData] = useState<DomainDetail | null>(null);
  const [verifyBusy, setVerifyBusy] = useState<'check' | 'rotate' | null>(null);
  const [lastVerifyResult, setLastVerifyResult] = useState<DomainVerifyResult | null>(null);
  const [deleteDomainOpen, setDeleteDomainOpen] = useState(false);

  // DNS Record modal state
  const [dnsModalOpen, setDnsModalOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<DnsRecord | null>(null);
  const [dnsType, setDnsType] = useState<DnsRecordType>('CNAME');
  const [dnsName, setDnsName] = useState('');
  const [dnsContent, setDnsContent] = useState('');
  const [dnsTtl, setDnsTtl] = useState(300);
  const [dnsPriority, setDnsPriority] = useState(10);
  const [dnsErrors, setDnsErrors] = useState<Record<string, string>>({});
  const [dnsSaving, setDnsSaving] = useState(false);
  const [deleteRecordTarget, setDeleteRecordTarget] = useState<DnsRecord | null>(null);

  // Hostname assignment form state
  const [assignSubdomain, setAssignSubdomain] = useState('');
  const [assignTunnelId, setAssignTunnelId] = useState(tunnels[0]?.id || '');
  const [assignPrimary, setAssignPrimary] = useState(true);
  const [assignError, setAssignError] = useState<string | null>(null);
  const [assignBusy, setAssignBusy] = useState(false);

  // TLS Certificate request state
  const [certHostnameInput, setCertHostnameInput] = useState('');
  const [certBusy, setCertBusy] = useState(false);

  const canWrite = hasPermission(currentUser.role, 'dns:write');
  const canDelete = hasPermission(currentUser.role, 'dns:delete');
  const canWriteTunnel = hasPermission(currentUser.role, 'tunnels:write');

  const loadDetail = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchDomainDetail(domainId);
      if (res) {
        setDetailData(res);
      }
    } finally {
      setLoading(false);
    }
  }, [domainId, fetchDomainDetail]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  useEffect(() => {
    if (!assignTunnelId && tunnels.length > 0) {
      setAssignTunnelId(tunnels[0].id);
    }
  }, [tunnels, assignTunnelId]);

  const domain = useMemo(
    () => domains.find((d) => d.id === domainId) || detailData?.domain || null,
    [domains, detailData, domainId],
  );

  const activeChallenge = useMemo(
    () =>
      domainChallenges.find((c) => c.domainId === domainId && !c.revokedAt) ||
      detailData?.activeChallenge ||
      null,
    [domainChallenges, detailData, domainId],
  );

  const domainDnsRecords = useMemo(() => {
    const fromState = dnsRecords.filter((r) => r.domainId === domainId);
    return fromState.length > 0 ? fromState : detailData?.dnsRecords || [];
  }, [dnsRecords, detailData, domainId]);

  const domainBindings = useMemo(() => {
    const fromState = tunnelHostnames.filter((h) => h.domainId === domainId);
    return fromState.length > 0 ? fromState : detailData?.hostnames || [];
  }, [tunnelHostnames, detailData, domainId]);

  const domainCertificates = useMemo<CertificateMetadata[]>(() => {
    const fromState = certificates.filter((c) => c.domainId === domainId);
    return fromState.length > 0 ? fromState : detailData?.certificates || [];
  }, [certificates, detailData, domainId]);

  const eventsList = useMemo(() => {
    const fromState = domainEvents.filter((e) => e.domainId === domainId);
    return fromState.length > 0 ? fromState : detailData?.events || [];
  }, [domainEvents, detailData, domainId]);

  const providerDiagnostics = detailData?.providerDiagnostics || domainProviderDiagnostics;

  const associatedTunnels = useMemo(() => {
    if (!domain) return [];
    return tunnels.filter(
      (t) =>
        t.domainId === domain.id ||
        t.hostname.toLowerCase() === domain.domainName.toLowerCase() ||
        t.hostname.toLowerCase().endsWith(`.${domain.domainName.toLowerCase()}`) ||
        domainBindings.some((b) => b.tunnelId === t.id),
    );
  }, [tunnels, domain, domainBindings]);

  const customerInstructions = useMemo(
    () => (domain ? buildCustomerDnsInstructions(domain, activeChallenge, domainBindings) : []),
    [domain, activeChallenge, domainBindings],
  );

  const { providerManaged, customerInstructions: savedCustomRecords } = useMemo(
    () => splitDnsRecordsByAuthority(domainDnsRecords),
    [domainDnsRecords],
  );

  const candidateFqdn = useMemo(() => {
    if (!domain) return '';
    return composeDomainHostname(assignSubdomain || '@', domain.domainName);
  }, [domain, assignSubdomain]);

  const candidateConflict = useMemo(() => {
    if (!candidateFqdn) return { conflict: false };
    return checkHostnameConflict(candidateFqdn, tunnels, tunnelHostnames, assignTunnelId);
  }, [candidateFqdn, tunnels, tunnelHostnames, assignTunnelId]);

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      addToast({ title: `${label} copied`, variant: 'info' });
    } catch {
      addToast({ title: `Copy ${label} manually`, variant: 'info' });
    }
  };

  if (loading && !domain) {
    return (
      <Panel>
        <LoadingRows rows={5} />
      </Panel>
    );
  }

  if (!domain) {
    return (
      <Panel className="p-8">
        <EmptyState
          title="Domain not found"
          description={`No domain with ID "${domainId}" exists in ${activeOrg.name}.`}
          action={<Button onClick={() => navigate('/app/domains')}>Back to Domains</Button>}
        />
      </Panel>
    );
  }

  const verified = isDomainOwnershipVerified(domain.status);
  const statusTone = getDomainStatusTone(domain.status);
  const certTone = getCertificateStatusTone(domain.certificateStatus);
  const txtRecordName = activeChallenge?.recordName || `_mcqueenlink-verification.${domain.domainName}`;
  const txtChallengeValue = activeChallenge?.challengeValue || domain.verificationToken;

  const handleVerify = async (regenerate = false) => {
    setVerifyBusy(regenerate ? 'rotate' : 'check');
    try {
      const res = await verifyDomain(domain.id, regenerate);
      if (res) {
        setLastVerifyResult(res);
        await loadDetail();
      }
    } finally {
      setVerifyBusy(null);
    }
  };

  const openCreateDnsModal = () => {
    setEditingRecord(null);
    setDnsType('CNAME');
    setDnsName('');
    setDnsContent('');
    setDnsTtl(300);
    setDnsPriority(10);
    setDnsErrors({});
    setDnsModalOpen(true);
  };

  const openEditDnsModal = (rec: DnsRecord) => {
    setEditingRecord(rec);
    setDnsType(rec.type);
    setDnsName(rec.name);
    setDnsContent(rec.content);
    setDnsTtl(rec.ttl);
    setDnsPriority(rec.priority ?? 10);
    setDnsErrors({});
    setDnsModalOpen(true);
  };

  const handleSaveDns = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validatePhase6DnsRecord({
      type: dnsType,
      name: dnsName,
      content: dnsContent,
      ttl: dnsTtl,
      priority: dnsType === 'MX' ? dnsPriority : undefined,
    });
    if (!check.valid) {
      setDnsErrors(check.errors);
      return;
    }
    setDnsErrors({});
    setDnsSaving(true);
    try {
      const payload = {
        type: dnsType,
        name: dnsName.trim().toLowerCase(),
        content: dnsContent.trim(),
        ttl: Number(dnsTtl),
        priority: dnsType === 'MX' ? Number(dnsPriority) : undefined,
        proxied: false,
      };
      const saved = editingRecord
        ? await updateDnsRecord(domain.id, editingRecord.id, payload)
        : await createDnsRecord(domain.id, payload);
      if (saved) {
        setDnsModalOpen(false);
        await loadDetail();
      }
    } finally {
      setDnsSaving(false);
    }
  };

  const handleAssignHostname = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assignTunnelId) {
      setAssignError('Select a tunnel first.');
      return;
    }
    const subCheck = validateSubdomainInput(assignSubdomain);
    if (!subCheck.valid) {
      setAssignError(subCheck.error || 'Invalid subdomain.');
      return;
    }
    if (candidateConflict.conflict) {
      setAssignError(candidateConflict.reason || 'Hostname already assigned.');
      return;
    }
    setAssignError(null);
    setAssignBusy(true);
    try {
      const binding = await assignTunnelHostname(assignTunnelId, {
        domainId: domain.id,
        subdomain: subCheck.normalized,
        isPrimary: assignPrimary,
      });
      if (binding) {
        setAssignSubdomain('');
        await loadDetail();
      }
    } finally {
      setAssignBusy(false);
    }
  };

  const handleRequestCert = async () => {
    setCertBusy(true);
    try {
      await requestDomainCertificate(domain.id, certHostnameInput.trim() || domain.domainName);
      await loadDetail();
    } finally {
      setCertBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={() => navigate('/app/domains')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-orange-500 cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Domains</span>
          </button>

          <div className="mt-2 flex flex-wrap items-center gap-3">
            <h1 className="font-mono text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              {domain.domainName}
            </h1>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border text-xs font-medium ${statusTone.badgeClass}`}
            >
              {verified ? (
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Clock className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{domain.status}</span>
            </span>
            <span
              className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-md border text-xs font-mono ${certTone.badgeClass}`}
            >
              TLS: {domain.certificateStatus}
            </span>
          </div>

          <p className="mt-1 text-xs font-mono text-slate-500 dark:text-slate-400">
            {domain.id} · {activeOrg.name} · {domain.dnsProvider} · Tunnels:{' '}
            <span className="tabular-nums">{associatedTunnels.length}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Button
            variant="secondary"
            size="sm"
            disabled={!canWrite || verifyBusy !== null}
            onClick={() => void handleVerify(false)}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${verifyBusy === 'check' ? 'animate-spin' : ''}`} />
            <span>
              {verifyBusy === 'check'
                ? 'Checking DNS...'
                : verified
                  ? 'Re-verify Ownership'
                  : 'Verify Ownership'}
            </span>
          </Button>
          <Button
            variant="danger"
            size="sm"
            disabled={!canDelete}
            title={canDelete ? 'Remove domain' : 'Only Organization Admins can delete domains'}
            onClick={() => setDeleteDomainOpen(true)}
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Remove Domain</span>
          </Button>
        </div>
      </div>

      <HonestNote>{providerDiagnostics.notice}</HonestNote>

      {/* Tabs */}
      <div className="border-b border-slate-200 dark:border-slate-800 overflow-x-auto">
        <nav
          className="flex items-center gap-1 min-w-max"
          role="tablist"
          aria-label="Domain management sections"
        >
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'border-orange-500 text-orange-600 dark:text-amber-400'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* TAB 1: OVERVIEW & OWNERSHIP VERIFICATION */}
      {activeTab === 'verification' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <Panel className="xl:col-span-2 p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  DNS TXT Ownership Verification
                </h2>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Publish this unique TXT challenge record at your registrar/DNS host. Verification
                  executes a real DNS lookup and locks domain ownership to {activeOrg.name}.
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                disabled={!canWrite || verifyBusy !== null}
                onClick={() => void handleVerify(true)}
              >
                <RotateCw className={`w-3.5 h-3.5 ${verifyBusy === 'rotate' ? 'animate-spin' : ''}`} />
                <span>Rotate TXT Token</span>
              </Button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
                <span className="text-[11px] text-slate-500 dark:text-slate-400">TXT Record Name</span>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <code className="font-mono font-semibold text-slate-900 dark:text-white break-all">
                    {txtRecordName}
                  </code>
                  <button
                    type="button"
                    aria-label="Copy TXT record name"
                    onClick={() => void copyText(txtRecordName, 'TXT record name')}
                    className="p-1 text-slate-400 hover:text-orange-500 cursor-pointer shrink-0"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
                <span className="text-[11px] text-slate-500 dark:text-slate-400">TXT Challenge Value</span>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <code className="font-mono font-semibold text-cyan-700 dark:text-cyan-400 break-all">
                    {txtChallengeValue}
                  </code>
                  <button
                    type="button"
                    aria-label="Copy TXT challenge value"
                    onClick={() => void copyText(txtChallengeValue, 'TXT challenge value')}
                    className="p-1 text-slate-400 hover:text-orange-500 cursor-pointer shrink-0"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>

            <dl className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Verified At</dt>
                <dd className="mt-1 font-mono text-slate-900 dark:text-white">
                  {formatTs(domain.verifiedAt)}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Last DNS Check</dt>
                <dd className="mt-1 font-mono text-slate-900 dark:text-white">
                  {formatTs(domain.lastCheckedAt)}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Challenge Expires</dt>
                <dd className="mt-1 font-mono text-slate-900 dark:text-white">
                  {formatTs(activeChallenge?.expiresAt)}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Lookup Attempts</dt>
                <dd className="mt-1 font-mono tabular-nums text-slate-900 dark:text-white">
                  {activeChallenge
                    ? `${activeChallenge.attemptCount} / ${activeChallenge.maxAttempts}`
                    : '0 / 25'}
                </dd>
              </div>
            </dl>

            {(lastVerifyResult || domain.lastVerificationError) && (
              <div
                className={`p-3.5 rounded-lg border text-xs ${
                  lastVerifyResult?.verified
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-900 dark:text-emerald-200'
                    : 'border-amber-500/40 bg-amber-500/10 text-amber-950 dark:text-amber-200'
                }`}
              >
                <p className="font-semibold">
                  {lastVerifyResult?.message || domain.lastVerificationError}
                </p>
                {lastVerifyResult && (
                  <p className="mt-1 font-mono text-[11px]">
                    Observed TXT records:{' '}
                    {lastVerifyResult.recordsObserved.length > 0
                      ? lastVerifyResult.recordsObserved.join(', ')
                      : 'None found'}
                  </p>
                )}
              </div>
            )}
          </Panel>

          <Panel className="p-5 space-y-4">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Associated Tunnels ({associatedTunnels.length})
            </h2>
            {associatedTunnels.length === 0 ? (
              <div className="text-xs text-slate-500 dark:text-slate-400 space-y-3">
                <p>No tunnels currently bind a hostname under {domain.domainName}.</p>
                <Button size="sm" variant="secondary" onClick={() => setActiveTab('hostnames')}>
                  Assign Tunnel Hostname
                </Button>
              </div>
            ) : (
              <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {associatedTunnels.map((t) => (
                  <li key={t.id} className="py-2.5 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => navigate(`/app/tunnels/${encodeURIComponent(t.id)}`)}
                        className="font-semibold text-slate-900 dark:text-white hover:text-orange-500 truncate block cursor-pointer"
                      >
                        {t.name}
                      </button>
                      <p className="font-mono text-[11px] text-cyan-700 dark:text-cyan-400 truncate">
                        {t.hostname}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500 shrink-0">
                      {t.observedState || t.status}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 2: DNS RECORDS */}
      {activeTab === 'dns' && (
        <div className="space-y-5">
          {/* Customer Manual DNS Instructions */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Customer DNS Instructions (Manual Setup)
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Publish these records at your DNS registrar. MCQUEENLINK does not overwrite your
                external DNS zone when provider integration is unconfigured.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4">Purpose</th>
                    <th className="py-2.5 px-4">Type</th>
                    <th className="py-2.5 px-4">Host / FQDN</th>
                    <th className="py-2.5 px-4">Target Value</th>
                    <th className="py-2.5 px-4 text-right">TTL</th>
                    <th className="py-2.5 px-4 text-right">Copy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {customerInstructions.map((inst) => (
                    <tr key={inst.id}>
                      <td className="py-3 px-4 font-medium text-slate-800 dark:text-slate-200">
                        {inst.purpose}
                      </td>
                      <td className="py-3 px-4 font-mono font-semibold text-orange-600 dark:text-amber-400">
                        {inst.recordType}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-900 dark:text-slate-100">
                        {inst.fqdn}
                      </td>
                      <td className="py-3 px-4 font-mono text-cyan-700 dark:text-cyan-400 max-w-xs truncate">
                        {inst.targetValue}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                        {inst.ttl}s
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          type="button"
                          aria-label={`Copy ${inst.recordType} target for ${inst.fqdn}`}
                          onClick={() => void copyText(inst.targetValue, `${inst.recordType} value`)}
                          className="p-1.5 text-slate-500 hover:text-orange-500 cursor-pointer"
                        >
                          <Copy className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Saved DNS Records CRUD */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  Saved DNS Records ({domainDnsRecords.length})
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Authority split: {providerManaged.length} provider-managed ·{' '}
                  {savedCustomRecords.length} customer instruction records.
                </p>
              </div>
              <Button size="sm" disabled={!canWrite} onClick={openCreateDnsModal}>
                <Plus className="w-3.5 h-3.5" />
                <span>Add DNS Record</span>
              </Button>
            </div>

            {domainDnsRecords.length === 0 ? (
              <EmptyState
                title="No DNS records saved for this domain"
                description="Add A, AAAA, CNAME, TXT, or MX records to document and validate your domain DNS configuration."
                action={
                  <Button size="sm" disabled={!canWrite} onClick={openCreateDnsModal}>
                    Add DNS Record
                  </Button>
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4">Type</th>
                      <th className="py-3 px-4">Name</th>
                      <th className="py-3 px-4">Target / Value</th>
                      <th className="py-3 px-4 text-right">TTL</th>
                      <th className="py-3 px-4">Authority &amp; Status</th>
                      <th className="py-3 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono text-xs">
                    {domainDnsRecords.map((rec) => (
                      <tr key={rec.id} className="hover:bg-slate-50 dark:hover:bg-[#141E33]/50">
                        <td className="py-3 px-4 font-semibold text-orange-600 dark:text-amber-400">
                          {rec.type}
                          {rec.type === 'MX' && rec.priority !== undefined ? ` (${rec.priority})` : ''}
                        </td>
                        <td className="py-3 px-4 text-slate-900 dark:text-white">
                          {rec.name === '@' ? domain.domainName : `${rec.name}.${domain.domainName}`}
                        </td>
                        <td className="py-3 px-4 text-slate-600 dark:text-slate-300 max-w-xs truncate">
                          {rec.content}
                        </td>
                        <td className="py-3 px-4 text-right tabular-nums text-slate-600 dark:text-slate-300">
                          {rec.ttl}s
                        </td>
                        <td className="py-3 px-4 font-sans">
                          <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                            {rec.managedBy === 'provider_managed'
                              ? 'Provider Managed'
                              : 'Customer Instruction'}
                          </span>
                          <span className="block text-[11px] font-mono text-amber-700 dark:text-amber-400">
                            {rec.validationStatus || rec.syncState || 'Provider Required'}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-right">
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              disabled={!canWrite}
                              aria-label={`Edit ${rec.type} record ${rec.name}`}
                              onClick={() => openEditDnsModal(rec)}
                              className="p-1.5 rounded-lg text-slate-500 hover:text-orange-500 disabled:opacity-40 cursor-pointer"
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={!canWrite}
                              aria-label={`Delete ${rec.type} record ${rec.name}`}
                              onClick={() => setDeleteRecordTarget(rec)}
                              className="p-1.5 rounded-lg text-slate-500 hover:text-rose-600 disabled:opacity-40 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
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

      {/* TAB 3: TUNNEL HOSTNAMES */}
      {activeTab === 'hostnames' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <Panel className="p-5 space-y-4">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Assign Tunnel Hostname
            </h2>
            {!verified ? (
              <div className="p-3.5 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-950 dark:text-amber-200 space-y-2">
                <p className="font-semibold">Domain Verification Required</p>
                <p>
                  Verify ownership of <code className="font-mono">{domain.domainName}</code> before
                  assigning tunnel hostnames to prevent domain takeover.
                </p>
                <Button size="sm" variant="secondary" onClick={() => setActiveTab('verification')}>
                  Go to Verification
                </Button>
              </div>
            ) : tunnels.length === 0 ? (
              <div className="p-4 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 text-xs text-slate-500 space-y-2">
                <Server className="w-5 h-5 text-slate-400" />
                <p>Create a tunnel in {activeOrg.name} first before binding a hostname.</p>
                <Button size="sm" onClick={() => navigate('/app/tunnels')}>
                  Open Tunnels
                </Button>
              </div>
            ) : (
              <form onSubmit={handleAssignHostname} className="space-y-4">
                <div>
                  <label
                    htmlFor="bind-subdomain"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Subdomain (use @ for apex)
                  </label>
                  <input
                    id="bind-subdomain"
                    type="text"
                    disabled={!canWriteTunnel}
                    value={assignSubdomain}
                    onChange={(e) => {
                      setAssignSubdomain(e.target.value);
                      setAssignError(null);
                    }}
                    placeholder="app or api"
                    className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100"
                  />
                </div>

                <div>
                  <label
                    htmlFor="bind-tunnel"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Target Tunnel
                  </label>
                  <select
                    id="bind-tunnel"
                    disabled={!canWriteTunnel}
                    value={assignTunnelId}
                    onChange={(e) => {
                      setAssignTunnelId(e.target.value);
                      setAssignError(null);
                    }}
                    className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100"
                  >
                    {tunnels.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name} ({t.localOrigin})
                      </option>
                    ))}
                  </select>
                </div>

                <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={assignPrimary}
                    onChange={(e) => setAssignPrimary(e.target.checked)}
                    className="accent-orange-500"
                  />
                  <span>Set as primary public hostname for this tunnel</span>
                </label>

                <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 text-xs">
                  <span className="text-slate-500 dark:text-slate-400">Resulting Hostname:</span>
                  <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                    {candidateFqdn}
                  </p>
                  {candidateConflict.conflict && (
                    <p className="mt-1 text-rose-600 dark:text-rose-400">
                      {candidateConflict.reason}
                    </p>
                  )}
                </div>

                {assignError && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">{assignError}</p>
                )}

                <Button
                  type="submit"
                  className="w-full"
                  disabled={!canWriteTunnel || assignBusy || candidateConflict.conflict}
                >
                  <span>{assignBusy ? 'Assigning...' : 'Bind Hostname to Tunnel'}</span>
                </Button>
              </form>
            )}
          </Panel>

          <Panel className="xl:col-span-2 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Bound Tunnel Hostnames ({domainBindings.length})
              </h2>
            </div>
            {domainBindings.length === 0 ? (
              <EmptyState
                title="No hostnames bound under this domain"
                description="Assign a subdomain on the left to bind a tunnel to this verified domain."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-4">Hostname</th>
                      <th className="py-3 px-4">Tunnel</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {domainBindings.map((b) => (
                      <tr key={b.id}>
                        <td className="py-3 px-4 font-mono font-semibold text-slate-900 dark:text-white">
                          {b.hostname}
                          {b.isPrimary && (
                            <span className="ml-2 text-[10px] font-sans font-semibold text-cyan-700 dark:text-cyan-400">
                              Primary
                            </span>
                          )}
                        </td>
                        <td className="py-3 px-4">
                          <button
                            type="button"
                            onClick={() => navigate(`/app/tunnels/${encodeURIComponent(b.tunnelId)}`)}
                            className="text-slate-700 dark:text-slate-300 hover:text-orange-500 cursor-pointer"
                          >
                            {b.tunnelName || b.tunnelId}
                          </button>
                        </td>
                        <td className="py-3 px-4 font-mono text-amber-700 dark:text-amber-400">
                          {b.status}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            disabled={!canWriteTunnel}
                            aria-label={`Remove hostname binding ${b.hostname}`}
                            onClick={() =>
                              void removeTunnelHostname(b.tunnelId, b.id).then((ok) => {
                                if (ok) void loadDetail();
                              })
                            }
                            className="p-1.5 rounded-lg text-slate-500 hover:text-rose-600 disabled:opacity-40 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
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

      {/* TAB 4: TLS CERTIFICATES */}
      {activeTab === 'tls' && (
        <div className="space-y-5">
          <Panel className="p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  TLS Certificate Lifecycle
                </h2>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Tracks certificate provisioning state, issuer, SANs, expiration, and renewal
                  status. Private keys are never stored in metadata tables or exposed to the UI.
                </p>
              </div>
              <div className="flex flex-col sm:flex-row sm:items-center gap-2 shrink-0">
                <input
                  type="text"
                  aria-label="Certificate hostname"
                  value={certHostnameInput}
                  onChange={(e) => setCertHostnameInput(e.target.value)}
                  placeholder={domain.domainName}
                  className="h-9 w-full sm:w-56 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
                <Button
                  size="sm"
                  disabled={!canWrite || certBusy}
                  onClick={() => void handleRequestCert()}
                  className="whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${certBusy ? 'animate-spin' : ''}`} />
                  <span>{certBusy ? 'Checking CA...' : 'Check / Request Certificate'}</span>
                </Button>
              </div>
            </div>

            {!providerDiagnostics.acmeProviderConfigured && (
              <div className="p-3.5 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-950 dark:text-amber-200 flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                <div>
                  <span className="font-semibold">ACME Certificate Authority Not Configured:</span>{' '}
                  The control plane tracks honest certificate lifecycle states (
                  <code className="font-mono">Not Configured</code>,{' '}
                  <code className="font-mono">Pending</code>,{' '}
                  <code className="font-mono">Issued</code>,{' '}
                  <code className="font-mono">Active</code>,{' '}
                  <code className="font-mono">Renewal Required</code>,{' '}
                  <code className="font-mono">Expired</code>,{' '}
                  <code className="font-mono">Failed</code>) and will never report a certificate as{' '}
                  <code className="font-mono">Issued</code> until a real ACME provider is configured.
                </div>
              </div>
            )}

            <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
              {domainCertificates.length === 0 ? (
                <p className="py-6 text-xs text-slate-500">
                  No certificate metadata recorded yet. Click &ldquo;Check / Request Certificate&rdquo; to
                  record certificate readiness for this domain.
                </p>
              ) : (
                domainCertificates.map((cert) => {
                  const tone = getCertificateStatusTone(cert.status);
                  return (
                    <div key={cert.id} className="py-4 space-y-2 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                            {cert.hostname}
                          </span>
                          <span
                            className={`px-2.5 py-0.5 rounded-md border font-mono ${tone.badgeClass}`}
                          >
                            {cert.status}
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400">
                          Private Key Stored in Metadata: {cert.privateKeyStored ? 'Yes' : 'No (Zero Plaintext)'}
                        </span>
                      </div>

                      <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">Provider / Issuer</dt>
                          <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                            {cert.provider} · {cert.issuer}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">SAN Domains</dt>
                          <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                            {cert.sanDomains && cert.sanDomains.length > 0
                              ? cert.sanDomains.join(', ')
                              : cert.hostname}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">Renewal Status</dt>
                          <dd className="mt-0.5 font-mono text-amber-700 dark:text-amber-300">
                            {cert.renewalStatus}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-slate-500 dark:text-slate-400">Expires At</dt>
                          <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                            {cert.expiresAt ? formatTs(cert.expiresAt) : 'Not issued'}
                          </dd>
                        </div>
                      </dl>

                      {cert.lastError && (
                        <p className="text-amber-800 dark:text-amber-300 font-mono text-[11px]">
                          Diagnostic: {cert.lastError}
                        </p>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 5: ACTIVITY HISTORY */}
      {activeTab === 'activity' && (
        <Panel className="p-5 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Domain Activity History
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Audit trail of domain registration, TXT challenge checks, DNS record updates,
                hostname bindings, and TLS checks.
              </p>
            </div>
            <Button variant="secondary" size="sm" onClick={() => void loadDetail()}>
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </Button>
          </div>

          {eventsList.length === 0 ? (
            <p className="text-xs text-slate-500 py-4">No domain events recorded yet.</p>
          ) : (
            <div className="space-y-2.5">
              {eventsList.map((ev) => (
                <div
                  key={ev.id}
                  className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-orange-600 dark:text-amber-400">
                        {ev.eventType}
                      </span>
                      <span className="font-mono text-slate-500">· {ev.status}</span>
                    </div>
                    <p className="text-slate-800 dark:text-slate-200">{ev.message}</p>
                    <p className="text-[11px] text-slate-500 font-mono">
                      Actor: {ev.actorEmail} ({ev.actorRole})
                    </p>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500 shrink-0 tabular-nums">
                    {formatTs(ev.createdAt)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {/* Add / Edit DNS Record Modal */}
      <Modal
        open={dnsModalOpen}
        onClose={() => setDnsModalOpen(false)}
        title={editingRecord ? 'Edit DNS Record' : 'Add DNS Record'}
        description={`Save a DNS configuration record for ${domain.domainName}.`}
      >
        <form onSubmit={handleSaveDns} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="dom-dns-type"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Record Type
              </label>
              <select
                id="dom-dns-type"
                value={dnsType}
                onChange={(e) => setDnsType(e.target.value as DnsRecordType)}
                className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                {(['CNAME', 'A', 'AAAA', 'TXT', 'MX'] as const).map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="dom-dns-ttl"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                TTL (60 – 86,400 seconds)
              </label>
              <input
                id="dom-dns-ttl"
                type="number"
                min={60}
                max={86400}
                value={dnsTtl}
                onChange={(e) => setDnsTtl(Number(e.target.value))}
                className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
              {dnsErrors.ttl && <p className="mt-1 text-xs text-rose-500">{dnsErrors.ttl}</p>}
            </div>
          </div>

          <div>
            <label
              htmlFor="dom-dns-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Host / Subdomain
            </label>
            <input
              id="dom-dns-name"
              type="text"
              value={dnsName}
              onChange={(e) => setDnsName(e.target.value)}
              placeholder="app or @"
              className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
            {dnsErrors.name && <p className="mt-1 text-xs text-rose-500">{dnsErrors.name}</p>}
          </div>

          <div>
            <label
              htmlFor="dom-dns-content"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Value / Target
            </label>
            <input
              id="dom-dns-content"
              type="text"
              value={dnsContent}
              onChange={(e) => setDnsContent(e.target.value)}
              placeholder={
                dnsType === 'A'
                  ? '203.0.113.42'
                  : dnsType === 'AAAA'
                    ? '2001:db8::1'
                    : dnsType === 'MX'
                      ? 'mail.yourdomain.org'
                      : 'tnl-id.tunnel.mcqueenlink.net'
              }
              className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
            {dnsErrors.content && <p className="mt-1 text-xs text-rose-500">{dnsErrors.content}</p>}
          </div>

          {dnsType === 'MX' && (
            <div>
              <label
                htmlFor="dom-dns-priority"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                MX Priority (0 – 65,535)
              </label>
              <input
                id="dom-dns-priority"
                type="number"
                min={0}
                max={65535}
                value={dnsPriority}
                onChange={(e) => setDnsPriority(Number(e.target.value))}
                className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
              {dnsErrors.priority && (
                <p className="mt-1 text-xs text-rose-500">{dnsErrors.priority}</p>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setDnsModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={dnsSaving}>
              <span>{dnsSaving ? 'Saving...' : editingRecord ? 'Save Changes' : 'Save Record'}</span>
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteRecordTarget)}
        onClose={() => setDeleteRecordTarget(null)}
        onConfirm={() => {
          if (deleteRecordTarget) {
            void deleteDnsRecord(domain.id, deleteRecordTarget.id).then((ok) => {
              if (ok) {
                setDeleteRecordTarget(null);
                void loadDetail();
              }
            });
          }
        }}
        title={`Delete ${deleteRecordTarget?.type || ''} record "${deleteRecordTarget?.name || ''}"?`}
        description="Removes this DNS instruction or provider-managed record from this domain."
        confirmLabel="Delete Record"
      />

      <ConfirmDialog
        open={deleteDomainOpen}
        onClose={() => setDeleteDomainOpen(false)}
        onConfirm={() => {
          void deleteDomain(domain.id).then((ok) => {
            if (ok) {
              setDeleteDomainOpen(false);
              navigate('/app/domains');
            }
          });
        }}
        title={`Remove domain "${domain.domainName}"?`}
        description={
          associatedTunnels.length > 0
            ? `Blocked while ${associatedTunnels.length} tunnel(s) still reference this domain. Detach or reassign tunnel hostnames first.`
            : 'Permanently removes this domain, verification challenges, DNS records, and certificate metadata from this workspace.'
        }
        confirmLabel="Remove Domain"
      />
    </div>
  );
};
