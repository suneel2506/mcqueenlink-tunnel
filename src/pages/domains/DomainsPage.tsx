import React, { useMemo, useState } from 'react';
import {
  ArrowUpDown,
  CheckCircle2,
  Clock,
  ExternalLink,
  Globe,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import type { Domain, DomainStatus } from '../../types';
import {
  type DomainSortField,
  filterAndSortDomains,
  getCertificateStatusTone,
  getDomainStatusTone,
  isDomainOwnershipVerified,
} from '../../utils/domainManagement';
import { hasPermission } from '../../utils/tunnelState';
import {
  ApiErrorBanner,
  Button,
  EmptyState,
  HonestNote,
  LoadingRows,
  Panel,
} from '../../components/ui/Primitives';
import { ConfirmDialog } from '../../components/ui/Modal';
import { AddDomainModal } from './AddDomainModal';

const STATUS_FILTERS: Array<DomainStatus | 'All'> = [
  'All',
  'Pending Verification',
  'Verified',
  'Active',
  'DNS Misconfigured',
  'Disabled',
  'Error',
];

function renderDomainStatusIcon(status: DomainStatus) {
  if (isDomainOwnershipVerified(status)) {
    return <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />;
  }
  if (status === 'DNS Misconfigured' || status === 'Error') {
    return <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />;
  }
  return <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />;
}

export const DomainsPage: React.FC = () => {
  const { navigate } = useRouter();
  const {
    activeOrg,
    apiStatus,
    apiError,
    refreshBackendData,
    isLoadingData,
    domains,
    tunnels,
    tunnelHostnames,
    domainProviderDiagnostics,
    currentUser,
    verifyDomain,
    deleteDomain,
  } = useAppState();

  const [addModalOpen, setAddModalOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<DomainStatus | 'All'>('All');
  const [sortBy, setSortBy] = useState<DomainSortField>('createdAt');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Domain | null>(null);

  const canWrite = hasPermission(currentUser.role, 'dns:write');
  const canDelete = hasPermission(currentUser.role, 'dns:delete');

  const filteredDomains = useMemo(
    () =>
      filterAndSortDomains(domains, {
        search,
        status: statusFilter,
        sortBy,
        sortDir,
      }),
    [domains, search, statusFilter, sortBy, sortDir],
  );

  const stats = useMemo(() => {
    const verified = domains.filter((d) => isDomainOwnershipVerified(d.status)).length;
    const pending = domains.filter((d) => d.status === 'Pending Verification').length;
    const issues = domains.filter(
      (d) => d.status === 'DNS Misconfigured' || d.status === 'Error',
    ).length;
    return { total: domains.length, verified, pending, issues };
  }, [domains]);

  const countAssociatedTunnels = (dom: Domain): number => {
    const ids = new Set<string>();
    for (const t of tunnels) {
      if (t.domainId === dom.id || t.hostname.toLowerCase().endsWith(`.${dom.domainName.toLowerCase()}`) || t.hostname.toLowerCase() === dom.domainName.toLowerCase()) {
        ids.add(t.id);
      }
    }
    for (const b of tunnelHostnames) {
      if (b.domainId === dom.id) {
        ids.add(b.tunnelId);
      }
    }
    return Math.max(ids.size, dom.routedTunnels || 0);
  };

  const handleQuickVerify = async (dom: Domain) => {
    setVerifyingId(dom.id);
    try {
      await verifyDomain(dom.id, false);
    } finally {
      setVerifyingId(null);
    }
  };

  const deleteTargetBoundCount = deleteTarget ? countAssociatedTunnels(deleteTarget) : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Domains
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Verify domain ownership via DNS TXT, manage DNS instructions, bind tunnel hostnames, and
            inspect TLS certificate status for {activeOrg.name}.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button variant="secondary" onClick={() => navigate('/app/dns')}>
            DNS Records
          </Button>
          <Button disabled={!canWrite} onClick={() => setAddModalOpen(true)}>
            <Plus className="w-4 h-4" />
            <span>Add Domain</span>
          </Button>
        </div>
      </div>

      {apiStatus === 'error' && apiError && (
        <ApiErrorBanner message={apiError} onRetry={() => void refreshBackendData()} />
      )}

      <HonestNote>{domainProviderDiagnostics.notice}</HonestNote>

      {/* Summary Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E1628]/92 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Total Domains</p>
          <p className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
            {stats.total}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Verified / Active</p>
          <p className="mt-1 font-display text-2xl font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
            {stats.verified}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Pending Verification</p>
          <p className="mt-1 font-display text-2xl font-bold tabular-nums text-amber-600 dark:text-amber-400">
            {stats.pending}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Misconfigured / Error</p>
          <p className="mt-1 font-display text-2xl font-bold tabular-nums text-rose-600 dark:text-rose-400">
            {stats.issues}
          </p>
        </div>
      </div>

      {/* Search, Filter & Sort Controls */}
      <Panel className="p-4">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-5 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search domains"
              placeholder="Search by domain name, DNS mode, or status..."
              className="w-full h-10 pl-9 pr-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
            />
          </div>

          <div className="md:col-span-4">
            <select
              aria-label="Filter domains by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as DomainStatus | 'All')}
              className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100"
            >
              {STATUS_FILTERS.map((st) => (
                <option key={st} value={st}>
                  Status: {st}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3 flex items-center gap-2">
            <select
              aria-label="Sort domains"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as DomainSortField)}
              className="flex-1 h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100"
            >
              <option value="createdAt">Sort: Created Date</option>
              <option value="name">Sort: Domain Name</option>
              <option value="status">Sort: Status</option>
            </select>
            <button
              type="button"
              aria-label={`Sort direction ${sortDir === 'asc' ? 'ascending' : 'descending'}`}
              onClick={() => setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'))}
              className="h-10 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#141E33] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <ArrowUpDown className="w-4 h-4" />
            </button>
          </div>
        </div>
      </Panel>

      {/* Domain List */}
      {isLoadingData ? (
        <Panel>
          <LoadingRows rows={4} />
        </Panel>
      ) : domains.length === 0 ? (
        <Panel>
          <EmptyState
            icon={<Globe className="w-5 h-5" />}
            title="No domains registered in this workspace"
            description="Add a domain you control to generate a TXT ownership challenge, assign tunnel hostnames, and inspect DNS & TLS status."
            action={
              <Button disabled={!canWrite} onClick={() => setAddModalOpen(true)}>
                <Plus className="w-4 h-4" />
                <span>Add First Domain</span>
              </Button>
            }
          />
        </Panel>
      ) : filteredDomains.length === 0 ? (
        <Panel>
          <EmptyState
            title="No domains match your filters"
            description="Clear your search query or change the status filter to see registered domains."
            action={
              <Button
                variant="secondary"
                onClick={() => {
                  setSearch('');
                  setStatusFilter('All');
                }}
              >
                Reset Filters
              </Button>
            }
          />
        </Panel>
      ) : (
        <Panel className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-4">Domain</th>
                  <th className="py-3 px-4">Ownership Status</th>
                  <th className="py-3 px-4">DNS Configuration</th>
                  <th className="py-3 px-4">TLS Certificate</th>
                  <th className="py-3 px-4 text-right">Tunnels</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredDomains.map((dom) => {
                  const statusTone = getDomainStatusTone(dom.status);
                  const certTone = getCertificateStatusTone(dom.certificateStatus);
                  const boundCount = countAssociatedTunnels(dom);
                  const verified = isDomainOwnershipVerified(dom.status);

                  return (
                    <tr
                      key={dom.id}
                      className="hover:bg-slate-50/90 dark:hover:bg-[#141E33]/50 transition-colors"
                    >
                      <td className="py-3.5 px-4 align-top">
                        <button
                          type="button"
                          onClick={() => navigate(`/app/domains/${encodeURIComponent(dom.id)}`)}
                          className="font-mono text-sm font-semibold text-slate-900 dark:text-white hover:text-orange-600 dark:hover:text-amber-400 inline-flex items-center gap-1.5 cursor-pointer text-left"
                        >
                          <span>{dom.domainName}</span>
                          <ExternalLink className="w-3.5 h-3.5 opacity-60 shrink-0" aria-hidden="true" />
                        </button>
                        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono">
                          {dom.dnsProvider} · Added {dom.createdAt}
                        </p>
                      </td>

                      <td className="py-3.5 px-4 align-top">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border text-xs font-medium whitespace-nowrap ${statusTone.badgeClass}`}
                        >
                          {renderDomainStatusIcon(dom.status)}
                          <span>{dom.status}</span>
                        </span>
                        {dom.lastCheckedAt && (
                          <p className="mt-1 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                            Checked {dom.lastCheckedAt.slice(0, 10)}
                          </p>
                        )}
                      </td>

                      <td className="py-3.5 px-4 align-top text-xs">
                        <span
                          className={`font-medium ${
                            dom.dnsConfigured
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-amber-700 dark:text-amber-400'
                          }`}
                        >
                          {dom.dnsConfigured ? 'Provider Configured' : 'Manual Instructions'}
                        </span>
                        <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 max-w-xs line-clamp-2">
                          {dom.dnsStatusDetail ||
                            `TXT _mcqueenlink-verification.${dom.domainName}`}
                        </p>
                      </td>

                      <td className="py-3.5 px-4 align-top">
                        <span
                          className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-md border text-xs font-mono whitespace-nowrap ${certTone.badgeClass}`}
                        >
                          {dom.certificateStatus}
                        </span>
                        <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                          {dom.certificateExpiry || 'Not issued'}
                        </p>
                      </td>

                      <td className="py-3.5 px-4 align-top text-right font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-white">
                        {boundCount}
                      </td>

                      <td className="py-3.5 px-4 align-top text-right">
                        <div className="inline-flex items-center justify-end gap-2">
                          {!verified && (
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={!canWrite || verifyingId === dom.id}
                              onClick={() => void handleQuickVerify(dom)}
                            >
                              <ShieldCheck className="w-3.5 h-3.5" />
                              <span>{verifyingId === dom.id ? 'Checking...' : 'Verify'}</span>
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => navigate(`/app/domains/${encodeURIComponent(dom.id)}`)}
                          >
                            Details
                          </Button>
                          <button
                            type="button"
                            disabled={!canDelete}
                            onClick={() => setDeleteTarget(dom)}
                            aria-label={`Delete domain ${dom.domainName}`}
                            title={
                              canDelete
                                ? `Remove domain ${dom.domainName}`
                                : 'Only Organization Admins can remove domains'
                            }
                            className="p-2 rounded-lg text-slate-500 hover:text-rose-600 hover:bg-rose-500/10 disabled:opacity-40 cursor-pointer"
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
        </Panel>
      )}

      <AddDomainModal
        open={addModalOpen}
        onClose={() => setAddModalOpen(false)}
        onOpenDomain={(domId) => navigate(`/app/domains/${encodeURIComponent(domId)}`)}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) {
            void deleteDomain(deleteTarget.id).then((ok) => {
              if (ok) setDeleteTarget(null);
            });
          }
        }}
        title={`Remove domain "${deleteTarget?.domainName || ''}"?`}
        description={
          deleteTargetBoundCount > 0
            ? `Warning: ${deleteTargetBoundCount} tunnel hostname(s) currently reference this domain. Safe removal requires detaching all bound tunnel hostnames first.`
            : 'Removes this domain, its verification challenge, and saved DNS instruction records from this organization.'
        }
        confirmLabel={deleteTargetBoundCount > 0 ? 'Attempt Safe Removal' : 'Remove Domain'}
      />
    </div>
  );
};
