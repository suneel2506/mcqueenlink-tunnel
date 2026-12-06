import React, { useEffect, useMemo, useState } from 'react';
import { Copy, Edit3, Plus, Search, Trash2 } from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import type { DnsManagedBy, DnsRecord, DnsRecordType } from '../../types';
import {
  buildCustomerDnsInstructions,
  splitDnsRecordsByAuthority,
  validatePhase6DnsRecord,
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
import { ConfirmDialog, Modal } from '../../components/ui/Modal';

const RECORD_TYPES: DnsRecordType[] = ['CNAME', 'A', 'AAAA', 'TXT', 'MX'];

export const DnsRecordsPage: React.FC = () => {
  const { navigate } = useRouter();
  const {
    activeOrg,
    apiStatus,
    apiError,
    refreshBackendData,
    isLoadingData,
    domains,
    dnsRecords,
    domainChallenges,
    tunnelHostnames,
    domainProviderDiagnostics,
    currentUser,
    createDnsRecord,
    updateDnsRecord,
    deleteDnsRecord,
    addToast,
  } = useAppState();

  const [selectedDomainId, setSelectedDomainId] = useState<string>('all');
  const [typeFilter, setTypeFilter] = useState<DnsRecordType | 'All'>('All');
  const [authorityFilter, setAuthorityFilter] = useState<DnsManagedBy | 'all'>('all');
  const [search, setSearch] = useState('');

  // Modal state for Add / Edit
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<DnsRecord | null>(null);
  const [domainId, setDomainId] = useState(domains[0]?.id || '');
  const [type, setType] = useState<DnsRecordType>('CNAME');
  const [name, setName] = useState('');
  const [content, setContent] = useState('');
  const [ttl, setTtl] = useState(300);
  const [priority, setPriority] = useState(10);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<DnsRecord | null>(null);

  const canWrite = hasPermission(currentUser.role, 'dns:write');

  useEffect(() => {
    if (!domainId && domains.length > 0) {
      setDomainId(domains[0].id);
    }
  }, [domains, domainId]);

  const visibleRecords = useMemo(() => {
    const q = search.trim().toLowerCase();
    return dnsRecords.filter((r) => {
      if (selectedDomainId !== 'all' && r.domainId !== selectedDomainId) return false;
      if (typeFilter !== 'All' && r.type !== typeFilter) return false;
      const authority: DnsManagedBy =
        r.managedBy === 'provider_managed' ? 'provider_managed' : 'customer_instruction';
      if (authorityFilter !== 'all' && authority !== authorityFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.domainName.toLowerCase().includes(q) ||
        r.content.toLowerCase().includes(q) ||
        r.type.toLowerCase().includes(q)
      );
    });
  }, [dnsRecords, selectedDomainId, typeFilter, authorityFilter, search]);

  const { providerManaged, customerInstructions: savedCustomerRecords } = useMemo(
    () => splitDnsRecordsByAuthority(visibleRecords),
    [visibleRecords],
  );

  const generatedInstructions = useMemo(() => {
    const targetDomains =
      selectedDomainId === 'all'
        ? domains
        : domains.filter((d) => d.id === selectedDomainId);
    return targetDomains.flatMap((dom) => {
      const challenge = domainChallenges.find((c) => c.domainId === dom.id && !c.revokedAt) || null;
      const bindings = tunnelHostnames.filter((h) => h.domainId === dom.id);
      return buildCustomerDnsInstructions(dom, challenge, bindings).map((inst) => ({
        ...inst,
        domainId: dom.id,
      }));
    });
  }, [domains, selectedDomainId, domainChallenges, tunnelHostnames]);

  const copyValue = async (val: string, label: string) => {
    try {
      await navigator.clipboard.writeText(val);
      addToast({ title: `${label} copied`, variant: 'info' });
    } catch {
      addToast({ title: `Copy ${label} manually`, variant: 'info' });
    }
  };

  const openCreateModal = () => {
    setEditingRecord(null);
    setDomainId(selectedDomainId !== 'all' ? selectedDomainId : domains[0]?.id || '');
    setType('CNAME');
    setName('');
    setContent('');
    setTtl(300);
    setPriority(10);
    setErrors({});
    setModalOpen(true);
  };

  const openEditModal = (rec: DnsRecord) => {
    setEditingRecord(rec);
    setDomainId(rec.domainId);
    setType(rec.type);
    setName(rec.name);
    setContent(rec.content);
    setTtl(rec.ttl);
    setPriority(rec.priority ?? 10);
    setErrors({});
    setModalOpen(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validatePhase6DnsRecord({
      type,
      name,
      content,
      ttl,
      priority: type === 'MX' ? priority : undefined,
    });
    if (!check.valid || !domainId) {
      setErrors({
        ...check.errors,
        ...(domainId ? {} : { domainId: 'Select a domain first.' }),
      });
      return;
    }

    setErrors({});
    setSaving(true);
    try {
      const payload = {
        type,
        name: name.trim().toLowerCase(),
        content: content.trim(),
        ttl: Number(ttl),
        priority: type === 'MX' ? Number(priority) : undefined,
        proxied: false,
      };
      const saved = editingRecord
        ? await updateDnsRecord(domainId, editingRecord.id, payload)
        : await createDnsRecord(domainId, payload);
      if (saved) {
        setModalOpen(false);
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            DNS Records
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Manage A, AAAA, CNAME, TXT, and MX records for {activeOrg.name}, separated cleanly
            between customer manual DNS instructions and provider-managed zones.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button variant="secondary" onClick={() => navigate('/app/domains')}>
            View Domains
          </Button>
          <Button disabled={!canWrite || domains.length === 0} onClick={openCreateModal}>
            <Plus className="w-4 h-4" />
            <span>Add DNS Record</span>
          </Button>
        </div>
      </div>

      {apiStatus === 'error' && apiError && (
        <ApiErrorBanner message={apiError} onRetry={() => void refreshBackendData()} />
      )}

      <HonestNote>{domainProviderDiagnostics.notice}</HonestNote>

      {/* Filters */}
      <Panel className="p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setSelectedDomainId('all')}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg cursor-pointer ${
              selectedDomainId === 'all'
                ? 'bg-orange-500 text-slate-950 font-semibold'
                : 'bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
            }`}
          >
            All Domains ({dnsRecords.length})
          </button>
          {domains.map((d) => (
            <button
              key={d.id}
              type="button"
              onClick={() => setSelectedDomainId(d.id)}
              className={`px-3 py-1.5 text-xs font-mono rounded-lg cursor-pointer ${
                selectedDomainId === d.id
                  ? 'bg-orange-500 text-slate-950 font-semibold'
                  : 'bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
              }`}
            >
              {d.domainName}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-6 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              aria-label="Search DNS records"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search host, target value, or domain..."
              className="w-full h-10 pl-9 pr-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="md:col-span-3">
            <select
              aria-label="Filter DNS records by type"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value as DnsRecordType | 'All')}
              className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100"
            >
              <option value="All">All Types</option>
              {RECORD_TYPES.map((rt) => (
                <option key={rt} value={rt}>
                  Type: {rt}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-3">
            <select
              aria-label="Filter DNS records by management authority"
              value={authorityFilter}
              onChange={(e) => setAuthorityFilter(e.target.value as DnsManagedBy | 'all')}
              className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100"
            >
              <option value="all">Authority: All ({visibleRecords.length})</option>
              <option value="customer_instruction">
                Customer Instructions ({savedCustomerRecords.length})
              </option>
              <option value="provider_managed">
                Provider Managed ({providerManaged.length})
              </option>
            </select>
          </div>
        </div>
      </Panel>

      {/* Section 1: Generated Customer Manual DNS Instructions */}
      {generatedInstructions.length > 0 && (
        <Panel className="overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Customer Manual DNS Setup Instructions
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Required TXT verification and tunnel routing CNAME entries to configure at your
                external DNS provider.
              </p>
            </div>
            <span className="text-xs font-mono text-amber-700 dark:text-amber-400 shrink-0">
              {generatedInstructions.length} instructions
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4">Purpose</th>
                  <th className="py-2.5 px-4">Type</th>
                  <th className="py-2.5 px-4">FQDN</th>
                  <th className="py-2.5 px-4">Value / Target</th>
                  <th className="py-2.5 px-4 text-right">TTL</th>
                  <th className="py-2.5 px-4 text-right">Copy</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {generatedInstructions.map((inst) => (
                  <tr key={inst.id}>
                    <td className="py-2.5 px-4 font-medium text-slate-800 dark:text-slate-200">
                      {inst.purpose}
                    </td>
                    <td className="py-2.5 px-4 font-mono font-semibold text-orange-600 dark:text-amber-400">
                      {inst.recordType}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-900 dark:text-slate-100">
                      {inst.fqdn}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-cyan-700 dark:text-cyan-400 max-w-xs truncate">
                      {inst.targetValue}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {inst.ttl}s
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        aria-label={`Copy value for ${inst.fqdn}`}
                        onClick={() => void copyValue(inst.targetValue, `${inst.recordType} value`)}
                        className="p-1.5 rounded text-slate-500 hover:text-orange-500 cursor-pointer"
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
      )}

      {/* Section 2: Saved DNS Records */}
      <Panel className="overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Saved DNS Records
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {providerManaged.length} provider-managed · {savedCustomerRecords.length} customer-instruction records
            </p>
          </div>
        </div>

        {isLoadingData ? (
          <LoadingRows rows={4} />
        ) : domains.length === 0 ? (
          <EmptyState
            title="Register a domain first"
            description="Add an owned domain before saving DNS records."
            action={<Button onClick={() => navigate('/app/domains')}>Open Domains</Button>}
          />
        ) : visibleRecords.length === 0 ? (
          <EmptyState
            title="No DNS records match the current filters"
            description="Add an A, AAAA, CNAME, TXT, or MX record or clear your filters."
            action={
              <Button disabled={!canWrite} onClick={openCreateModal}>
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
                  <th className="py-3 px-4">Content / Target</th>
                  <th className="py-3 px-4 text-right">TTL</th>
                  <th className="py-3 px-4">Authority</th>
                  <th className="py-3 px-4">Validation</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono text-xs">
                {visibleRecords.map((rec) => (
                  <tr key={rec.id} className="hover:bg-slate-50 dark:hover:bg-[#141E33]/50">
                    <td className="py-3 px-4 font-semibold text-orange-600 dark:text-amber-400">
                      {rec.type}
                      {rec.type === 'MX' && rec.priority !== undefined ? ` (${rec.priority})` : ''}
                    </td>
                    <td className="py-3 px-4 text-slate-900 dark:text-slate-100">
                      {rec.name === '@' ? rec.domainName : `${rec.name}.${rec.domainName}`}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 max-w-xs truncate">
                      {rec.content}
                    </td>
                    <td className="py-3 px-4 text-right tabular-nums text-slate-600 dark:text-slate-300">
                      {rec.ttl}s
                    </td>
                    <td className="py-3 px-4 font-sans text-xs text-slate-700 dark:text-slate-300">
                      {rec.managedBy === 'provider_managed'
                        ? 'Provider Managed'
                        : 'Customer Instruction'}
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-amber-700 dark:text-amber-400">
                        {rec.validationStatus || rec.syncState || 'Provider Required'}
                      </span>
                      {rec.lastCheckedAt && (
                        <span className="block text-[10px] text-slate-500 tabular-nums">
                          Checked {rec.lastCheckedAt.slice(0, 10)}
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          disabled={!canWrite}
                          onClick={() => openEditModal(rec)}
                          aria-label={`Edit DNS record ${rec.name}`}
                          className="p-1.5 rounded-lg text-slate-500 hover:text-orange-500 disabled:opacity-40 cursor-pointer"
                        >
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          disabled={!canWrite}
                          onClick={() => setDeleteTarget(rec)}
                          aria-label={`Delete DNS record ${rec.name}`}
                          className="p-1.5 rounded-lg text-slate-500 hover:text-rose-600 hover:bg-rose-500/10 disabled:opacity-40 cursor-pointer"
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

      {/* Add / Edit DNS Record Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingRecord ? 'Edit DNS Record' : 'Add DNS Record'}
        description="Validates record syntax and stores customer DNS instructions or applies via a configured DNS provider."
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="dns-dom" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Domain
              </label>
              <select
                id="dns-dom"
                disabled={Boolean(editingRecord)}
                value={domainId}
                onChange={(e) => setDomainId(e.target.value)}
                className="mt-1.5 w-full h-10 px-3 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-60"
              >
                {domains.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.domainName}
                  </option>
                ))}
              </select>
              {errors.domainId && <p className="mt-1 text-xs text-rose-500">{errors.domainId}</p>}
            </div>

            <div>
              <label htmlFor="dns-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Record Type
              </label>
              <select
                id="dns-type"
                value={type}
                onChange={(e) => setType(e.target.value as DnsRecordType)}
                className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="sm:col-span-2">
              <label htmlFor="dns-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Host / Subdomain
              </label>
              <input
                id="dns-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="app or @"
                className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
              {errors.name && <p className="mt-1 text-xs text-rose-500">{errors.name}</p>}
            </div>
            <div>
              <label htmlFor="dns-ttl" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                TTL (60 – 86,400s)
              </label>
              <input
                id="dns-ttl"
                type="number"
                min={60}
                max={86400}
                value={ttl}
                onChange={(e) => setTtl(Number(e.target.value))}
                className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
              {errors.ttl && <p className="mt-1 text-xs text-rose-500">{errors.ttl}</p>}
            </div>
          </div>

          <div>
            <label htmlFor="dns-content" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Target / Value
            </label>
            <input
              id="dns-content"
              type="text"
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder={
                type === 'A'
                  ? '203.0.113.42'
                  : type === 'AAAA'
                    ? '2001:db8::1'
                    : type === 'MX'
                      ? 'mail.yourdomain.org'
                      : 'tnl-id.tunnel.mcqueenlink.net'
              }
              className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
            {errors.content && <p className="mt-1 text-xs text-rose-500">{errors.content}</p>}
          </div>

          {type === 'MX' && (
            <div>
              <label htmlFor="dns-priority" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                MX Priority (0 – 65,535)
              </label>
              <input
                id="dns-priority"
                type="number"
                min={0}
                max={65535}
                value={priority}
                onChange={(e) => setPriority(Number(e.target.value))}
                className="mt-1.5 w-full h-10 px-3 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
              {errors.priority && <p className="mt-1 text-xs text-rose-500">{errors.priority}</p>}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              <span>{saving ? 'Saving...' : editingRecord ? 'Save Changes' : 'Save Record'}</span>
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) {
            void deleteDnsRecord(deleteTarget.domainId, deleteTarget.id).then((ok) => {
              if (ok) setDeleteTarget(null);
            });
          }
        }}
        title={`Delete ${deleteTarget?.type || ''} record "${deleteTarget?.name || ''}"?`}
        description="Removes this DNS instruction or provider-managed record from the workspace."
        confirmLabel="Delete Record"
      />
    </div>
  );
};
