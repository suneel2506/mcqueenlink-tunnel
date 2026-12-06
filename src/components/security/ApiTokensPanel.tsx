import React, { useMemo, useState } from 'react';
import { Copy, KeyRound, Plus, ShieldCheck } from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { hasPermission } from '../../utils/tunnelState';
import { VALID_API_TOKEN_SCOPES, validateApiTokenInput } from '../../utils/securityPolicies';
import { Button, EmptyState, HonestNote, Panel } from '../ui/Primitives';
import { ConfirmDialog, Modal } from '../ui/Modal';

interface ApiTokensPanelProps {
  compact?: boolean;
}

const SCOPE_GROUPS: Array<(typeof VALID_API_TOKEN_SCOPES)[number]['group']> = [
  'Tunnels',
  'Connectors',
  'Domains & DNS',
  'Security & Audit',
  'Organization',
];

function formatDateCompact(raw?: string): string {
  if (!raw) return 'Never';
  if (raw === 'Never' || raw.length <= 16) return raw;
  const parsed = Date.parse(raw);
  if (Number.isNaN(parsed)) return raw;
  return new Date(parsed).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export const ApiTokensPanel: React.FC<ApiTokensPanelProps> = ({ compact = false }) => {
  const { apiTokens, apiStatus, currentUser, createApiToken, revokeApiToken, addToast } = useAppState();
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['tunnels:read', 'connectors:register']);
  const [expiresDays, setExpiresDays] = useState(90);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [revealNotice, setRevealNotice] = useState<string | null>(null);
  const [revokeId, setRevokeId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'All' | 'Active' | 'Revoked' | 'Expired'>('All');

  const canWrite = hasPermission(currentUser.role, 'tokens:write');

  const filteredTokens = useMemo(() => {
    if (statusFilter === 'All') return apiTokens;
    return apiTokens.filter((t) => {
      const st = t.status || (t.revoked ? 'Revoked' : 'Active');
      return st === statusFilter;
    });
  }, [apiTokens, statusFilter]);

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
    setError('');
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateApiTokenInput({ name, scopes: selectedScopes, expiresDays });
    if (!check.valid) {
      setError(Object.values(check.errors)[0] || 'Invalid token parameters.');
      return;
    }
    setSubmitting(true);
    setError('');
    try {
      const created = await createApiToken(name.trim(), selectedScopes, expiresDays);
      if (created) {
        setRevealedSecret(created.plainSecret);
        setRevealNotice(
          created.notice ||
            'Store this plaintext credential securely. Only its SHA-256 hash and token prefix are stored by the server.',
        );
        setName('');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCloseModal = () => {
    setCreateOpen(false);
    setRevealedSecret(null);
    setRevealNotice(null);
    setError('');
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['All', 'Active', 'Revoked', 'Expired'] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                statusFilter === st
                  ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950'
                  : 'bg-slate-100 dark:bg-[#131E35] text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
        <Button
          size={compact ? 'sm' : 'md'}
          disabled={!canWrite}
          onClick={() => {
            setRevealedSecret(null);
            setRevealNotice(null);
            setError('');
            setCreateOpen(true);
          }}
        >
          <Plus className="w-4 h-4" />
          <span>Create API Token</span>
        </Button>
      </div>

      <HonestNote>
        {apiStatus === 'connected'
          ? 'Scoped Bearer tokens are hashed with SHA-256 on the Go backend, enforced via route-level RequireScope middleware, tracked via last_used_at, and invalidated immediately upon revocation.'
          : 'Scoped API tokens are generated locally in preview mode. Connect the Go + PostgreSQL backend for server-side SHA-256 hashing and RequireScope Bearer enforcement.'}
      </HonestNote>

      <Panel className="overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Organization API Tokens
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {filteredTokens.length} token(s) matching filter · Plaintext secrets are never stored or shown again after issuance
            </p>
          </div>
          <span className="text-xs font-mono text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
            {apiStatus === 'connected' ? 'SHA-256 + RequireScope Enforced' : 'Preview Store'}
          </span>
        </div>

        {filteredTokens.length === 0 ? (
          <EmptyState
            icon={<KeyRound className="w-5 h-5" />}
            title="No API tokens found"
            description="Issue a scoped Bearer token for connector provisioning scripts or CI/CD route automation."
            action={
              canWrite ? (
                <Button size="sm" onClick={() => setCreateOpen(true)}>
                  <Plus className="w-4 h-4" />
                  <span>Create API Token</span>
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-4 font-medium">Token Label</th>
                  <th className="py-3 px-4 font-medium">Prefix</th>
                  <th className="py-3 px-4 font-medium">Granted Scopes</th>
                  <th className="py-3 px-4 font-medium">Last Used</th>
                  <th className="py-3 px-4 font-medium">Expires</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {filteredTokens.map((tok) => {
                  const status = tok.status || (tok.revoked ? 'Revoked' : 'Active');
                  const prefix = tok.tokenPrefix || tok.prefix || 'mql_tok_';
                  const lastUsedDisplay = formatDateCompact(tok.lastUsedAt || tok.lastUsed);
                  const expiresDisplay = formatDateCompact(tok.expiresAt);
                  const canRevokeThis = canWrite && status === 'Active';

                  return (
                    <tr key={tok.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/35">
                      <td className="py-3.5 px-4">
                        <p className="font-semibold text-slate-900 dark:text-slate-100">{tok.name}</p>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {tok.createdByEmail ? `Issued by ${tok.createdByEmail}` : `ID: ${tok.id}`}
                        </p>
                      </td>
                      <td className="py-3.5 px-4 font-mono tabular-nums text-cyan-700 dark:text-cyan-400 whitespace-nowrap">
                        {prefix}••••
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-600 dark:text-slate-300 max-w-xs">
                        <div className="flex flex-wrap gap-x-2 gap-y-0.5">
                          {tok.scopes.map((sc) => (
                            <span key={sc}>{sc}</span>
                          ))}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {lastUsedDisplay}
                      </td>
                      <td className="py-3.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {expiresDisplay}
                      </td>
                      <td className="py-3.5 px-4 font-mono whitespace-nowrap">
                        <span
                          className={
                            status === 'Active'
                              ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                              : status === 'Revoked'
                                ? 'text-rose-600 dark:text-rose-400 font-semibold'
                                : 'text-amber-600 dark:text-amber-400 font-semibold'
                          }
                        >
                          {status}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right whitespace-nowrap">
                        {canRevokeThis ? (
                          <button
                            type="button"
                            onClick={() => setRevokeId(tok.id)}
                            className="text-rose-600 dark:text-rose-400 font-medium hover:underline cursor-pointer"
                          >
                            Revoke
                          </button>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Modal
        open={createOpen}
        onClose={handleCloseModal}
        title={revealedSecret ? 'API Token Generated (Shown Once)' : 'Generate Scoped API Token'}
        maxWidthClass="max-w-xl"
      >
        {revealedSecret ? (
          <div className="space-y-4">
            <div className="flex items-start gap-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-900 dark:text-emerald-200">
              <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
              <p>{revealNotice}</p>
            </div>
            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-cyan-300 font-mono text-xs break-all select-all">
              {revealedSecret}
            </div>
            <div className="flex justify-end gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(revealedSecret);
                    addToast({ title: 'API token copied to clipboard', variant: 'info' });
                  } catch {
                    addToast({ title: 'Copy manually from box above', variant: 'warning' });
                  }
                }}
              >
                <Copy className="w-3.5 h-3.5" />
                <span>Copy Secret</span>
              </Button>
              <Button size="sm" onClick={handleCloseModal}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <label htmlFor="tok-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Token Label
              </label>
              <input
                id="tok-name"
                type="text"
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  setError('');
                }}
                placeholder="Debian Agent Provisioner"
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-2">
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Permission Scopes ({selectedScopes.length} selected)
                </p>
                <div className="flex items-center gap-3 text-xs">
                  <button
                    type="button"
                    onClick={() => setSelectedScopes(['tunnels:read', 'connectors:read', 'domains:read', 'dns:read', 'logs:read'])}
                    className="text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                  >
                    Read-Only Preset
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedScopes([])}
                    className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="max-h-56 overflow-y-auto space-y-3 rounded-lg border border-slate-200 dark:border-slate-800 p-3 bg-slate-50/70 dark:bg-[#0B1221]">
                {SCOPE_GROUPS.map((groupName) => {
                  const items = VALID_API_TOKEN_SCOPES.filter((s) => s.group === groupName);
                  return (
                    <div key={groupName}>
                      <p className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 mb-1.5">
                        {groupName}
                      </p>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                        {items.map((item) => (
                          <label
                            key={item.scope}
                            className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer py-0.5"
                          >
                            <input
                              type="checkbox"
                              checked={selectedScopes.includes(item.scope)}
                              onChange={() => toggleScope(item.scope)}
                              className="mt-0.5 accent-orange-500 shrink-0"
                            />
                            <span className="leading-tight">
                              <span className="font-mono font-medium block text-slate-900 dark:text-slate-100">
                                {item.scope}
                              </span>
                              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                                {item.label}
                              </span>
                            </span>
                          </label>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div>
              <label htmlFor="tok-exp" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Expiration Window
              </label>
              <select
                id="tok-exp"
                value={expiresDays}
                onChange={(e) => setExpiresDays(Number(e.target.value))}
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              >
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
                <option value={180}>180 days</option>
                <option value={365}>365 days</option>
              </select>
            </div>

            {error && <p className="text-xs text-rose-500">{error}</p>}

            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={handleCloseModal}>
                Cancel
              </Button>
              <Button type="submit" disabled={submitting}>
                {submitting ? 'Generating...' : 'Generate Token'}
              </Button>
            </div>
          </form>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(revokeId)}
        onClose={() => setRevokeId(null)}
        onConfirm={() => {
          if (revokeId) {
            void revokeApiToken(revokeId);
          }
        }}
        title="Revoke this API token?"
        description="Any connector, CI script, or API client presenting this Bearer token will be immediately rejected with HTTP 401."
        confirmLabel="Revoke Token"
      />
    </div>
  );
};
