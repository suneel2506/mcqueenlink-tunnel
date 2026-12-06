import React, { useMemo, useState } from 'react';
import {
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Globe,
  Info,
  LayoutGrid,
  Network,
  Play,
  Plus,
  RotateCw,
  Search,
  Server,
  Square,
  Table as TableIcon,
  Trash2,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import type { Tunnel, TunnelObservedState, TunnelStatus } from '../../types';
import {
  filterAndSortTunnels,
  getTunnelDesiredState,
  getTunnelObservedState,
  getTunnelServiceDisplay,
  hasPermission,
  type SortDirection,
  type TunnelSortField,
} from '../../utils/tunnelState';
import {
  Button,
  DesiredStateLabel,
  EmptyState,
  LoadingRows,
  ObservedStateLabel,
  Panel,
} from '../../components/ui/Primitives';
import { ConfirmDialog } from '../../components/ui/Modal';
import { TunnelHealthTable } from '../../components/tables/TunnelHealthTable';
import { CreateTunnelModal } from './CreateTunnelModal';

const STATUS_FILTERS: Array<TunnelObservedState | 'All'> = [
  'All',
  'Waiting for connector',
  'Pending',
  'Configured',
  'Offline',
];

function formatShortDate(raw?: string): string {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw.slice(0, 10);
  return d.toISOString().slice(0, 10);
}

export const TunnelsPage: React.FC = () => {
  const { navigate } = useRouter();
  const {
    apiStatus,
    isLoadingData,
    activeOrg,
    tunnels,
    currentUser,
    toggleTunnelEnabled,
    restartTunnel,
    deleteTunnel,
  } = useAppState();

  const [viewMode, setViewMode] = useState<'table' | 'cards'>('table');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<TunnelStatus | 'All'>('All');
  const [sortBy, setSortBy] = useState<TunnelSortField>('createdAt');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');
  const [page, setPage] = useState(1);
  const pageSize = viewMode === 'cards' ? 9 : 8;

  const [createOpen, setCreateOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Tunnel | null>(null);

  const canWrite = hasPermission(currentUser.role, 'tunnels:write');
  const canDelete = hasPermission(currentUser.role, 'tunnels:delete');

  const result = useMemo(
    () =>
      filterAndSortTunnels(tunnels, {
        search,
        status: statusFilter,
        sortBy,
        sortDir,
        page,
        pageSize,
      }),
    [tunnels, search, statusFilter, sortBy, sortDir, page, pageSize],
  );

  const toggleSortDir = () => setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));

  const handleRequestDeleteById = (id: string) => {
    const found = tunnels.find((t) => t.id === id);
    if (found) setDeleteTarget(found);
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Tunnels
            </h1>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {activeOrg.name}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Configure free organization-scoped tunnels, target local services, public hostnames, and
            connector bindings{apiStatus === 'connected' ? ' via the Go control plane.' : '.'}
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <div
            className="inline-flex rounded-lg p-1 bg-slate-100 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80"
            role="group"
            aria-label="Tunnel list view mode"
          >
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-pressed={viewMode === 'table'}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                viewMode === 'table'
                  ? 'bg-white dark:bg-[#0E1628] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <TableIcon className="w-3.5 h-3.5" />
              <span>Table</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('cards')}
              aria-pressed={viewMode === 'cards'}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                viewMode === 'cards'
                  ? 'bg-white dark:bg-[#0E1628] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <LayoutGrid className="w-3.5 h-3.5" />
              <span>Cards</span>
            </button>
          </div>

          <Button
            disabled={!canWrite}
            title={canWrite ? 'Create a new tunnel' : 'Viewer role has read-only access'}
            onClick={() => setCreateOpen(true)}
          >
            <Plus className="w-4 h-4" />
            <span>Create Tunnel</span>
          </Button>
        </div>
      </div>

      {/* Honest State Explanation Strip */}
      <div className="flex items-start gap-2.5 px-4 py-3 rounded-xl bg-slate-50 dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300">
        <Info className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
        <p className="leading-relaxed">
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            Desired vs. Observed State:
          </span>{' '}
          Desired state reflects your control-plane target (<code className="font-mono">running</code> or{' '}
          <code className="font-mono">stopped</code>). Observed state honestly reports{' '}
          <span className="font-medium text-amber-700 dark:text-amber-400">Waiting for connector</span>,{' '}
          <span className="font-medium text-orange-700 dark:text-amber-300">Pending</span>, or{' '}
          <span className="font-medium text-slate-700 dark:text-slate-300">Offline</span> until a live
          connector transport connects in Phase 5.
        </p>
      </div>

      {/* Search, Sort & Status Filter Controls */}
      <Panel className="p-4 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search by tunnel name, ID, hostname, local service, connector..."
              aria-label="Search tunnels"
              className="w-full pl-9 pr-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
            />
          </div>

          <div className="flex items-center gap-2">
            <label
              htmlFor="tunnel-sort-select"
              className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap"
            >
              Sort by
            </label>
            <select
              id="tunnel-sort-select"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as TunnelSortField)}
              className="px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-800 dark:text-slate-200"
            >
              <option value="createdAt">Creation Date</option>
              <option value="name">Tunnel Name</option>
              <option value="status">Observed Status</option>
            </select>
            <Button
              variant="secondary"
              size="sm"
              onClick={toggleSortDir}
              aria-label={`Sort direction: ${sortDir === 'asc' ? 'ascending' : 'descending'}`}
            >
              <ArrowUpDown className="w-3.5 h-3.5" />
              <span className="uppercase font-mono">{sortDir}</span>
            </Button>
          </div>
        </div>

        {/* Honest Observed State Filter Controls */}
        <div className="flex flex-wrap items-center gap-1.5">
          {STATUS_FILTERS.map((st) => {
            const count =
              st === 'All'
                ? tunnels.length
                : tunnels.filter((t) => getTunnelObservedState(t) === st).length;
            const active = statusFilter === st;
            return (
              <button
                key={st}
                type="button"
                onClick={() => {
                  setStatusFilter(st);
                  setPage(1);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-orange-500 text-slate-950 font-semibold'
                    : 'bg-slate-100 dark:bg-[#141E33] text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {st} <span className="font-mono tabular-nums opacity-80">({count})</span>
              </button>
            );
          })}
        </div>
      </Panel>

      {/* Main Content: Loading / Onboarding Empty / Filtered Empty / Table / Cards */}
      {isLoadingData ? (
        <Panel className="overflow-hidden">
          <LoadingRows rows={5} />
        </Panel>
      ) : tunnels.length === 0 ? (
        <Panel className="p-8 sm:p-10">
          <div className="max-w-3xl mx-auto text-center">
            <h2 className="font-display text-xl font-bold text-slate-900 dark:text-white">
              Create your first tunnel in {activeOrg.name}
            </h2>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
              Publish local web applications, APIs, or WebSocket services securely without opening
              inbound router ports. Every feature is 100% free.
            </p>
          </div>

          <div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-4 max-w-4xl mx-auto">
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2 text-xs font-mono font-semibold text-orange-600 dark:text-amber-400">
                <Server className="w-4 h-4" />
                <span>Step 1 · Target Service</span>
              </div>
              <p className="mt-2 text-sm font-semibold text-slate-900 dark:text-white">
                Specify local address &amp; port
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Point to <code className="font-mono">127.0.0.1</code>,{' '}
                <code className="font-mono">localhost</code>, or a private LAN host using HTTP,
                HTTPS, or WebSocket.
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2 text-xs font-mono font-semibold text-cyan-700 dark:text-cyan-400">
                <Globe className="w-4 h-4" />
                <span>Step 2 · Hostname</span>
              </div>
              <p className="mt-2 text-sm font-semibold text-slate-900 dark:text-white">
                Assign a public hostname
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Pair a subdomain with an organization domain or enter a custom FQDN and review DNS
                readiness guidance.
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2 text-xs font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                <Network className="w-4 h-4" />
                <span>Step 3 · Connector</span>
              </div>
              <p className="mt-2 text-sm font-semibold text-slate-900 dark:text-white">
                Bind a Windows or Linux agent
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Attach a registered connector now or save the tunnel in{' '}
                <span className="font-mono">Waiting for connector</span> state until ready.
              </p>
            </div>
          </div>

          <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
            <Button disabled={!canWrite} onClick={() => setCreateOpen(true)}>
              <Plus className="w-4 h-4" />
              <span>Create First Tunnel</span>
            </Button>
            <Button variant="secondary" onClick={() => navigate('/app/connectors')}>
              <span>Manage Connectors</span>
            </Button>
          </div>
        </Panel>
      ) : result.items.length === 0 ? (
        <Panel className="overflow-hidden">
          <EmptyState
            title="No matching tunnels found"
            description="Adjust your search query or observed status filter, or create a new tunnel."
            action={
              <Button
                variant="secondary"
                onClick={() => {
                  setSearch('');
                  setStatusFilter('All');
                  setPage(1);
                }}
              >
                Reset Filters
              </Button>
            }
          />
        </Panel>
      ) : viewMode === 'table' ? (
        <Panel className="overflow-hidden">
          <TunnelHealthTable
            tunnels={result.items}
            onInspect={(id) => navigate(`/app/tunnels/${id}`)}
            onToggle={toggleTunnelEnabled}
            onRestart={(id) => {
              void restartTunnel(id);
            }}
            onDelete={handleRequestDeleteById}
            canWrite={canWrite}
            canDelete={canDelete}
          />
          <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
            <p className="font-mono tabular-nums">
              Showing {result.items.length} of {result.total} tunnels · Page {result.page} of{' '}
              {result.totalPages}
            </p>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={result.page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={result.page >= result.totalPages}
                onClick={() => setPage((p) => Math.min(result.totalPages, p + 1))}
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </div>
        </Panel>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {result.items.map((tunnel) => {
              const desired = getTunnelDesiredState(tunnel);
              const observed = getTunnelObservedState(tunnel);
              const serviceDisplay = getTunnelServiceDisplay(tunnel);
              const hasConnector = Boolean(tunnel.connectorId);

              return (
                <Panel
                  key={tunnel.id}
                  className="p-5 flex flex-col justify-between gap-4 hover:border-orange-500/40 transition-colors"
                >
                  <div className="space-y-3.5">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => navigate(`/app/tunnels/${tunnel.id}`)}
                        className="text-left group cursor-pointer min-w-0"
                      >
                        <h3 className="font-display text-base font-bold text-slate-900 dark:text-white group-hover:text-orange-600 dark:group-hover:text-amber-400 break-words">
                          {tunnel.name}
                        </h3>
                        <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          {tunnel.id}
                        </p>
                      </button>
                      <ObservedStateLabel state={observed} />
                    </div>

                    {tunnel.description && (
                      <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2">
                        {tunnel.description}
                      </p>
                    )}

                    <dl className="space-y-2 text-xs border-t border-slate-200/80 dark:border-slate-800/80 pt-3">
                      <div className="flex items-center justify-between gap-3">
                        <dt className="text-slate-500 dark:text-slate-400 shrink-0">Hostname</dt>
                        <dd className="font-mono text-slate-900 dark:text-slate-100 truncate">
                          {tunnel.hostname}
                        </dd>
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <dt className="text-slate-500 dark:text-slate-400 shrink-0">Local Service</dt>
                        <dd className="font-mono text-cyan-700 dark:text-cyan-400 truncate">
                          {serviceDisplay}
                        </dd>
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <dt className="text-slate-500 dark:text-slate-400 shrink-0">Protocol</dt>
                        <dd className="font-mono text-slate-800 dark:text-slate-200">
                          {tunnel.protocol}
                        </dd>
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <dt className="text-slate-500 dark:text-slate-400 shrink-0">Connector</dt>
                        <dd
                          className={`font-mono truncate ${
                            hasConnector
                              ? 'text-slate-800 dark:text-slate-200'
                              : 'text-amber-700 dark:text-amber-400'
                          }`}
                        >
                          {hasConnector ? tunnel.connectorName : 'Unassigned'}
                        </dd>
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <dt className="text-slate-500 dark:text-slate-400 shrink-0">Desired State</dt>
                        <dd>
                          <DesiredStateLabel state={desired} />
                        </dd>
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <dt className="text-slate-500 dark:text-slate-400 shrink-0">
                          Last Connection
                        </dt>
                        <dd className="font-mono text-slate-600 dark:text-slate-400">
                          {tunnel.lastConnectedAt
                            ? formatShortDate(tunnel.lastConnectedAt)
                            : tunnel.lastHeartbeat || 'Never connected'}
                        </dd>
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <dt className="text-slate-500 dark:text-slate-400 shrink-0">Created</dt>
                        <dd className="font-mono text-slate-600 dark:text-slate-400">
                          {formatShortDate(tunnel.createdAt)}
                        </dd>
                      </div>
                    </dl>
                  </div>

                  <div className="pt-3 border-t border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => navigate(`/app/tunnels/${tunnel.id}`)}
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      <span>Inspect</span>
                    </Button>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        disabled={!canWrite}
                        onClick={() => toggleTunnelEnabled(tunnel.id)}
                        className="p-2 rounded-lg text-slate-500 hover:text-orange-600 dark:hover:text-amber-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                        aria-label={desired === 'running' ? `Stop ${tunnel.name}` : `Start ${tunnel.name}`}
                        title={desired === 'running' ? 'Request Stop' : 'Request Start'}
                      >
                        {desired === 'running' ? (
                          <Square className="w-3.5 h-3.5" />
                        ) : (
                          <Play className="w-3.5 h-3.5" />
                        )}
                      </button>
                      <button
                        type="button"
                        disabled={!canWrite}
                        onClick={() => {
                          void restartTunnel(tunnel.id);
                        }}
                        className="p-2 rounded-lg text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                        aria-label={`Restart ${tunnel.name}`}
                        title="Request Restart"
                      >
                        <RotateCw className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={!canDelete}
                        onClick={() => setDeleteTarget(tunnel)}
                        className="p-2 rounded-lg text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                        aria-label={`Delete ${tunnel.name}`}
                        title={canDelete ? 'Delete tunnel' : 'Only Organization Admins can delete tunnels'}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </Panel>
              );
            })}
          </div>

          <Panel className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
            <p className="font-mono tabular-nums">
              Showing {result.items.length} of {result.total} tunnels · Page {result.page} of{' '}
              {result.totalPages}
            </p>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={result.page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={result.page >= result.totalPages}
                onClick={() => setPage((p) => Math.min(result.totalPages, p + 1))}
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </Panel>
        </div>
      )}

      <CreateTunnelModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={(created) => {
          setSearch('');
          setStatusFilter('All');
          setPage(1);
          navigate(`/app/tunnels/${created.id}`);
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) {
            void deleteTunnel(deleteTarget.id);
          }
        }}
        title={`Delete tunnel "${deleteTarget?.name || ''}"?`}
        description="This permanently removes the tunnel configuration, hostname routes, and lifecycle history from your organization workspace."
        confirmLabel="Delete Tunnel"
      />
    </div>
  );
};
