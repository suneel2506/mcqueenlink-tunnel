import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpDown,
  Check,
  Copy,
  Cpu,
  ExternalLink,
  KeyRound,
  Laptop,
  LayoutGrid,
  List,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  Connector,
  ConnectorOS,
  ConnectorRotateTokenResult,
  ConnectorSortField,
  ConnectorStatus,
} from '../../types';
import { useAppState } from '../../contexts/AppStateContext';
import {
  ConfirmModal,
  ConnectorStatusLabel,
  EmptyState,
  HonestNote,
  PanelCard,
  SectionHeader,
} from '../../components/ui/Primitives';
import { hasPermission } from '../../utils/tunnelState';
import {
  evaluateConnectorStatus,
  filterAndSortConnectors,
} from '../../utils/validators';
import { RegisterConnectorModal } from './RegisterConnectorModal';

interface ConnectorsPageProps {
  onNavigate?: (path: string) => void;
}

const OS_FILTER_OPTIONS: Array<{ value: 'All' | ConnectorOS; label: string }> = [
  { value: 'All', label: 'All Operating Systems' },
  { value: 'Linux', label: 'Linux (amd64 / arm64)' },
  { value: 'Windows', label: 'Windows (amd64)' },
];

const STATUS_FILTER_OPTIONS: Array<{ value: 'All' | ConnectorStatus; label: string }> = [
  { value: 'All', label: 'All Statuses' },
  { value: 'Online', label: 'Online' },
  { value: 'Pending', label: 'Pending Enrollment' },
  { value: 'Offline', label: 'Offline / Expired' },
  { value: 'Revoked', label: 'Revoked' },
  { value: 'Error', label: 'Error' },
];

const SORT_OPTIONS: Array<{ value: ConnectorSortField; label: string }> = [
  { value: 'createdAt', label: 'Registration Date' },
  { value: 'name', label: 'Connector Name' },
  { value: 'lastSeenAt', label: 'Last-Seen Time' },
  { value: 'status', label: 'Status' },
  { value: 'assignedTunnels', label: 'Associated Tunnels' },
];

function formatDateDisplay(iso?: string): string {
  if (!iso) return '—';
  return iso.replace('T', ' ').slice(0, 16);
}

function formatLastSeenDisplay(connector: Connector): string {
  if (connector.status === 'Revoked' || connector.revokedAt) {
    return 'Revoked';
  }
  if (connector.lastHeartbeatAt) {
    return connector.lastHeartbeatAt.replace('T', ' ').slice(0, 19) + ' UTC';
  }
  return connector.lastSeen || 'Never connected';
}

export const ConnectorsPage: React.FC<ConnectorsPageProps> = ({ onNavigate }) => {
  const {
    connectors,
    currentUser,
    activeOrg,
    revokeConnector,
    rotateConnectorToken,
    deleteConnector,
    simulateConnectorHeartbeat,
  } = useAppState();

  const canWrite = hasPermission(currentUser.role, 'connectors:write');
  const canDelete = hasPermission(currentUser.role, 'connectors:delete');

  const [viewMode, setViewMode] = useState<'table' | 'cards'>('table');
  const [search, setSearch] = useState('');
  const [osFilter, setOsFilter] = useState<'All' | ConnectorOS>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | ConnectorStatus>('All');
  const [sortBy, setSortBy] = useState<ConnectorSortField>('createdAt');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  const [showRegisterWizard, setShowRegisterWizard] = useState(false);
  const [connectorToDelete, setConnectorToDelete] = useState<Connector | null>(null);
  const [connectorToRevoke, setConnectorToRevoke] = useState<Connector | null>(null);
  const [revokeReason, setRevokeReason] = useState('Administrator revoked connector credential');
  const [rotatedTokenResult, setRotatedTokenResult] = useState<ConnectorRotateTokenResult | null>(
    null,
  );
  const [copiedRotatedToken, setCopiedRotatedToken] = useState(false);

  const evaluatedConnectors = useMemo(
    () =>
      connectors.map((c) => ({
        ...c,
        status: evaluateConnectorStatus(c),
      })),
    [connectors],
  );

  const filteredConnectors = useMemo(
    () =>
      filterAndSortConnectors(evaluatedConnectors, {
        search,
        os: osFilter,
        status: statusFilter,
        sortBy,
        sortDir,
      }),
    [evaluatedConnectors, search, osFilter, statusFilter, sortBy, sortDir],
  );

  const metrics = useMemo(() => {
    const total = evaluatedConnectors.length;
    const online = evaluatedConnectors.filter((c) => c.status === 'Online').length;
    const pending = evaluatedConnectors.filter((c) => c.status === 'Pending').length;
    const offline = evaluatedConnectors.filter((c) => c.status === 'Offline').length;
    const revoked = evaluatedConnectors.filter((c) => c.status === 'Revoked').length;
    return { total, online, pending, offline, revoked };
  }, [evaluatedConnectors]);

  const handleOpenDetails = (connectorId: string) => {
    onNavigate?.(`/app/connectors/${connectorId}`);
  };

  const handleRotateToken = async (connector: Connector) => {
    const res = await rotateConnectorToken(connector.id);
    if (res) {
      setRotatedTokenResult(res);
      setCopiedRotatedToken(false);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!connectorToRevoke) return;
    await revokeConnector(connectorToRevoke.id, revokeReason);
    setConnectorToRevoke(null);
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Connectors"
        subtitle={`Manage outbound Windows and Linux connector agents, single-use enrollment tokens, heartbeat health, and credential lifecycle for ${activeOrg.name}.`}
        actions={
          <button
            type="button"
            disabled={!canWrite}
            onClick={() => setShowRegisterWizard(true)}
            title={canWrite ? 'Open 5-step connector registration wizard' : 'Viewer role is read-only'}
            className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            Register Connector
          </button>
        }
      />

      <HonestNote>
        <strong>Honest Heartbeat & Telemetry Model:</strong> Newly registered connectors start in{' '}
        <strong>Pending</strong> state and only transition to <strong>Online</strong> after a verified backend heartbeat (<code className="font-mono">POST /api/v1/agent/heartbeat</code>). Connectors whose last heartbeat exceeds the timeout window (default 90s) automatically transition to <strong>Offline</strong>. No fabricated live CPU, RAM, or network throughput graphs are displayed.
      </HonestNote>

      {/* Summary Metrics Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <div className="rounded-lg border border-slate-200/90 bg-white px-4 py-3 dark:border-neutral-800 dark:bg-neutral-900">
          <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
            Total Connectors
          </div>
          <div className="mt-1 font-mono text-xl font-bold text-slate-900 dark:text-neutral-100">
            {metrics.total}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200/90 bg-white px-4 py-3 dark:border-neutral-800 dark:bg-neutral-900">
          <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
            Online (Verified Heartbeat)
          </div>
          <div className="mt-1 font-mono text-xl font-bold text-emerald-600 dark:text-emerald-400">
            {metrics.online}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200/90 bg-white px-4 py-3 dark:border-neutral-800 dark:bg-neutral-900">
          <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
            Pending Enrollment
          </div>
          <div className="mt-1 font-mono text-xl font-bold text-amber-600 dark:text-amber-400">
            {metrics.pending}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200/90 bg-white px-4 py-3 dark:border-neutral-800 dark:bg-neutral-900">
          <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
            Offline / Timed Out
          </div>
          <div className="mt-1 font-mono text-xl font-bold text-slate-700 dark:text-neutral-300">
            {metrics.offline}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200/90 bg-white px-4 py-3 dark:border-neutral-800 dark:bg-neutral-900">
          <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
            Revoked Credentials
          </div>
          <div className="mt-1 font-mono text-xl font-bold text-rose-600 dark:text-rose-400">
            {metrics.revoked}
          </div>
        </div>
      </div>

      {/* Search, OS Filter, Status Filter, Sort & View Toggle Bar */}
      <PanelCard className="p-3.5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-1 flex-col gap-2.5 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by connector name, ID, hostname, OS, or version..."
                aria-label="Search connectors"
                className="w-full rounded-md border border-slate-300 bg-white py-1.5 pr-3 pl-8 text-xs text-slate-900 focus:border-amber-500 focus:outline-hidden dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100"
              />
            </div>

            <select
              value={osFilter}
              onChange={(e) => setOsFilter(e.target.value as 'All' | ConnectorOS)}
              aria-label="Filter by operating system"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-amber-500 focus:outline-hidden dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-200"
            >
              {OS_FILTER_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as 'All' | ConnectorStatus)}
              aria-label="Filter by connector status"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-amber-500 focus:outline-hidden dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-200"
            >
              {STATUS_FILTER_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 sm:justify-end">
            <div className="flex items-center gap-1.5">
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as ConnectorSortField)}
                aria-label="Sort connectors by"
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-amber-500 focus:outline-hidden dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-200"
              >
                {SORT_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    Sort: {opt.label}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))}
                title={`Sort direction: ${sortDir.toUpperCase()}`}
                className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-700 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-300"
              >
                <ArrowUpDown className="h-3.5 w-3.5" />
                {sortDir.toUpperCase()}
              </button>
            </div>

            <div
              className="inline-flex rounded-md border border-slate-300 bg-slate-100 p-0.5 dark:border-neutral-800 dark:bg-neutral-950"
              role="group"
              aria-label="View mode toggle"
            >
              <button
                type="button"
                onClick={() => setViewMode('table')}
                className={`inline-flex items-center gap-1 rounded px-2.5 py-1 text-xs font-medium ${
                  viewMode === 'table'
                    ? 'bg-white text-slate-900 shadow-2xs dark:bg-neutral-800 dark:text-neutral-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-neutral-400'
                }`}
              >
                <List className="h-3.5 w-3.5" />
                Table
              </button>
              <button
                type="button"
                onClick={() => setViewMode('cards')}
                className={`inline-flex items-center gap-1 rounded px-2.5 py-1 text-xs font-medium ${
                  viewMode === 'cards'
                    ? 'bg-white text-slate-900 shadow-2xs dark:bg-neutral-800 dark:text-neutral-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-neutral-400'
                }`}
              >
                <LayoutGrid className="h-3.5 w-3.5" />
                Cards
              </button>
            </div>
          </div>
        </div>
      </PanelCard>

      {/* Connector Listing or Empty State */}
      {evaluatedConnectors.length === 0 ? (
        <EmptyState
          icon={<Cpu className="h-5 w-5" />}
          title="No connectors registered in this workspace"
          description="Register a Linux or Windows connector agent to obtain a single-use enrollment token and connect local services securely to MCQUEENLINK."
          action={
            canWrite ? (
              <button
                type="button"
                onClick={() => setShowRegisterWizard(true)}
                className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-amber-500"
              >
                <Plus className="h-3.5 w-3.5" />
                Register First Connector
              </button>
            ) : undefined
          }
        />
      ) : filteredConnectors.length === 0 ? (
        <EmptyState
          icon={<Search className="h-5 w-5" />}
          title="No connectors match your active filters"
          description="Try clearing your search query or resetting the operating system and status filters."
          action={
            <button
              type="button"
              onClick={() => {
                setSearch('');
                setOsFilter('All');
                setStatusFilter('All');
              }}
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-200"
            >
              Reset Filters
            </button>
          }
        />
      ) : viewMode === 'table' ? (
        <PanelCard className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-mono uppercase text-slate-500 dark:border-neutral-800 dark:bg-neutral-950/50 dark:text-neutral-400">
                  <th className="py-2.5 px-4">Connector</th>
                  <th className="py-2.5 px-4">OS / Platform</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Agent Version</th>
                  <th className="py-2.5 px-4">Last-Seen / Heartbeat</th>
                  <th className="py-2.5 px-4">Registered</th>
                  <th className="py-2.5 px-4">Tunnels</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs dark:divide-neutral-800">
                {filteredConnectors.map((c) => {
                  const isWindows = (c.os || (c.platform.startsWith('Windows') ? 'Windows' : 'Linux')) === 'Windows';
                  const isRevoked = c.status === 'Revoked' || Boolean(c.revokedAt);
                  return (
                    <tr
                      key={c.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-neutral-800/40"
                    >
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => handleOpenDetails(c.id)}
                          className="group text-left"
                        >
                          <div className="flex items-center gap-1.5 font-semibold text-slate-900 group-hover:text-amber-600 dark:text-neutral-100 dark:group-hover:text-amber-400">
                            <span>{c.name}</span>
                            <ExternalLink className="h-3 w-3 opacity-0 transition-opacity group-hover:opacity-100" />
                          </div>
                          <div className="font-mono text-[11px] text-slate-400">
                            {c.id} {c.hostname ? `· ${c.hostname}` : ''}
                          </div>
                        </button>
                      </td>
                      <td className="py-3 px-4">
                        <div className="inline-flex items-center gap-1.5 font-mono text-slate-700 dark:text-neutral-300">
                          {isWindows ? (
                            <Laptop className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                          ) : (
                            <Server className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
                          )}
                          <span>{c.platform}</span>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <ConnectorStatusLabel status={c.status} />
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 dark:text-neutral-300">
                        {c.version || 'Pending enrollment'}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-neutral-400">
                        {formatLastSeenDisplay(c)}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-500 dark:text-neutral-400">
                        {formatDateDisplay(c.registeredAt || c.createdAt)}
                      </td>
                      <td className="py-3 px-4 font-mono font-semibold text-slate-800 dark:text-neutral-200">
                        {c.assignedTunnels}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleOpenDetails(c.id)}
                            className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-200 dark:hover:bg-neutral-800"
                          >
                            Inspect
                          </button>
                          {canWrite && !isRevoked && (
                            <button
                              type="button"
                              onClick={() => void handleRotateToken(c)}
                              title="Rotate agent credential"
                              className="rounded border border-slate-300 bg-white p-1.5 text-slate-600 hover:bg-slate-50 hover:text-amber-600 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300 dark:hover:text-amber-400"
                            >
                              <KeyRound className="h-3.5 w-3.5" />
                            </button>
                          )}
                          {canWrite && !isRevoked && (
                            <button
                              type="button"
                              onClick={() => {
                                setConnectorToRevoke(c);
                                setRevokeReason('Administrator revoked connector credential');
                              }}
                              title="Revoke connector credentials"
                              className="rounded border border-slate-300 bg-white p-1.5 text-slate-600 hover:bg-rose-50 hover:text-rose-600 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300 dark:hover:text-rose-400"
                            >
                              <ShieldAlert className="h-3.5 w-3.5" />
                            </button>
                          )}
                          {canDelete && (
                            <button
                              type="button"
                              onClick={() => setConnectorToDelete(c)}
                              title="Delete connector (Organization Admin)"
                              className="rounded border border-slate-300 bg-white p-1.5 text-slate-500 hover:bg-rose-50 hover:text-rose-600 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-400 dark:hover:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </PanelCard>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {filteredConnectors.map((c) => {
            const isWindows = (c.os || (c.platform.startsWith('Windows') ? 'Windows' : 'Linux')) === 'Windows';
            const isRevoked = c.status === 'Revoked' || Boolean(c.revokedAt);
            return (
              <PanelCard key={c.id} className="p-5">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <button
                      type="button"
                      onClick={() => handleOpenDetails(c.id)}
                      className="flex items-center gap-2 text-left text-sm font-bold text-slate-900 hover:text-amber-600 dark:text-neutral-100 dark:hover:text-amber-400"
                    >
                      {isWindows ? (
                        <Laptop className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                      ) : (
                        <Server className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                      )}
                      <span>{c.name}</span>
                    </button>
                    <p className="mt-0.5 font-mono text-xs text-slate-400">
                      {c.id} · {c.platform}
                    </p>
                  </div>
                  <ConnectorStatusLabel status={c.status} />
                </div>

                {c.description && (
                  <p className="mt-2.5 text-xs text-slate-600 dark:text-neutral-400">
                    {c.description}
                  </p>
                )}

                <div className="mt-4 grid grid-cols-2 gap-3 border-y border-slate-200 py-3 text-xs sm:grid-cols-4 dark:border-neutral-800">
                  <div>
                    <div className="text-[10px] uppercase text-slate-400">Version</div>
                    <div className="mt-0.5 font-mono text-slate-700 dark:text-neutral-300">
                      {c.version || 'Pending'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-slate-400">Host / IP</div>
                    <div className="mt-0.5 truncate font-mono text-slate-700 dark:text-neutral-300">
                      {c.ipAddress || 'Awaiting'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-slate-400">Registered</div>
                    <div className="mt-0.5 font-mono text-slate-700 dark:text-neutral-300">
                      {formatDateDisplay(c.registeredAt || c.createdAt).slice(0, 10)}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-slate-400">Associated Tunnels</div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                      {c.assignedTunnels}
                    </div>
                  </div>
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-[11px] text-slate-500 dark:text-neutral-400">
                    Last seen: {formatLastSeenDisplay(c)}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {c.status !== 'Revoked' && c.status !== 'Online' && canWrite && (
                      <button
                        type="button"
                        onClick={() => void simulateConnectorHeartbeat(c.id)}
                        className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-500/20 dark:text-amber-300"
                      >
                        <RefreshCw className="h-3 w-3" />
                        Simulate Heartbeat
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => handleOpenDetails(c.id)}
                      className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-800 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-100"
                    >
                      Open Details
                    </button>
                    {canDelete && (
                      <button
                        type="button"
                        onClick={() => setConnectorToDelete(c)}
                        aria-label={`Delete ${c.name}`}
                        className="rounded border border-slate-300 p-1 text-slate-400 hover:text-rose-600 dark:border-neutral-700"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </PanelCard>
            );
          })}
        </div>
      )}

      {/* 5-Step Registration Wizard Modal */}
      {showRegisterWizard && (
        <RegisterConnectorModal
          onClose={() => setShowRegisterWizard(false)}
          onNavigate={onNavigate}
        />
      )}

      {/* One-Time Rotated Agent Token Modal */}
      {rotatedTokenResult && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-lg rounded-lg border border-slate-300 bg-white p-6 shadow-2xl dark:border-neutral-800 dark:bg-neutral-900">
            <div className="flex items-center gap-2 text-amber-600 dark:text-amber-400">
              <KeyRound className="h-5 w-5" />
              <h3 className="text-base font-bold text-slate-900 dark:text-neutral-100">
                Agent Credential Rotated — Copy One-Time Secret
              </h3>
            </div>
            <p className="mt-2 text-xs text-slate-600 dark:text-neutral-400">
              {rotatedTokenResult.message} Connector:{' '}
              <span className="font-mono font-semibold text-slate-900 dark:text-neutral-200">
                {rotatedTokenResult.connector.name} ({rotatedTokenResult.connector.id})
              </span>
            </p>

            <div className="mt-4 rounded-md border border-slate-300 bg-slate-950 p-3.5 text-neutral-100 dark:border-neutral-700">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase text-neutral-400">
                  New Agent Bearer Credential
                </span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(rotatedTokenResult.agentToken);
                    setCopiedRotatedToken(true);
                  }}
                  className="inline-flex items-center gap-1 rounded bg-neutral-800 px-2 py-1 text-[11px] text-neutral-200 hover:bg-neutral-700"
                >
                  {copiedRotatedToken ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" /> Copy Token
                    </>
                  )}
                </button>
              </div>
              <code className="mt-1.5 block break-all font-mono text-xs text-amber-300 select-all">
                {rotatedTokenResult.agentToken}
              </code>
            </div>

            <div className="mt-5 flex justify-end">
              <button
                type="button"
                onClick={() => setRotatedTokenResult(null)}
                className="rounded-md bg-amber-600 px-4 py-2 text-xs font-semibold text-white hover:bg-amber-500"
              >
                I Have Saved This Credential
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Revoke Connector Confirmation Modal */}
      {connectorToRevoke && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-300 bg-white p-6 shadow-2xl dark:border-neutral-800 dark:bg-neutral-900">
            <div className="flex items-center gap-2 text-rose-600 dark:text-rose-400">
              <AlertTriangle className="h-5 w-5" />
              <h3 className="text-base font-bold text-slate-900 dark:text-neutral-100">
                Revoke Connector "{connectorToRevoke.name}"?
              </h3>
            </div>
            <p className="mt-2 text-xs text-slate-600 dark:text-neutral-400">
              Revoking a connector immediately invalidates its enrollment and agent token hashes. Future heartbeats from{' '}
              <span className="font-mono font-semibold">{connectorToRevoke.id}</span> will be rejected with HTTP 403.
            </p>
            <div className="mt-3">
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-neutral-300">
                Revocation Reason
              </label>
              <input
                type="text"
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100"
              />
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConnectorToRevoke(null)}
                className="rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-neutral-700 dark:text-neutral-300"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmRevoke()}
                className="rounded-md bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-500"
              >
                Revoke Credential
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Connector Confirmation Modal */}
      {connectorToDelete && (
        <ConfirmModal
          title={`Delete Connector "${connectorToDelete.name}"?`}
          description={`Connector ${connectorToDelete.id} will be permanently removed. ${
            connectorToDelete.assignedTunnels > 0
              ? `${connectorToDelete.assignedTunnels} associated tunnel(s) will be safely unbound and set to Waiting for connector.`
              : 'No tunnels are currently bound to this connector.'
          }`}
          confirmLabel="Delete Connector"
          danger
          onCancel={() => setConnectorToDelete(null)}
          onConfirm={() => {
            void deleteConnector(connectorToDelete.id);
            setConnectorToDelete(null);
          }}
        />
      )}
    </div>
  );
};
