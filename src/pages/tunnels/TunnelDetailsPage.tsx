import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Copy,
  Globe,
  Info,
  Network,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Save,
  Server,
  Settings,
  ShieldAlert,
  Sliders,
  Square,
  Trash2,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import type { TunnelEvent, TunnelProtocol } from '../../types';
import {
  getTunnelDesiredState,
  getTunnelObservedState,
  getTunnelServiceDisplay,
  hasPermission,
} from '../../utils/tunnelState';
import {
  composeLocalOrigin,
  computeDnsReadiness,
  isValidHostname,
  isValidLocalOrigin,
  validateServiceAddress,
  validateServicePath,
  validateServicePort,
  validateTunnelDescription,
  validateTunnelHostname,
} from '../../utils/validators';
import {
  checkHostnameConflict,
  isDomainOwnershipVerified,
  validateSubdomainInput,
} from '../../utils/domainManagement';
import {
  Button,
  DesiredStateLabel,
  EmptyState,
  ObservedStateLabel,
  Panel,
} from '../../components/ui/Primitives';
import { Modal } from '../../components/ui/Modal';

type DetailTab = 'overview' | 'configuration' | 'hostname' | 'connector' | 'activity' | 'settings';

const TABS: Array<{ id: DetailTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: Info },
  { id: 'configuration', label: 'Configuration', icon: Sliders },
  { id: 'hostname', label: 'Hostname', icon: Globe },
  { id: 'connector', label: 'Connector', icon: Network },
  { id: 'activity', label: 'Activity', icon: Activity },
  { id: 'settings', label: 'Settings', icon: Settings },
];

function formatTimestamp(raw?: string): string {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export const TunnelDetailsPage: React.FC<{ tunnelId: string }> = ({ tunnelId }) => {
  const { navigate } = useRouter();
  const {
    activeOrg,
    tunnels,
    connectors,
    domains,
    tunnelHostnames,
    logs,
    currentUser,
    updateTunnel,
    assignTunnelHostname,
    startTunnel,
    stopTunnel,
    restartTunnel,
    fetchTunnelEvents,
    deleteTunnel,
    addTunnelRoute,
    deleteTunnelRoute,
    addToast,
  } = useAppState();

  const tunnel = tunnels.find((t) => t.id === tunnelId);

  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [lifecycleBusy, setLifecycleBusy] = useState<'start' | 'stop' | 'restart' | null>(null);

  // Events state
  const [events, setEvents] = useState<TunnelEvent[]>([]);
  const [eventsLoading, setEventsLoading] = useState(false);

  // Configuration tab state
  const [serviceAddress, setServiceAddress] = useState(tunnel?.serviceAddress || '127.0.0.1');
  const [servicePort, setServicePort] = useState(String(tunnel?.servicePort || 8080));
  const [protocol, setProtocol] = useState<TunnelProtocol>(tunnel?.protocol || 'HTTP');
  const [servicePath, setServicePath] = useState(tunnel?.servicePath || '/');
  const [configError, setConfigError] = useState<string | null>(null);
  const [configSaving, setConfigSaving] = useState(false);

  // Hostname tab state
  const [useCustomHost, setUseCustomHost] = useState(!tunnel?.domainId);
  const [domainId, setDomainId] = useState(tunnel?.domainId || domains[0]?.id || '');
  const [subdomain, setSubdomain] = useState(tunnel?.subdomain || '');
  const [customHostname, setCustomHostname] = useState(tunnel?.hostname || '');
  const [hostError, setHostError] = useState<string | null>(null);
  const [hostSaving, setHostSaving] = useState(false);

  // Connector tab state
  const [selectedConnectorId, setSelectedConnectorId] = useState(tunnel?.connectorId || '');
  const [connectorSaving, setConnectorSaving] = useState(false);

  // Settings tab state
  const [editName, setEditName] = useState(tunnel?.name || '');
  const [editDescription, setEditDescription] = useState(tunnel?.description || '');
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [settingsSaving, setSettingsSaving] = useState(false);

  // Safe delete modal state
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleteConfirmInput, setDeleteConfirmInput] = useState('');
  const [deleting, setDeleting] = useState(false);

  // Additional route modal state
  const [routeModalOpen, setRouteModalOpen] = useState(false);
  const [routeHost, setRouteHost] = useState(tunnel?.hostname || '');
  const [routePath, setRoutePath] = useState('/api');
  const [routeOrigin, setRouteOrigin] = useState('http://127.0.0.1:8081');
  const [routeError, setRouteError] = useState('');

  const canWrite = hasPermission(currentUser.role, 'tunnels:write');
  const canDelete = hasPermission(currentUser.role, 'tunnels:delete');

  useEffect(() => {
    if (!tunnel) return;
    setServiceAddress(tunnel.serviceAddress || '127.0.0.1');
    setServicePort(String(tunnel.servicePort || 8080));
    setProtocol(tunnel.protocol);
    setServicePath(tunnel.servicePath || '/');
    setUseCustomHost(!tunnel.domainId);
    setDomainId(tunnel.domainId || domains[0]?.id || '');
    setSubdomain(tunnel.subdomain || '');
    setCustomHostname(tunnel.hostname);
    setSelectedConnectorId(tunnel.connectorId || '');
    setEditName(tunnel.name);
    setEditDescription(tunnel.description || '');
    setRouteHost(tunnel.hostname);
  }, [tunnel, domains]);

  const loadEvents = useCallback(async () => {
    if (!tunnel) return;
    setEventsLoading(true);
    try {
      const list = await fetchTunnelEvents(tunnel.id);
      setEvents(list);
    } finally {
      setEventsLoading(false);
    }
  }, [tunnel, fetchTunnelEvents]);

  useEffect(() => {
    if (tunnel) {
      void loadEvents();
    }
  }, [tunnel?.id, activeTab === 'activity', loadEvents]);

  const boundConnector = useMemo(
    () => connectors.find((c) => c.id === tunnel?.connectorId),
    [connectors, tunnel?.connectorId],
  );

  const selectedDomainObj = useMemo(
    () => domains.find((d) => d.id === domainId),
    [domains, domainId],
  );

  const resolvedHostPreview = useMemo(() => {
    if (useCustomHost || domains.length === 0) {
      return customHostname.trim().toLowerCase();
    }
    const dom = selectedDomainObj?.domainName || '';
    const sub = subdomain.trim().toLowerCase();
    if (!dom) return sub;
    if (!sub || sub === '@') return dom;
    return `${sub}.${dom}`;
  }, [useCustomHost, domains.length, customHostname, selectedDomainObj, subdomain]);

  if (!tunnel) {
    return (
      <Panel className="p-8">
        <EmptyState
          title="Tunnel not found"
          description={`No tunnel with ID "${tunnelId}" exists in ${activeOrg.name}.`}
          action={<Button onClick={() => navigate('/app/tunnels')}>Back to Tunnels</Button>}
        />
      </Panel>
    );
  }

  const desired = getTunnelDesiredState(tunnel);
  const observed = getTunnelObservedState(tunnel);
  const serviceDisplay = getTunnelServiceDisplay(tunnel);
  const tunnelLogs = logs.filter((l) => l.tunnelId === tunnel.id);
  const cliCommand = `mcqueenlink-connector --tunnel ${tunnel.id} --origin ${tunnel.localOrigin}`;
  const cnameTarget = `${tunnel.id.replace(/_/g, '-')}.tunnel.mcqueenlink.net`;

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      addToast({ title: `${label} copied`, variant: 'info' });
    } catch {
      addToast({ title: `Copy ${label} manually`, variant: 'info' });
    }
  };

  const handleLifecycle = async (action: 'start' | 'stop' | 'restart') => {
    setLifecycleBusy(action);
    try {
      if (action === 'start') {
        await startTunnel(tunnel.id);
      } else if (action === 'stop') {
        await stopTunnel(tunnel.id);
      } else {
        await restartTunnel(tunnel.id);
      }
      await loadEvents();
    } finally {
      setLifecycleBusy(null);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    const addrErr = validateServiceAddress(serviceAddress);
    if (addrErr) {
      setConfigError(addrErr);
      return;
    }
    const portErr = validateServicePort(servicePort);
    if (portErr) {
      setConfigError(portErr);
      return;
    }
    const pathErr = validateServicePath(servicePath);
    if (pathErr) {
      setConfigError(pathErr);
      return;
    }
    setConfigError(null);
    setConfigSaving(true);
    try {
      const portNum = Number(servicePort);
      const origin = composeLocalOrigin(protocol, serviceAddress, portNum, servicePath || '/');
      await updateTunnel(tunnel.id, {
        serviceAddress: serviceAddress.trim().toLowerCase(),
        servicePort: portNum,
        servicePath: servicePath.trim() || '/',
        protocol,
        localOrigin: origin,
      });
      await loadEvents();
    } finally {
      setConfigSaving(false);
    }
  };

  const handleSaveHostname = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!useCustomHost && selectedDomainObj) {
      if (!isDomainOwnershipVerified(selectedDomainObj.status)) {
        setHostError(
          `Domain "${selectedDomainObj.domainName}" must be verified before assigning tunnel hostnames.`,
        );
        return;
      }
      const subCheck = validateSubdomainInput(subdomain);
      if (!subCheck.valid) {
        setHostError(subCheck.error || 'Enter a valid subdomain.');
        return;
      }
      const conflict = checkHostnameConflict(
        resolvedHostPreview,
        tunnels,
        tunnelHostnames,
        tunnel.id,
      );
      if (conflict.conflict) {
        setHostError(conflict.reason || 'Hostname is already assigned.');
        return;
      }
      setHostError(null);
      setHostSaving(true);
      try {
        await assignTunnelHostname(tunnel.id, {
          domainId: selectedDomainObj.id,
          subdomain: subCheck.normalized,
          isPrimary: true,
        });
        await loadEvents();
      } finally {
        setHostSaving(false);
      }
      return;
    }

    const err = validateTunnelHostname(resolvedHostPreview);
    if (err) {
      setHostError(err);
      return;
    }
    const conflict = checkHostnameConflict(
      resolvedHostPreview,
      tunnels,
      tunnelHostnames,
      tunnel.id,
    );
    if (conflict.conflict) {
      setHostError(conflict.reason || 'Hostname is already assigned.');
      return;
    }
    setHostError(null);
    setHostSaving(true);
    try {
      await updateTunnel(tunnel.id, {
        hostname: resolvedHostPreview,
        domainId: '',
        subdomain: resolvedHostPreview.split('.')[0] || '',
      });
      await loadEvents();
    } finally {
      setHostSaving(false);
    }
  };

  const handleSaveConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    setConnectorSaving(true);
    try {
      await updateTunnel(tunnel.id, { connectorId: selectedConnectorId });
      await loadEvents();
    } finally {
      setConnectorSaving(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = editName.trim();
    if (trimmed.length < 3 || trimmed.length > 64) {
      setSettingsError('Tunnel name must be between 3 and 64 characters.');
      return;
    }
    const descErr = validateTunnelDescription(editDescription);
    if (descErr) {
      setSettingsError(descErr);
      return;
    }
    setSettingsError(null);
    setSettingsSaving(true);
    try {
      await updateTunnel(tunnel.id, {
        name: trimmed,
        description: editDescription.trim(),
      });
      await loadEvents();
    } finally {
      setSettingsSaving(false);
    }
  };

  const handleConfirmDelete = async (e: React.FormEvent) => {
    e.preventDefault();
    if (deleteConfirmInput.trim() !== tunnel.name) return;
    setDeleting(true);
    try {
      const ok = await deleteTunnel(tunnel.id);
      if (ok) {
        setDeleteOpen(false);
        navigate('/app/tunnels');
      }
    } finally {
      setDeleting(false);
    }
  };

  const handleAddRoute = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isValidHostname(routeHost)) {
      setRouteError('Enter a valid hostname (e.g. app.mcqueen.example).');
      return;
    }
    if (!routePath.startsWith('/')) {
      setRouteError('Path prefix must start with "/".');
      return;
    }
    if (!isValidLocalOrigin(routeOrigin)) {
      setRouteError('Enter a valid loopback or private LAN origin URL (e.g. http://127.0.0.1:8081).');
      return;
    }
    addTunnelRoute(tunnel.id, {
      hostname: routeHost.trim().toLowerCase(),
      pathPrefix: routePath.trim(),
      originAddress: routeOrigin.trim(),
      enabled: true,
    });
    setRouteError('');
    setRouteModalOpen(false);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={() => navigate('/app/tunnels')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-orange-500 cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Tunnels</span>
          </button>

          <div className="mt-2 flex flex-wrap items-center gap-3">
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              {tunnel.name}
            </h1>
            <DesiredStateLabel state={desired} />
            <span className="text-slate-300 dark:text-slate-700">·</span>
            <ObservedStateLabel state={observed} />
          </div>

          <p className="mt-1 text-xs font-mono text-slate-500 dark:text-slate-400">
            {tunnel.id} · {activeOrg.name} · {tunnel.hostname} &rarr; {serviceDisplay}
          </p>
        </div>

        {/* Lifecycle Action Controls */}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            disabled={!canWrite || desired === 'running' || lifecycleBusy !== null}
            onClick={() => {
              void handleLifecycle('start');
            }}
          >
            <Play className="w-3.5 h-3.5" />
            <span>{lifecycleBusy === 'start' ? 'Starting...' : 'Start'}</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            disabled={!canWrite || desired === 'stopped' || lifecycleBusy !== null}
            onClick={() => {
              void handleLifecycle('stop');
            }}
          >
            <Square className="w-3.5 h-3.5" />
            <span>{lifecycleBusy === 'stop' ? 'Stopping...' : 'Stop'}</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            disabled={!canWrite || lifecycleBusy !== null}
            onClick={() => {
              void handleLifecycle('restart');
            }}
          >
            <RotateCw className={`w-3.5 h-3.5 ${lifecycleBusy === 'restart' ? 'animate-spin' : ''}`} />
            <span>{lifecycleBusy === 'restart' ? 'Restarting...' : 'Restart'}</span>
          </Button>
          <Button
            variant="danger"
            size="sm"
            disabled={!canDelete}
            title={canDelete ? 'Delete tunnel' : 'Only Organization Admins can delete tunnels'}
            onClick={() => {
              setDeleteConfirmInput('');
              setDeleteOpen(true);
            }}
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Delete</span>
          </Button>
        </div>
      </div>

      {/* Honest State Banner */}
      <div className="flex items-start gap-3 px-4 py-3 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-800/50 text-xs text-slate-700 dark:text-slate-300">
        <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-slate-900 dark:text-white">
            Honest Status Separation:
          </span>{' '}
          Desired state is <code className="font-mono font-semibold">{desired}</code> and observed
          connection state is <code className="font-mono font-semibold">{observed}</code>. Control-plane
          lifecycle actions persist immediately; live public traffic forwarding requires a Phase 5
          connector relay handshake.
        </div>
      </div>

      {/* 6-Tab Navigation */}
      <div className="border-b border-slate-200 dark:border-slate-800 overflow-x-auto">
        <nav className="flex items-center gap-1 min-w-max" aria-label="Tunnel detail sections">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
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

      {/* TAB 1 — OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <Panel className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Desired State</p>
              <div className="mt-2">
                <DesiredStateLabel state={desired} />
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500">Operator target state</p>
            </Panel>
            <Panel className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Observed State</p>
              <div className="mt-2">
                <ObservedStateLabel state={observed} />
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500">Actual relay observation</p>
            </Panel>
            <Panel className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">DNS Readiness</p>
              <p className="mt-2 font-mono text-xs font-semibold text-amber-700 dark:text-amber-400">
                {tunnel.dnsReadinessStatus || 'Pending DNS'}
              </p>
              <p className="mt-1.5 text-[11px] font-mono text-slate-500 truncate">
                {tunnel.hostname}
              </p>
            </Panel>
            <Panel className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Last Connection</p>
              <p className="mt-2 font-mono text-xs font-semibold text-slate-900 dark:text-white">
                {tunnel.lastConnectedAt
                  ? formatTimestamp(tunnel.lastConnectedAt)
                  : tunnel.lastHeartbeat || 'Never connected'}
              </p>
              <p className="mt-1.5 text-[11px] text-slate-500">Awaiting live connector</p>
            </Panel>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
            <Panel className="xl:col-span-2 p-5 space-y-4">
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Tunnel Configuration Summary
              </h2>
              {tunnel.description && (
                <p className="text-sm text-slate-600 dark:text-slate-300">{tunnel.description}</p>
              )}
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Tunnel ID</dt>
                  <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                    {tunnel.id}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Public Hostname</dt>
                  <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                    {tunnel.hostname}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Local Target Service</dt>
                  <dd className="mt-1 font-mono font-semibold text-cyan-700 dark:text-cyan-400">
                    {tunnel.localOrigin}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Protocol</dt>
                  <dd className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                    {tunnel.protocol}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Assigned Connector</dt>
                  <dd className="mt-1 font-mono text-slate-900 dark:text-white">
                    {tunnel.connectorId
                      ? `${tunnel.connectorName} (${tunnel.connectorId})`
                      : 'Unassigned — Waiting for connector'}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Created At</dt>
                  <dd className="mt-1 font-mono text-slate-700 dark:text-slate-300">
                    {formatTimestamp(tunnel.createdAt)}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Last Updated</dt>
                  <dd className="mt-1 font-mono text-slate-700 dark:text-slate-300">
                    {formatTimestamp(tunnel.updatedAt)}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Last Start / Stop / Restart</dt>
                  <dd className="mt-1 font-mono text-slate-700 dark:text-slate-300">
                    {tunnel.restartedAt
                      ? `Restarted ${formatTimestamp(tunnel.restartedAt)}`
                      : tunnel.stoppedAt && desired === 'stopped'
                        ? `Stopped ${formatTimestamp(tunnel.stoppedAt)}`
                        : tunnel.startedAt
                          ? `Started ${formatTimestamp(tunnel.startedAt)}`
                          : 'No lifecycle transitions yet'}
                  </dd>
                </div>
              </dl>
            </Panel>

            <Panel className="p-5 flex flex-col justify-between space-y-4">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  Connector Command Preview
                </h2>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                  Reference command for Phase 5 outbound connector execution. Never embeds private
                  credentials in URLs or logs.
                </p>
                <pre className="mt-3 p-3.5 rounded-lg bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto leading-relaxed">
                  {cliCommand}
                </pre>
              </div>
              <Button variant="secondary" size="sm" onClick={() => void copyText(cliCommand, 'CLI command')}>
                <Copy className="w-3.5 h-3.5" />
                <span>Copy Preview Command</span>
              </Button>
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 2 — CONFIGURATION */}
      {activeTab === 'configuration' && (
        <div className="space-y-5">
          <Panel className="p-5">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Local Service Target
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Specify the private local address, port, protocol, and path prefix that the connector
              will forward requests to. Public internet IPs and metadata endpoints are blocked.
            </p>

            <form onSubmit={handleSaveConfig} className="mt-5 space-y-4 max-w-2xl">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="sm:col-span-2">
                  <label
                    htmlFor="cfg-service-addr"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Service Address
                  </label>
                  <input
                    id="cfg-service-addr"
                    type="text"
                    disabled={!canWrite}
                    value={serviceAddress}
                    onChange={(e) => setServiceAddress(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
                  />
                </div>
                <div>
                  <label
                    htmlFor="cfg-service-port"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Port (1–65535)
                  </label>
                  <input
                    id="cfg-service-port"
                    type="number"
                    min={1}
                    max={65535}
                    disabled={!canWrite}
                    value={servicePort}
                    onChange={(e) => setServicePort(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="cfg-protocol"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Protocol
                  </label>
                  <select
                    id="cfg-protocol"
                    disabled={!canWrite}
                    value={protocol}
                    onChange={(e) => setProtocol(e.target.value as TunnelProtocol)}
                    className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
                  >
                    <option value="HTTP">HTTP</option>
                    <option value="HTTPS">HTTPS</option>
                    <option value="WebSocket">WebSocket</option>
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="cfg-service-path"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Path Prefix
                  </label>
                  <input
                    id="cfg-service-path"
                    type="text"
                    disabled={!canWrite}
                    value={servicePath}
                    onChange={(e) => setServicePath(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
                  />
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
                <span className="text-slate-500">Resolved Origin Preview</span>
                <span className="font-mono font-semibold text-cyan-700 dark:text-cyan-400">
                  {composeLocalOrigin(
                    protocol,
                    serviceAddress || '127.0.0.1',
                    Number(servicePort) || 8080,
                    servicePath || '/',
                  )}
                </span>
              </div>

              {configError && <p className="text-xs text-rose-600 dark:text-rose-400">{configError}</p>}

              <div className="flex justify-end">
                <Button type="submit" disabled={!canWrite || configSaving}>
                  <Save className="w-4 h-4" />
                  <span>{configSaving ? 'Saving...' : 'Save Configuration'}</span>
                </Button>
              </div>
            </form>
          </Panel>

          {/* Additional Path Routes */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  Path Prefix Routes
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Only explicitly listed local origins receive forwarded traffic.
                </p>
              </div>
              <Button
                size="sm"
                disabled={!canWrite}
                onClick={() => {
                  setRouteHost(tunnel.hostname);
                  setRouteModalOpen(true);
                }}
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Route</span>
              </Button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-5">Hostname</th>
                    <th className="py-3 px-5">Path Prefix</th>
                    <th className="py-3 px-5">Local Origin</th>
                    <th className="py-3 px-5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono text-xs">
                  {tunnel.routes.map((rt) => (
                    <tr key={rt.id}>
                      <td className="py-3 px-5 text-slate-900 dark:text-slate-100">{rt.hostname}</td>
                      <td className="py-3 px-5 text-cyan-700 dark:text-cyan-400">{rt.pathPrefix}</td>
                      <td className="py-3 px-5 text-slate-600 dark:text-slate-300">
                        {rt.originAddress}
                      </td>
                      <td className="py-3 px-5 text-right">
                        <button
                          type="button"
                          disabled={!canWrite || tunnel.routes.length <= 1}
                          onClick={() => deleteTunnelRoute(tunnel.id, rt.id)}
                          className="text-xs font-sans text-rose-600 dark:text-rose-400 hover:underline disabled:opacity-40 cursor-pointer"
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 3 — HOSTNAME */}
      {activeTab === 'hostname' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <Panel className="xl:col-span-2 p-5">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Public Hostname Configuration
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Bind an organization domain subdomain or configure a custom FQDN. Hostnames must be
              unique per organization.
            </p>

            <form onSubmit={handleSaveHostname} className="mt-5 space-y-4">
              {domains.length > 0 && (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={!canWrite}
                    onClick={() => setUseCustomHost(false)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${
                      !useCustomHost
                        ? 'border-orange-500 bg-orange-500/15 text-orange-700 dark:text-amber-300'
                        : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Organization Domain
                  </button>
                  <button
                    type="button"
                    disabled={!canWrite}
                    onClick={() => setUseCustomHost(true)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${
                      useCustomHost
                        ? 'border-orange-500 bg-orange-500/15 text-orange-700 dark:text-amber-300'
                        : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Custom FQDN
                  </button>
                </div>
              )}

              {!useCustomHost && domains.length > 0 ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label
                      htmlFor="host-subdomain"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Subdomain
                    </label>
                    <input
                      id="host-subdomain"
                      type="text"
                      disabled={!canWrite}
                      value={subdomain}
                      onChange={(e) => setSubdomain(e.target.value)}
                      placeholder="app"
                      className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="host-domain"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Domain
                    </label>
                    <select
                      id="host-domain"
                      disabled={!canWrite}
                      value={domainId}
                      onChange={(e) => setDomainId(e.target.value)}
                      className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100"
                    >
                      {domains.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.domainName} ({d.status})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              ) : (
                <div>
                  <label
                    htmlFor="host-custom"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Custom Hostname (FQDN)
                  </label>
                  <input
                    id="host-custom"
                    type="text"
                    disabled={!canWrite}
                    value={customHostname}
                    onChange={(e) => setCustomHostname(e.target.value)}
                    placeholder="app.example.org"
                    className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100"
                  />
                </div>
              )}

              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500">Resolved Hostname</span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-white">
                    {resolvedHostPreview || '—'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500">Projected DNS Readiness</span>
                  <span className="font-mono text-amber-700 dark:text-amber-400">
                    {computeDnsReadiness(
                      useCustomHost ? undefined : selectedDomainObj?.status,
                      resolvedHostPreview,
                    )}
                  </span>
                </div>
                {!useCustomHost && selectedDomainObj && !isDomainOwnershipVerified(selectedDomainObj.status) && (
                  <p className="text-amber-700 dark:text-amber-300">
                    Ownership verification required on {selectedDomainObj.domainName} before binding
                    this subdomain.{' '}
                    <button
                      type="button"
                      onClick={() => navigate(`/app/domains/${encodeURIComponent(selectedDomainObj.id)}`)}
                      className="underline font-semibold cursor-pointer"
                    >
                      Verify domain
                    </button>
                  </p>
                )}
              </div>

              {hostError && <p className="text-xs text-rose-600 dark:text-rose-400">{hostError}</p>}

              <div className="flex justify-end">
                <Button type="submit" disabled={!canWrite || hostSaving}>
                  <Save className="w-4 h-4" />
                  <span>{hostSaving ? 'Updating...' : 'Save Hostname'}</span>
                </Button>
              </div>
            </form>
          </Panel>

          <Panel className="p-5 space-y-4">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              DNS Routing Guidance
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Current readiness:{' '}
              <span className="font-mono font-semibold text-amber-700 dark:text-amber-400">
                {tunnel.dnsReadinessStatus || 'Pending DNS'}
              </span>
              . Automated DNS verification and edge certificate issuance activate once public relay
              routing is connected.
            </p>
            <div className="p-3 rounded-lg bg-slate-950 text-slate-200 font-mono text-xs space-y-1">
              <p className="text-slate-400">Recommended CNAME record:</p>
              <p className="break-all">
                {tunnel.hostname} CNAME {cnameTarget}
              </p>
            </div>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void copyText(cnameTarget, 'CNAME target')}
            >
              <Copy className="w-3.5 h-3.5" />
              <span>Copy CNAME Target</span>
            </Button>
          </Panel>
        </div>
      )}

      {/* TAB 4 — CONNECTOR */}
      {activeTab === 'connector' && (
        <Panel className="p-5 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Connector Binding
              </h2>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Associate a registered connector in {activeOrg.name}. Private connector tokens and
                keys are never displayed here.
              </p>
            </div>
            <Button variant="secondary" size="sm" onClick={() => navigate('/app/connectors')}>
              <span>Open Connectors</span>
            </Button>
          </div>

          {boundConnector ? (
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div>
                <p className="text-slate-500">Assigned Connector</p>
                <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                  {boundConnector.name}
                </p>
                <p className="font-mono text-[11px] text-slate-500">{boundConnector.id}</p>
              </div>
              <div>
                <p className="text-slate-500">Platform</p>
                <p className="mt-1 font-medium text-slate-900 dark:text-white">
                  {boundConnector.platform}
                </p>
                <p className="font-mono text-[11px] text-slate-500">{boundConnector.version}</p>
              </div>
              <div>
                <p className="text-slate-500">Transport &amp; Key ID</p>
                <p className="mt-1 font-mono text-slate-900 dark:text-white">
                  {boundConnector.transport}
                </p>
                <p className="font-mono text-[11px] text-slate-500">{boundConnector.publicKeyId}</p>
              </div>
              <div>
                <p className="text-slate-500">Connector Status</p>
                <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                  {boundConnector.status}
                </p>
                <p className="text-[11px] text-slate-500">
                  Last seen: {boundConnector.lastSeen}
                </p>
              </div>
            </div>
          ) : (
            <div className="p-4 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-800/60 flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
              <div className="text-xs space-y-1">
                <p className="font-semibold text-slate-900 dark:text-white">
                  No Connector Assigned ({observed})
                </p>
                <p className="text-slate-600 dark:text-slate-300">
                  This tunnel is not currently bound to a connector agent. Select a registered
                  connector below or register one on the Connectors page.
                </p>
              </div>
            </div>
          )}

          {connectors.length === 0 ? (
            <div className="p-6 rounded-xl border border-dashed border-slate-300 dark:border-slate-700 text-center space-y-3">
              <Server className="w-6 h-6 text-slate-400 mx-auto" />
              <p className="text-sm font-semibold text-slate-900 dark:text-white">
                No Connectors Registered in {activeOrg.name}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                MCQUEENLINK never invents fake connectors. Download and register a Windows or Linux
                connector in this organization, then bind it here.
              </p>
              <div className="flex justify-center gap-2 pt-1">
                <Button size="sm" onClick={() => navigate('/app/connectors')}>
                  Register Connector
                </Button>
                <Button variant="secondary" size="sm" onClick={() => navigate('/downloads')}>
                  Download Connector
                </Button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleSaveConnector} className="space-y-4 max-w-xl">
              <div>
                <label
                  htmlFor="detail-connector-select"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Assign Organization Connector
                </label>
                <select
                  id="detail-connector-select"
                  disabled={!canWrite}
                  value={selectedConnectorId}
                  onChange={(e) => setSelectedConnectorId(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
                >
                  <option value="">Unassigned (Waiting for connector)</option>
                  {connectors.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} — {c.platform} ({c.status})
                    </option>
                  ))}
                </select>
              </div>
              <Button type="submit" disabled={!canWrite || connectorSaving}>
                <Save className="w-4 h-4" />
                <span>{connectorSaving ? 'Updating...' : 'Update Connector Binding'}</span>
              </Button>
            </form>
          )}
        </Panel>
      )}

      {/* TAB 5 — ACTIVITY */}
      {activeTab === 'activity' && (
        <div className="space-y-5">
          <Panel className="p-5">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  Tunnel Lifecycle Events
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Recorded creation, configuration, hostname, connector, and desired-state lifecycle
                  events.
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                disabled={eventsLoading}
                onClick={() => void loadEvents()}
              >
                <RefreshCw className={`w-3.5 h-3.5 ${eventsLoading ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </Button>
            </div>

            <div className="mt-4 space-y-2.5">
              {eventsLoading && events.length === 0 ? (
                <p className="text-xs text-slate-500 py-4">Loading lifecycle events...</p>
              ) : events.length === 0 ? (
                <p className="text-xs text-slate-500 py-4">
                  No lifecycle events recorded for this tunnel yet.
                </p>
              ) : (
                events.map((ev) => (
                  <div
                    key={ev.id}
                    className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-orange-600 dark:text-amber-400">
                          {ev.eventType}
                        </span>
                        <span className="text-slate-400">·</span>
                        <DesiredStateLabel state={ev.desiredState} />
                        <span className="text-slate-400">/</span>
                        <ObservedStateLabel state={ev.observedState} />
                      </div>
                      <p className="text-slate-700 dark:text-slate-300">{ev.message}</p>
                      <p className="text-[11px] font-mono text-slate-500">
                        Actor: {ev.actorEmail} ({ev.actorRole})
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500 shrink-0">
                      {formatTimestamp(ev.createdAt)}
                    </span>
                  </div>
                ))
              )}
            </div>
          </Panel>

          <Panel className="p-5">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Structured Control Logs
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Correlation IDs included; raw tokens and credentials are never logged.
            </p>
            <div className="mt-4 space-y-2 font-mono text-xs">
              {tunnelLogs.length === 0 ? (
                <p className="text-slate-500 py-4">No structured log entries for this tunnel yet.</p>
              ) : (
                tunnelLogs.map((log) => (
                  <div
                    key={log.id}
                    className="p-3 rounded-lg bg-slate-950 text-slate-200 flex flex-col sm:flex-row sm:items-center gap-2"
                  >
                    <span className="text-slate-500 shrink-0">{log.timestamp}</span>
                    <span
                      className={`font-semibold shrink-0 ${
                        log.level === 'ERROR'
                          ? 'text-rose-400'
                          : log.level === 'WARN'
                            ? 'text-amber-400'
                            : 'text-cyan-400'
                      }`}
                    >
                      [{log.level}]
                    </span>
                    <span className="text-slate-400 shrink-0">{log.correlationId}</span>
                    <span className="text-slate-100">{log.message}</span>
                  </div>
                ))
              )}
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 6 — SETTINGS */}
      {activeTab === 'settings' && (
        <div className="space-y-5">
          <Panel className="p-5">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              General Tunnel Settings
            </h2>
            <form onSubmit={handleSaveSettings} className="mt-4 space-y-4 max-w-xl">
              <div>
                <label
                  htmlFor="settings-tunnel-name"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Tunnel Name
                </label>
                <input
                  id="settings-tunnel-name"
                  type="text"
                  disabled={!canWrite}
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100 disabled:opacity-60"
                />
              </div>
              <div>
                <label
                  htmlFor="settings-tunnel-desc"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Description
                </label>
                <textarea
                  id="settings-tunnel-desc"
                  rows={3}
                  disabled={!canWrite}
                  value={editDescription}
                  onChange={(e) => setEditDescription(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100 disabled:opacity-60"
                />
              </div>
              {settingsError && (
                <p className="text-xs text-rose-600 dark:text-rose-400">{settingsError}</p>
              )}
              <Button type="submit" disabled={!canWrite || settingsSaving}>
                <Save className="w-4 h-4" />
                <span>{settingsSaving ? 'Saving...' : 'Save Settings'}</span>
              </Button>
            </form>
          </Panel>

          <Panel className="p-5 border-rose-200 dark:border-rose-900/50">
            <div className="flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
              <div className="flex-1 space-y-2">
                <h2 className="font-display text-base font-bold text-rose-700 dark:text-rose-400">
                  Danger Zone — Delete Tunnel
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  Deleting <span className="font-semibold">{tunnel.name}</span> permanently removes
                  its hostname routes, configuration, and lifecycle history from {activeOrg.name}.
                  Only Organization Admins can delete tunnels.
                </p>
                <div className="pt-2">
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={!canDelete}
                    onClick={() => {
                      setDeleteConfirmInput('');
                      setDeleteOpen(true);
                    }}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Delete This Tunnel</span>
                  </Button>
                </div>
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* Add Route Modal */}
      <Modal
        open={routeModalOpen}
        onClose={() => setRouteModalOpen(false)}
        title="Add Tunnel Path Route"
        description="Map a hostname and path prefix to an explicit loopback or private LAN origin."
      >
        <form onSubmit={handleAddRoute} className="space-y-4">
          <div>
            <label htmlFor="rt-host" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Hostname
            </label>
            <input
              id="rt-host"
              type="text"
              value={routeHost}
              onChange={(e) => setRouteHost(e.target.value)}
              className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="rt-path" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Path Prefix
              </label>
              <input
                id="rt-path"
                type="text"
                value={routePath}
                onChange={(e) => setRoutePath(e.target.value)}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="rt-origin" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Local Origin
              </label>
              <input
                id="rt-origin"
                type="text"
                value={routeOrigin}
                onChange={(e) => setRouteOrigin(e.target.value)}
                className="mt-1.5 w-full px-3 py-2 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>
          {routeError && <p className="text-xs text-rose-500">{routeError}</p>}
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setRouteModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit">Add Route</Button>
          </div>
        </form>
      </Modal>

      {/* Safe Name-Confirmation Delete Modal */}
      <Modal
        open={deleteOpen}
        onClose={() => setDeleteOpen(false)}
        title={`Delete tunnel "${tunnel.name}"?`}
        description="This permanently removes the tunnel configuration, hostname routes, and event history."
        maxWidthClass="max-w-md"
      >
        <form onSubmit={handleConfirmDelete} className="space-y-4">
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            Type <code className="font-mono font-semibold text-rose-600 dark:text-rose-400">{tunnel.name}</code>{' '}
            to confirm permanent deletion.
          </p>
          <input
            type="text"
            value={deleteConfirmInput}
            onChange={(e) => setDeleteConfirmInput(e.target.value)}
            placeholder={tunnel.name}
            aria-label="Confirm tunnel name to delete"
            className="w-full h-10 px-3 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100"
          />
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setDeleteOpen(false)} disabled={deleting}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="danger"
              disabled={deleteConfirmInput.trim() !== tunnel.name || deleting}
            >
              {deleting ? 'Deleting...' : 'Delete Tunnel'}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
