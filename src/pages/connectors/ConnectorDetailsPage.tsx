import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Check,
  Clock,
  Copy,
  Cpu,
  ExternalLink,
  KeyRound,
  Laptop,
  Link2,
  RefreshCw,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Unlink,
} from 'lucide-react';
import type {
  ConnectorEvent,
  ConnectorRotateTokenResult,
} from '../../types';
import { useAppState } from '../../contexts/AppStateContext';
import {
  ConfirmModal,
  ConnectorStatusLabel,
  EmptyState,
  HonestNote,
  PanelCard,
  TunnelStatusLabel,
} from '../../components/ui/Primitives';
import { hasPermission } from '../../utils/tunnelState';
import {
  buildReferenceInstallExamples,
  evaluateConnectorStatus,
  validateConnectorDescription,
  validateConnectorName,
} from '../../utils/validators';

interface ConnectorDetailsPageProps {
  connectorId: string;
  onNavigate?: (path: string) => void;
}

type ConnectorDetailTab =
  | 'overview'
  | 'system'
  | 'tunnels'
  | 'activity'
  | 'security'
  | 'settings';

const TABS: Array<{ id: ConnectorDetailTab; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'system', label: 'System Information' },
  { id: 'tunnels', label: 'Associated Tunnels' },
  { id: 'activity', label: 'Activity' },
  { id: 'security', label: 'Security' },
  { id: 'settings', label: 'Settings' },
];

export const ConnectorDetailsPage: React.FC<ConnectorDetailsPageProps> = ({
  connectorId,
  onNavigate,
}) => {
  const {
    connectors,
    tunnels,
    currentUser,
    connectorMonitoring,
    fetchConnectorMonitoring,
    updateConnector,
    revokeConnector,
    rotateConnectorToken,
    deleteConnector,
    fetchConnectorEvents,
    simulateConnectorHeartbeat,
    updateTunnel,
  } = useAppState();

  const canWrite = hasPermission(currentUser.role, 'connectors:write');
  const canDelete = hasPermission(currentUser.role, 'connectors:delete');
  const canWriteTunnels = hasPermission(currentUser.role, 'tunnels:write');

  const rawConnector = connectors.find((c) => c.id === connectorId);
  const connector = useMemo(() => {
    if (!rawConnector) return null;
    return {
      ...rawConnector,
      status: evaluateConnectorStatus(rawConnector),
    };
  }, [rawConnector]);

  const [activeTab, setActiveTab] = useState<ConnectorDetailTab>('overview');
  const [events, setEvents] = useState<ConnectorEvent[]>([]);
  const [isLoadingEvents, setIsLoadingEvents] = useState(false);

  // Settings tab state
  const [editName, setEditName] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [isSavingSettings, setIsSavingSettings] = useState(false);

  // Security & lifecycle modals
  const [rotatedResult, setRotatedResult] = useState<ConnectorRotateTokenResult | null>(null);
  const [copiedSecret, setCopiedSecret] = useState<string | null>(null);
  const [showRevokeModal, setShowRevokeModal] = useState(false);
  const [revokeReason, setRevokeReason] = useState('Revoked by organization administrator');
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [selectedTunnelToBind, setSelectedTunnelToBind] = useState('');

  useEffect(() => {
    if (connector) {
      setEditName(connector.name);
      setEditDesc(connector.description || '');
    }
  }, [connector?.id, connector?.name, connector?.description]);

  const loadEvents = useCallback(async () => {
    if (!connectorId) return;
    setIsLoadingEvents(true);
    try {
      const list = await fetchConnectorEvents(connectorId);
      setEvents(list);
    } finally {
      setIsLoadingEvents(false);
    }
  }, [connectorId, fetchConnectorEvents]);

  useEffect(() => {
    void loadEvents();
    void fetchConnectorMonitoring({ range: '24h' });
  }, [loadEvents, fetchConnectorMonitoring, connector?.status, connector?.updatedAt]);

  const connectorMonitoringItem = connectorMonitoring?.connectors.find((m) => m.connectorId === connectorId);
  const connectorHeartbeats = (connectorMonitoring?.heartbeatHistory || []).filter(
    (h) => h.connectorId === connectorId,
  );

  if (!connector) {
    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={() => onNavigate?.('/app/connectors')}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-neutral-400 dark:hover:text-neutral-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Connectors
        </button>
        <EmptyState
          icon={<Cpu className="h-5 w-5" />}
          title="Connector not found in active workspace"
          description={`Connector "${connectorId}" does not exist in this organization or has been deleted.`}
          action={
            <button
              type="button"
              onClick={() => onNavigate?.('/app/connectors')}
              className="rounded-md bg-amber-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-amber-500"
            >
              Return to Connector Overview
            </button>
          }
        />
      </div>
    );
  }

  const isRevoked = connector.status === 'Revoked' || Boolean(connector.revokedAt);
  const resolvedOS =
    connector.os || (connector.platform.startsWith('Windows') ? 'Windows' : 'Linux');
  const associatedTunnels = tunnels.filter((t) => t.connectorId === connector.id);
  const availableTunnelsToBind = tunnels.filter((t) => t.connectorId !== connector.id);
  const referenceCommands = buildReferenceInstallExamples(
    connector.name,
    resolvedOS,
    '<YOUR_SINGLE_USE_ENROLLMENT_TOKEN>',
  );

  const copyToClipboard = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value);
    setCopiedSecret(key);
    setTimeout(() => setCopiedSecret((prev) => (prev === key ? null : prev)), 2000);
  };

  const handleRotateCredential = async () => {
    const res = await rotateConnectorToken(connector.id);
    if (res) {
      setRotatedResult(res);
      void loadEvents();
    }
  };

  const handleConfirmRevoke = async () => {
    await revokeConnector(connector.id, revokeReason);
    setShowRevokeModal(false);
    void loadEvents();
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSettingsError(null);
    const nameErr = validateConnectorName(editName);
    if (nameErr) {
      setSettingsError(nameErr);
      return;
    }
    const descErr = validateConnectorDescription(editDesc);
    if (descErr) {
      setSettingsError(descErr);
      return;
    }
    setIsSavingSettings(true);
    try {
      await updateConnector(connector.id, {
        name: editName.trim(),
        description: editDesc.trim(),
      });
      void loadEvents();
    } finally {
      setIsSavingSettings(false);
    }
  };

  const handleBindTunnel = async () => {
    if (!selectedTunnelToBind || isRevoked) return;
    await updateTunnel(selectedTunnelToBind, { connectorId: connector.id });
    setSelectedTunnelToBind('');
  };

  const handleUnbindTunnel = async (tunnelId: string) => {
    await updateTunnel(tunnelId, { connectorId: '' });
  };

  return (
    <div className="space-y-6">
      {/* Top Breadcrumb + Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <button
            type="button"
            onClick={() => onNavigate?.('/app/connectors')}
            className="mb-2 inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-900 dark:text-neutral-400 dark:hover:text-neutral-100"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            All Connectors
          </button>
          <div className="flex flex-wrap items-center gap-2.5">
            {resolvedOS === 'Windows' ? (
              <Laptop className="h-5 w-5 text-sky-600 dark:text-sky-400" />
            ) : (
              <Server className="h-5 w-5 text-amber-600 dark:text-amber-400" />
            )}
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-neutral-100">
              {connector.name}
            </h1>
            <ConnectorStatusLabel status={connector.status} />
            <span className="rounded border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:border-neutral-800 dark:bg-neutral-900 dark:text-neutral-300">
              {connector.id}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-neutral-400">
            {connector.platform?.toLowerCase().includes(resolvedOS.toLowerCase())
              ? connector.platform
              : `${resolvedOS} (${connector.platform})`}{' '}
            · Agent version:{' '}
            <span className="font-mono">{connector.version || 'Pending enrollment'}</span> ·
            Heartbeat timeout: <span className="font-mono">{connector.heartbeatTimeoutSec || 90}s</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canWrite && !isRevoked && (
            <button
              type="button"
              onClick={() => {
                void simulateConnectorHeartbeat(connector.id).then(() => loadEvents());
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-500/20 dark:text-amber-300"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Simulate Heartbeat (Demo)
            </button>
          )}
          {canWrite && !isRevoked && (
            <button
              type="button"
              onClick={() => void handleRotateCredential()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-200"
            >
              <KeyRound className="h-3.5 w-3.5" />
              Rotate Credentials
            </button>
          )}
          {canWrite && !isRevoked && (
            <button
              type="button"
              onClick={() => setShowRevokeModal(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-500/20 dark:text-rose-300"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              Revoke Connector
            </button>
          )}
        </div>
      </div>

      {/* Rotated Token Banner if freshly rotated */}
      {rotatedResult && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 font-bold text-amber-900 dark:text-amber-200">
                <KeyRound className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                New One-Time Agent Bearer Token Issued
              </div>
              <p className="mt-1 text-amber-900/90 dark:text-amber-200/90">
                {rotatedResult.message} Returned with <code className="font-mono">Cache-Control: no-store</code>.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setRotatedResult(null)}
              className="rounded px-2 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-500/20 dark:text-amber-200"
            >
              Dismiss
            </button>
          </div>
          <div className="mt-3 flex items-center justify-between gap-2 rounded border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-700">
            <code
              data-testid="rotated-agent-token"
              className="break-all font-mono text-xs text-amber-300 select-all"
            >
              {rotatedResult.agentToken}
            </code>
            <button
              type="button"
              onClick={() => copyToClipboard('rotated-token', rotatedResult.agentToken)}
              className="inline-flex shrink-0 items-center gap-1 rounded bg-neutral-800 px-2.5 py-1 text-[11px] text-neutral-200 hover:bg-neutral-700"
            >
              {copiedSecret === 'rotated-token' ? (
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
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="border-b border-slate-200 dark:border-neutral-800">
        <nav className="-mb-px flex flex-wrap gap-2" aria-label="Connector detail tabs">
          {TABS.map((t) => {
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setActiveTab(t.id)}
                className={`border-b-2 px-3.5 py-2.5 text-xs font-semibold transition-colors ${
                  active
                    ? 'border-amber-600 text-amber-700 dark:border-amber-500 dark:text-amber-400'
                    : 'border-transparent text-slate-600 hover:border-slate-300 hover:text-slate-900 dark:text-neutral-400 dark:hover:text-neutral-200'
                }`}
              >
                {t.label}
                {t.id === 'tunnels' && (
                  <span className="ml-1.5 rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:bg-neutral-800 dark:text-neutral-300">
                    {associatedTunnels.length}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Tab 1: Overview */}
      {activeTab === 'overview' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <PanelCard className="p-4">
              <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
                Heartbeat Status
              </div>
              <div className="mt-2">
                <ConnectorStatusLabel status={connector.status} />
              </div>
              <p className="mt-2 text-[11px] text-slate-500 dark:text-neutral-400">
                Timeout policy: {connector.heartbeatTimeoutSec || 90} seconds
              </p>
            </PanelCard>

            <PanelCard className="p-4">
              <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
                Last Heartbeat
              </div>
              <div className="mt-1.5 font-mono text-xs font-semibold text-slate-900 dark:text-neutral-100">
                {connector.lastHeartbeatAt
                  ? connector.lastHeartbeatAt.replace('T', ' ').slice(0, 19) + ' UTC'
                  : connector.lastSeen}
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500 dark:text-neutral-400">
                Updated via <code className="font-mono">/api/v1/agent/heartbeat</code>
              </p>
            </PanelCard>

            <PanelCard className="p-4">
              <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
                Registration Date
              </div>
              <div className="mt-1.5 font-mono text-xs font-semibold text-slate-900 dark:text-neutral-100">
                {(connector.registeredAt || connector.createdAt || '—').replace('T', ' ').slice(0, 16)}
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500 dark:text-neutral-400">
                Workspace: {connector.organizationId}
              </p>
            </PanelCard>

            <PanelCard className="p-4">
              <div className="text-[11px] font-medium text-slate-500 dark:text-neutral-400">
                Associated Tunnels
              </div>
              <div className="mt-1.5 font-mono text-xl font-bold text-slate-900 dark:text-neutral-100">
                {associatedTunnels.length}
              </div>
              <p className="mt-1 text-[11px] text-slate-500 dark:text-neutral-400">
                Organization routes bound to this connector
              </p>
            </PanelCard>
          </div>

          <PanelCard className="p-5">
            <h2 className="text-sm font-bold text-slate-900 dark:text-neutral-100">
              Connector Summary
            </h2>
            <div className="mt-4 grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <div className="text-[10px] font-mono uppercase text-slate-400">Connector Name</div>
                <div className="mt-1 font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.name}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase text-slate-400">Connector ID</div>
                <div className="mt-1 font-mono text-slate-800 dark:text-neutral-200">
                  {connector.id}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase text-slate-400">Operating System</div>
                <div className="mt-1 font-mono text-slate-800 dark:text-neutral-200">
                  {connector.platform?.toLowerCase().includes(resolvedOS.toLowerCase())
                    ? connector.platform
                    : `${resolvedOS} (${connector.platform})`}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase text-slate-400">Reported Agent Version</div>
                <div className="mt-1 font-mono text-slate-800 dark:text-neutral-200">
                  {connector.version || 'Pending enrollment'}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase text-slate-400">Reported Hostname / IP</div>
                <div className="mt-1 font-mono text-slate-800 dark:text-neutral-200">
                  {connector.hostname
                    ? `${connector.hostname} (${connector.ipAddress})`
                    : connector.ipAddress}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase text-slate-400">Credential Prefix</div>
                <div className="mt-1 font-mono text-slate-800 dark:text-neutral-200">
                  {connector.tokenPrefix ? `${connector.tokenPrefix}...` : 'SHA-256 hash stored'}
                </div>
              </div>
            </div>

            {connector.description && (
              <div className="mt-4 border-t border-slate-200 pt-3 text-xs text-slate-600 dark:border-neutral-800 dark:text-neutral-400">
                <span className="font-semibold text-slate-800 dark:text-neutral-200">Description: </span>
                {connector.description}
              </div>
            )}
          </PanelCard>

          <PanelCard className="p-5">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-neutral-100">
                  Heartbeat Monitoring &amp; Transition History (Last 24h)
                </h2>
                <p className="text-xs text-slate-500 dark:text-neutral-400">
                  Real heartbeat freshness, offline timeouts, and reconnection transitions. CPU, memory, and interface stats are not fabricated.
                </p>
              </div>
              <span className="font-mono text-[11px] text-slate-500 dark:text-neutral-400">
                Timeout: {connector.heartbeatTimeoutSec || 90}s
              </span>
            </div>
            <div className="mt-4 grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Verified Heartbeats</div>
                <div className="mt-1 font-mono text-base font-bold text-slate-900 dark:text-neutral-100">
                  {connectorMonitoringItem?.heartbeatCount ?? 0}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Offline Transitions</div>
                <div className="mt-1 font-mono text-base font-bold text-rose-600 dark:text-rose-400">
                  {connectorMonitoringItem?.offlineTransitions ?? 0}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Reconnection Events</div>
                <div className="mt-1 font-mono text-base font-bold text-emerald-600 dark:text-emerald-400">
                  {connectorMonitoringItem?.reconnectionEvents ?? 0}
                </div>
              </div>
            </div>
            {connectorHeartbeats.length > 0 && (
              <div className="mt-4 divide-y divide-slate-200 text-xs dark:divide-neutral-800">
                {connectorHeartbeats.slice(0, 8).map((hb) => (
                  <div key={hb.id} className="flex flex-wrap items-center justify-between gap-2 py-2 font-mono">
                    <span className="font-semibold text-slate-800 dark:text-neutral-200">{hb.eventKind}</span>
                    <span className="text-slate-600 dark:text-neutral-400">
                      {hb.previousStatus ? `${hb.previousStatus} → ${hb.status}` : hb.status}
                    </span>
                    <span className="text-[11px] text-slate-500">
                      {hb.recordedAt.replace('T', ' ').slice(0, 19)} UTC
                    </span>
                  </div>
                ))}
              </div>
            )}
          </PanelCard>
        </div>
      )}

      {/* Tab 2: System Information */}
      {activeTab === 'system' && (
        <div className="space-y-4">
          <HonestNote>
            <strong>Honest Host Telemetry Policy:</strong> Only verified attributes reported during agent enrollment and heartbeat (<code className="font-mono">os</code>, <code className="font-mono">platform</code>, <code className="font-mono">version</code>, <code className="font-mono">hostname</code>, and <code className="font-mono">ipAddress</code>) are shown below. Live CPU, memory, and network bandwidth charts are intentionally omitted until host resource telemetry reporting is active.
          </HonestNote>

          <PanelCard className="p-5">
            <h2 className="text-sm font-bold text-slate-900 dark:text-neutral-100">
              Host & Runtime Metadata
            </h2>
            <div className="mt-4 grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 lg:grid-cols-3">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Operating System</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {resolvedOS}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Architecture Profile</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.platform}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Agent Binary Version</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.version || 'Pending enrollment'}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Transport Protocol</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.transport || 'QUIC / TLS 1.3'}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Last Reported Hostname</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.hostname || 'Not reported yet'}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Last Reported IP Address</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.ipAddress || 'Awaiting enrollment'}
                </div>
              </div>
            </div>
          </PanelCard>

          <PanelCard className="p-5">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-amber-600 dark:text-amber-400" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-neutral-100">
                Reference Service Architecture ({resolvedOS === 'Windows' ? 'Windows Service / PowerShell' : 'Linux systemd Daemon'})
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-neutral-400">
              {referenceCommands.notice}
            </p>

            {resolvedOS === 'Windows' ? (
              <div className="mt-3 space-y-3">
                <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                  <div className="text-[11px] font-mono text-neutral-400">
                    Windows PowerShell Enrollment & Service Command (Reference Example)
                  </div>
                  <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-emerald-300">
                    {referenceCommands.windowsCommand}
                  </pre>
                </div>
                <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                  <div className="text-[11px] font-mono text-neutral-400">
                    Windows Service Control Manager (Reference Example)
                  </div>
                  <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-sky-300">
                    {referenceCommands.windowsService}
                  </pre>
                </div>
              </div>
            ) : (
              <div className="mt-3 space-y-3">
                <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                  <div className="text-[11px] font-mono text-neutral-400">
                    Linux Shell Enrollment & systemd Registration (Reference Example)
                  </div>
                  <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-emerald-300">
                    {referenceCommands.linuxCommand}
                  </pre>
                </div>
                <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                  <div className="text-[11px] font-mono text-neutral-400">
                    Linux systemd Unit Lifecycle Commands (Reference Example)
                  </div>
                  <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-sky-300">
                    {referenceCommands.linuxSystemd}
                  </pre>
                </div>
              </div>
            )}
          </PanelCard>
        </div>
      )}

      {/* Tab 3: Associated Tunnels */}
      {activeTab === 'tunnels' && (
        <div className="space-y-4">
          {canWriteTunnels && !isRevoked && availableTunnelsToBind.length > 0 && (
            <PanelCard className="p-4">
              <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <h3 className="text-xs font-bold text-slate-900 dark:text-neutral-100">
                    Bind Existing Tunnel to {connector.name}
                  </h3>
                  <p className="text-[11px] text-slate-500 dark:text-neutral-400">
                    Assign an existing workspace tunnel to route through this connector.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <select
                    value={selectedTunnelToBind}
                    onChange={(e) => setSelectedTunnelToBind(e.target.value)}
                    aria-label="Select tunnel to bind"
                    className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100"
                  >
                    <option value="">Select tunnel...</option>
                    {availableTunnelsToBind.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name} ({t.hostname})
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    disabled={!selectedTunnelToBind}
                    onClick={() => void handleBindTunnel()}
                    className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
                  >
                    <Link2 className="h-3.5 w-3.5" />
                    Bind Tunnel
                  </button>
                </div>
              </div>
            </PanelCard>
          )}

          {associatedTunnels.length === 0 ? (
            <EmptyState
              icon={<Link2 className="h-5 w-5" />}
              title="No tunnels bound to this connector"
              description="Bind an existing tunnel above or open the Tunnels page to create a new tunnel assigned to this connector."
              action={
                <button
                  type="button"
                  onClick={() => onNavigate?.('/app/tunnels')}
                  className="rounded-md bg-amber-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-amber-500"
                >
                  Go to Tunnels
                </button>
              }
            />
          ) : (
            <PanelCard className="overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-mono uppercase text-slate-500 dark:border-neutral-800 dark:bg-neutral-950/50 dark:text-neutral-400">
                      <th className="py-2.5 px-4">Tunnel</th>
                      <th className="py-2.5 px-4">Public Hostname</th>
                      <th className="py-2.5 px-4">Local Origin</th>
                      <th className="py-2.5 px-4">Observed State</th>
                      <th className="py-2.5 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-xs dark:divide-neutral-800">
                    {associatedTunnels.map((t) => (
                      <tr key={t.id} className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/40">
                        <td className="py-3 px-4">
                          <button
                            type="button"
                            onClick={() => onNavigate?.(`/app/tunnels/${t.id}`)}
                            className="font-semibold text-slate-900 hover:text-amber-600 dark:text-neutral-100 dark:hover:text-amber-400"
                          >
                            {t.name}
                          </button>
                          <div className="font-mono text-[11px] text-slate-400">{t.id}</div>
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-700 dark:text-neutral-300">
                          {t.hostname}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-600 dark:text-neutral-400">
                          {t.localOrigin}
                        </td>
                        <td className="py-3 px-4">
                          <TunnelStatusLabel status={t.status} />
                        </td>
                        <td className="py-3 px-4 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => onNavigate?.(`/app/tunnels/${t.id}`)}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-200"
                            >
                              Inspect
                              <ExternalLink className="h-3 w-3" />
                            </button>
                            {canWriteTunnels && (
                              <button
                                type="button"
                                onClick={() => void handleUnbindTunnel(t.id)}
                                title="Unbind tunnel from this connector"
                                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-600 hover:text-rose-600 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300"
                              >
                                <Unlink className="h-3 w-3" />
                                Unbind
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </PanelCard>
          )}
        </div>
      )}

      {/* Tab 4: Activity */}
      {activeTab === 'activity' && (
        <PanelCard className="p-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-slate-900 dark:text-neutral-100">
                Connector Connection & Credential Activity
              </h2>
              <p className="text-xs text-slate-500 dark:text-neutral-400">
                Chronological audit trail of enrollment, heartbeats, credential rotation, and revocation events.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void loadEvents()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-200"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isLoadingEvents ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>

          {events.length === 0 ? (
            <div className="mt-6 text-center text-xs text-slate-500 dark:text-neutral-400">
              No connector events recorded yet.
            </div>
          ) : (
            <div className="mt-4 divide-y divide-slate-200 dark:divide-neutral-800">
              {events.map((ev) => (
                <div key={ev.id} className="flex flex-col gap-1.5 py-3 text-xs sm:flex-row sm:items-center sm:justify-between">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1 rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800 dark:bg-neutral-800 dark:text-neutral-200">
                        <Activity className="h-3 w-3 text-amber-600 dark:text-amber-400" />
                        {ev.eventType}
                      </span>
                      <ConnectorStatusLabel status={ev.status} />
                      {ev.actorEmail && (
                        <span className="font-mono text-[11px] text-slate-500 dark:text-neutral-400">
                          by {ev.actorEmail} ({ev.actorRole || 'Member'})
                        </span>
                      )}
                    </div>
                    <p className="text-slate-700 dark:text-neutral-300">{ev.message}</p>
                  </div>
                  <div className="shrink-0 font-mono text-[11px] text-slate-400">
                    {ev.createdAt.replace('T', ' ').slice(0, 19)} UTC
                  </div>
                </div>
              ))}
            </div>
          )}
        </PanelCard>
      )}

      {/* Tab 5: Security */}
      {activeTab === 'security' && (
        <div className="space-y-4">
          <PanelCard className="p-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-neutral-100">
                  Connector Credential & Authentication Security
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-neutral-400">
                  Enrollment tokens and agent bearer credentials are stored strictly as SHA-256 hashes. Full plaintext tokens are never persisted or returned after one-time issuance.
                </p>
              </div>
              {isRevoked ? (
                <span className="inline-flex items-center gap-1 rounded bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-700 dark:text-rose-300">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Credential Revoked
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Credential Active
                </span>
              )}
            </div>

            <div className="mt-4 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Token Prefix</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.tokenPrefix ? `${connector.tokenPrefix}...` : 'mql_agt_...'}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Public Key Identifier</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.publicKeyId || 'Pending enrollment'}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Credential Issued</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {(connector.credentialIssuedAt || connector.createdAt || '—')
                    .replace('T', ' ')
                    .slice(0, 16)}
                </div>
              </div>
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="text-[10px] font-mono uppercase text-slate-400">Last Rotated</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                  {connector.credentialRotatedAt
                    ? connector.credentialRotatedAt.replace('T', ' ').slice(0, 16)
                    : 'Never rotated'}
                </div>
              </div>
            </div>

            {isRevoked && (
              <div className="mt-4 rounded-md border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-900 dark:text-rose-200">
                <div className="font-semibold">
                  Revoked at {connector.revokedAt?.replace('T', ' ').slice(0, 19) || '—'} UTC
                </div>
                <p className="mt-0.5">
                  Reason: {connector.revokedReason || 'Administrator revoked connector credential'}
                </p>
              </div>
            )}

            <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-slate-200 pt-4 dark:border-neutral-800">
              <button
                type="button"
                disabled={!canWrite || isRevoked}
                onClick={() => void handleRotateCredential()}
                className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                Rotate Agent Credential
              </button>
              <button
                type="button"
                disabled={!canWrite || isRevoked}
                onClick={() => setShowRevokeModal(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-700 hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-50 dark:text-rose-300"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Revoke Connector Credentials
              </button>
            </div>
          </PanelCard>
        </div>
      )}

      {/* Tab 6: Settings */}
      {activeTab === 'settings' && (
        <div className="space-y-4">
          <PanelCard className="p-5">
            <div className="flex items-center gap-2">
              <Settings className="h-4 w-4 text-slate-600 dark:text-neutral-400" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-neutral-100">
                Rename Connector & Update Description
              </h2>
            </div>

            <form onSubmit={(e) => void handleSaveSettings(e)} className="mt-4 max-w-lg space-y-3">
              <div>
                <label
                  htmlFor="edit-connector-name"
                  className="mb-1 block text-xs font-medium text-slate-700 dark:text-neutral-300"
                >
                  Connector Name
                </label>
                <input
                  id="edit-connector-name"
                  type="text"
                  disabled={!canWrite}
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 disabled:opacity-60 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100"
                />
              </div>

              <div>
                <label
                  htmlFor="edit-connector-desc"
                  className="mb-1 block text-xs font-medium text-slate-700 dark:text-neutral-300"
                >
                  Description
                </label>
                <textarea
                  id="edit-connector-desc"
                  rows={2}
                  disabled={!canWrite}
                  value={editDesc}
                  onChange={(e) => setEditDesc(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:opacity-60 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100"
                />
              </div>

              {settingsError && (
                <p className="text-xs text-rose-600 dark:text-rose-400">{settingsError}</p>
              )}

              <button
                type="submit"
                disabled={!canWrite || isSavingSettings}
                className="rounded-md bg-amber-600 px-4 py-2 text-xs font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
              >
                {isSavingSettings ? 'Saving...' : 'Save Changes'}
              </button>
            </form>
          </PanelCard>

          <PanelCard className="border-rose-500/30 p-5">
            <h2 className="text-sm font-bold text-rose-700 dark:text-rose-400">
              Danger Zone — Delete Connector
            </h2>
            <p className="mt-1 text-xs text-slate-600 dark:text-neutral-400">
              Deleting this connector permanently removes its record and credential hashes.{' '}
              {associatedTunnels.length > 0
                ? `${associatedTunnels.length} associated tunnel(s) will be safely unbound.`
                : 'No tunnels are currently bound to this connector.'}{' '}
              Requires <strong>Organization Admin</strong> permission.
            </p>
            <div className="mt-4">
              <button
                type="button"
                disabled={!canDelete}
                onClick={() => setShowDeleteModal(true)}
                className="inline-flex items-center gap-1.5 rounded-md bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Delete Connector
              </button>
            </div>
          </PanelCard>
        </div>
      )}

      {/* Revoke Confirmation Modal */}
      {showRevokeModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-300 bg-white p-6 shadow-2xl dark:border-neutral-800 dark:bg-neutral-900">
            <div className="flex items-center gap-2 text-rose-600 dark:text-rose-400">
              <AlertTriangle className="h-5 w-5" />
              <h3 className="text-base font-bold text-slate-900 dark:text-neutral-100">
                Revoke Connector "{connector.name}"?
              </h3>
            </div>
            <p className="mt-2 text-xs text-slate-600 dark:text-neutral-400">
              This action marks the connector <strong>Revoked</strong> and permanently invalidates its enrollment and agent token hashes.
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
                onClick={() => setShowRevokeModal(false)}
                className="rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-neutral-700 dark:text-neutral-300"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmRevoke()}
                className="rounded-md bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-500"
              >
                Confirm Revoke
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {showDeleteModal && (
        <ConfirmModal
          title={`Delete Connector "${connector.name}"?`}
          description={`Connector ${connector.id} will be deleted from this organization. ${
            associatedTunnels.length > 0
              ? `${associatedTunnels.length} associated tunnel(s) will be safely unbound.`
              : 'No tunnels are currently bound to this connector.'
          }`}
          confirmLabel="Delete Connector"
          danger
          onCancel={() => setShowDeleteModal(false)}
          onConfirm={() => {
            void deleteConnector(connector.id).then((deleted) => {
              setShowDeleteModal(false);
              if (deleted) {
                onNavigate?.('/app/connectors');
              }
            });
          }}
        />
      )}
    </div>
  );
};
