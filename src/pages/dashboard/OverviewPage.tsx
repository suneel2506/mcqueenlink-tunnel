import React, { useMemo, useState } from 'react';
import { AlertTriangle, Plus } from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import { computeOverviewMetrics, formatCompactNumber, hasPermission } from '../../utils/tunnelState';
import { DEMO_STATUS_DISTRIBUTION, DEMO_TRAFFIC_SERIES } from '../../services/demoFixtures';
import {
  Button,
  ConnectorStatusLabel,
  EmptyState,
  LoadingRows,
  Panel,
} from '../../components/ui/Primitives';
import { RequestDistributionChart, TrafficAreaChart } from '../../components/charts/TrafficCharts';
import { TunnelHealthTable } from '../../components/tables/TunnelHealthTable';
import { CreateTunnelModal } from '../tunnels/CreateTunnelModal';

export const OverviewPage: React.FC = () => {
  const { navigate } = useRouter();
  const {
    apiStatus,
    isLoadingData,
    overviewAnalytics,
    activeOrg,
    currentUser,
    tunnels,
    connectors,
    logs,
    auditLogs,
    toggleTunnelEnabled,
  } = useAppState();

  const [range, setRange] = useState<'1H' | '24H' | '7D'>('24H');
  const [chartMetric, setChartMetric] = useState<'bandwidth' | 'requests'>('bandwidth');
  const [createOpen, setCreateOpen] = useState(false);

  const isLive = apiStatus === 'connected' && overviewAnalytics !== null;
  const fallbackMetrics = useMemo(
    () => computeOverviewMetrics(tunnels, connectors),
    [tunnels, connectors],
  );
  const metrics = isLive
    ? {
        activeTunnels: overviewAnalytics.activeTunnels,
        totalTunnels: overviewAnalytics.totalTunnels,
        totalRequests: overviewAnalytics.totalRequests24h,
        bandwidthGb: overviewAnalytics.bandwidthGb24h,
        serverUptime: 99.98,
        connectedAgents: overviewAnalytics.connectedAgents,
        totalAgents: overviewAnalytics.totalAgents,
        failedRequests: overviewAnalytics.failedRequests24h,
        failedRatePercent: Number(overviewAnalytics.averageErrorRate.toFixed(2)),
      }
    : fallbackMetrics;
  const canWrite = hasPermission(currentUser.role, 'tunnels:write');

  const kpiCards = [
    {
      label: 'Active Tunnels',
      value: `${metrics.activeTunnels} / ${metrics.totalTunnels}`,
      sub: isLive ? 'Live PostgreSQL state' : 'Demo fixture state',
      accent: 'text-emerald-600 dark:text-emerald-400',
    },
    {
      label: 'Total Requests (24h)',
      value: formatCompactNumber(metrics.totalRequests),
      sub: isLive ? 'From /api/v1/analytics/overview' : 'Simulated ingress count',
      accent: 'text-slate-900 dark:text-white',
    },
    {
      label: 'Bandwidth Usage',
      value: `${metrics.bandwidthGb.toFixed(1)} GB`,
      sub: 'Combined tunnel transfer',
      accent: 'text-cyan-700 dark:text-cyan-400',
    },
    {
      label: 'Server Uptime',
      value: isLive
        ? `${Math.max(1, Math.floor((overviewAnalytics?.serverUptimeSec || 0) / 60))}m`
        : `${metrics.serverUptime.toFixed(2)}%`,
      sub: isLive ? 'Go control API uptime' : 'Demo control plane metric',
      accent: 'text-slate-900 dark:text-white',
    },
    {
      label: 'Connected Agents',
      value: `${metrics.connectedAgents} / ${metrics.totalAgents}`,
      sub: 'Debian & Windows nodes',
      accent: 'text-orange-600 dark:text-orange-400',
    },
    {
      label: 'Failed Requests',
      value: metrics.failedRequests.toLocaleString(),
      sub: `${metrics.failedRatePercent}% error rate (5xx)`,
      accent: metrics.failedRatePercent > 1 ? 'text-rose-600 dark:text-rose-400' : 'text-amber-600 dark:text-amber-400',
    },
  ];

  const errorLogs = logs.filter((l) => l.level === 'ERROR' || l.level === 'WARN').slice(0, 4);

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Overview
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {activeOrg.name} · {activeOrg.region} · {isLive ? 'Live Go control API' : 'Demo telemetry preview'}
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <Button variant="secondary" onClick={() => navigate('/app/tunnels')}>
            Manage Tunnels
          </Button>
          <Button disabled={!canWrite} onClick={() => setCreateOpen(true)}>
            <Plus className="w-4 h-4" />
            <span>Create Tunnel</span>
          </Button>
        </div>
      </div>

      {/* 6 Overview KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpiCards.map((card) => (
          <Panel key={card.label} className="p-4 flex flex-col justify-between">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">{card.label}</p>
            <p className={`mt-2 font-mono text-xl font-bold tabular-nums ${card.accent}`}>
              {card.value}
            </p>
            <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">{card.sub}</p>
          </Panel>
        ))}
      </div>

      {/* Charts Grid: Traffic + Request Distribution */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <Panel className="xl:col-span-2 p-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Tunnel Traffic Throughput (Demo)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Simulated ingress and outbound connector stream metrics
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex rounded-lg p-0.5 bg-slate-100 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
                {(['bandwidth', 'requests'] as const).map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => setChartMetric(m)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer capitalize ${
                      chartMetric === m
                        ? 'bg-white dark:bg-[#1A2640] text-slate-900 dark:text-white shadow-2xs'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {m}
                  </button>
                ))}
              </div>
              <div className="inline-flex rounded-lg p-0.5 bg-slate-100 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
                {(['1H', '24H', '7D'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setRange(r)}
                    className={`px-2.5 py-1 text-xs font-mono font-medium rounded-md cursor-pointer ${
                      range === r
                        ? 'bg-orange-500 text-slate-950 font-semibold'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {r}
                  </button>
                ))}
              </div>
            </div>
          </div>
          <TrafficAreaChart data={DEMO_TRAFFIC_SERIES[range]} metric={chartMetric} height={260} />
        </Panel>

        <Panel className="p-5 flex flex-col justify-between">
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Request Distribution (Demo)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              HTTP response classes across active tunnels
            </p>
            <div className="mt-4">
              <RequestDistributionChart data={DEMO_STATUS_DISTRIBUTION} height={190} />
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-slate-200 dark:border-slate-800 grid grid-cols-2 gap-2 text-xs">
            {DEMO_STATUS_DISTRIBUTION.map((item) => (
              <div key={item.code} className="flex items-center justify-between">
                <span className="text-slate-600 dark:text-slate-400">{item.label}</span>
                <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                  {formatCompactNumber(item.count)}
                </span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* Tunnel Health Table */}
      <Panel className="overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Tunnel Health Table
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select any tunnel to view routes, logs, and metrics
            </p>
          </div>
          <Button variant="ghost" size="sm" onClick={() => navigate('/app/tunnels')}>
            View all ({tunnels.length})
          </Button>
        </div>
        {isLoadingData ? (
          <LoadingRows rows={4} />
        ) : tunnels.length === 0 ? (
          <EmptyState
            title="No tunnels in this organization"
            description="Create a named tunnel to bind a connector agent and map a hostname to your local origin."
            action={
              <Button disabled={!canWrite} onClick={() => setCreateOpen(true)}>
                Create First Tunnel
              </Button>
            }
          />
        ) : (
          <TunnelHealthTable
            tunnels={tunnels.slice(0, 6)}
            onInspect={(id) => navigate(`/app/tunnels/${id}`)}
            onToggle={toggleTunnelEnabled}
            canWrite={canWrite}
            compact
          />
        )}
      </Panel>

      {/* Bottom 3-Column Operations Grid: Connectors, Recent Activity, Error Monitoring */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Connector Status */}
        <Panel className="p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-white">
              Connector Status
            </h2>
            <button
              type="button"
              onClick={() => navigate('/app/connectors')}
              className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
            >
              Manage
            </button>
          </div>
          {connectors.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-6 text-center">
              No connectors registered for this organization.
            </p>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {connectors.map((c) => (
                <div key={c.id} className="py-3 first:pt-0 last:pb-0 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                      {c.name}
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                      {c.platform} · {c.lastSeen}
                    </p>
                  </div>
                  <ConnectorStatusLabel status={c.status} />
                </div>
              ))}
            </div>
          )}
        </Panel>

        {/* Recent Activity */}
        <Panel className="p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-white">
              Recent Activity
            </h2>
            <button
              type="button"
              onClick={() => navigate('/app/security')}
              className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
            >
              Audit Log
            </button>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {auditLogs.slice(0, 4).map((item) => (
              <div key={item.id} className="py-3 first:pt-0 last:pb-0">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                    {item.action}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">{item.timestamp.slice(11)}</span>
                </div>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                  {item.actor} · target {item.target}
                </p>
              </div>
            ))}
          </div>
        </Panel>

        {/* Error Monitoring */}
        <Panel className="p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-white">
              Error Monitoring (Demo)
            </h2>
            <button
              type="button"
              onClick={() => navigate('/app/logs')}
              className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
            >
              Open Logs
            </button>
          </div>
          {errorLogs.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-6 text-center">
              No warnings or errors in demo stream.
            </p>
          ) : (
            <div className="space-y-3">
              {errorLogs.map((log) => (
                <div
                  key={log.id}
                  className="p-3 rounded-lg bg-slate-50 dark:bg-[#141E33]/80 border border-slate-200 dark:border-slate-800 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`font-mono font-semibold flex items-center gap-1 ${
                        log.level === 'ERROR'
                          ? 'text-rose-600 dark:text-rose-400'
                          : 'text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                      {log.level} · {log.component}
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">{log.timestamp}</span>
                  </div>
                  <p className="mt-1 text-slate-600 dark:text-slate-300 leading-relaxed">
                    {log.message}
                  </p>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <CreateTunnelModal open={createOpen} onClose={() => setCreateOpen(false)} />
    </div>
  );
};
