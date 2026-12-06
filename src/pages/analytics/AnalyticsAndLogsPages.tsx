import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Download,
  FileText,
  Filter,
  Globe,
  RefreshCw,
  Search,
  Server,
  X,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import type {
  AnalyticsTimeRangePreset,
  ConnectorMonitoringData,
  LogCategory,
  LogEntry,
  LogLevel,
  Phase8AnalyticsOverview,
  TrafficAnalyticsData,
} from '../../types';
import { API_CONFIG, analyticsApi, logsApi } from '../../services/apiClient';
import { formatCompactNumber } from '../../utils/tunnelState';
import {
  ANALYTICS_RANGE_PRESETS,
  LOG_CATEGORY_OPTIONS,
  buildLogsCsv,
  formatBytesCompact,
  inferLogCategory,
  resolveAnalyticsDateWindow,
  sanitizeLogEntryForDisplay,
} from '../../utils/monitoringAnalytics';
import {
  Button,
  EmptyState,
  HonestNote,
  LoadingRows,
  Panel,
  TunnelStatusLabel,
} from '../../components/ui/Primitives';
import {
  MethodDistributionBarChart,
  RequestDistributionChart,
  TrafficAreaChart,
} from '../../components/charts/TrafficCharts';

interface RangeToolbarProps {
  preset: AnalyticsTimeRangePreset;
  onPresetChange: (preset: AnalyticsTimeRangePreset) => void;
  customFrom: string;
  customTo: string;
  onCustomFromChange: (v: string) => void;
  onCustomToChange: (v: string) => void;
  rangeError?: string | null;
}

const TimeRangeToolbar: React.FC<RangeToolbarProps> = ({
  preset,
  onPresetChange,
  customFrom,
  customTo,
  onCustomFromChange,
  onCustomToChange,
  rangeError,
}) => (
  <div className="flex flex-col items-end gap-2">
    <div className="inline-flex flex-wrap sm:flex-nowrap rounded-lg p-1 bg-slate-200/70 dark:bg-[#101829] border border-slate-200 dark:border-slate-800">
      {ANALYTICS_RANGE_PRESETS.map((r) => (
        <button
          key={r.value}
          type="button"
          onClick={() => onPresetChange(r.value)}
          className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer transition-colors ${
            preset === r.value
              ? 'bg-orange-500 text-slate-950 font-semibold'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
          }`}
        >
          {r.label}
        </button>
      ))}
    </div>
    {preset === 'custom' && (
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <label className="text-slate-500 dark:text-slate-400">From</label>
        <input
          type="date"
          value={customFrom}
          onChange={(e) => onCustomFromChange(e.target.value)}
          aria-label="Custom range start date"
          className="px-2.5 py-1 rounded-md bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
        />
        <label className="text-slate-500 dark:text-slate-400">To</label>
        <input
          type="date"
          value={customTo}
          onChange={(e) => onCustomToChange(e.target.value)}
          aria-label="Custom range end date"
          className="px-2.5 py-1 rounded-md bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
        />
      </div>
    )}
    {rangeError && <p className="text-xs text-rose-600 dark:text-rose-400">{rangeError}</p>}
  </div>
);

export const TrafficPage: React.FC = () => {
  const { apiStatus, activeOrg, tunnels } = useAppState();
  const [preset, setPreset] = useState<AnalyticsTimeRangePreset>('24h');
  const [customFrom, setCustomFrom] = useState(() =>
    new Date(Date.now() - 7 * 86_400_000).toISOString().slice(0, 10),
  );
  const [customTo, setCustomTo] = useState(() => new Date().toISOString().slice(0, 10));
  const [selectedTunnelId, setSelectedTunnelId] = useState('');
  const [traffic, setTraffic] = useState<TrafficAnalyticsData | null>(null);
  const [loading, setLoading] = useState(false);

  const rangeCheck = useMemo(
    () => resolveAnalyticsDateWindow(preset, customFrom, customTo),
    [preset, customFrom, customTo],
  );

  const loadTraffic = useCallback(async () => {
    if (!rangeCheck.valid) return;
    setLoading(true);
    try {
      const useLive = Boolean(API_CONFIG.baseUrl) && apiStatus === 'connected';
      const res = await analyticsApi.getTraffic(
        activeOrg.id,
        {
          range: preset,
          from: preset === 'custom' ? customFrom : undefined,
          to: preset === 'custom' ? customTo : undefined,
          tunnelId: selectedTunnelId || undefined,
        },
        useLive,
      );
      setTraffic(res.data);
    } finally {
      setLoading(false);
    }
  }, [activeOrg.id, apiStatus, preset, customFrom, customTo, selectedTunnelId, rangeCheck.valid]);

  useEffect(() => {
    void loadTraffic();
  }, [loadTraffic]);

  const isDemoSource = traffic?.summary.dataSource === 'demo_fixture' || apiStatus !== 'connected';
  const relayAvailable = Boolean(traffic?.summary.available);

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Traffic &amp; Bandwidth Analytics
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Request volume, inbound/outbound transfer, protocol status breakdowns, and per-tunnel usage for{' '}
            <span className="font-medium text-slate-800 dark:text-slate-200">{activeOrg.name}</span>.
          </p>
        </div>

        <div className="flex flex-col sm:flex-row items-start sm:items-center gap-3">
          <select
            value={selectedTunnelId}
            onChange={(e) => setSelectedTunnelId(e.target.value)}
            aria-label="Filter traffic by tunnel"
            className="px-3 py-1.5 text-xs rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100"
          >
            <option value="">All Organization Tunnels ({tunnels.length})</option>
            {tunnels.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.hostname})
              </option>
            ))}
          </select>

          <TimeRangeToolbar
            preset={preset}
            onPresetChange={setPreset}
            customFrom={customFrom}
            customTo={customTo}
            onCustomFromChange={setCustomFrom}
            onCustomToChange={setCustomTo}
            rangeError={rangeCheck.error}
          />
        </div>
      </div>

      {isDemoSource ? (
        <HonestNote>
          <strong>Simulated Demo Fixture Data:</strong> Backend connection is inactive, so Traffic &amp; Bandwidth visualizations display local demo fixtures rather than live production metrics.
        </HonestNote>
      ) : !relayAvailable ? (
        <HonestNote>
          <strong>Public Relay Traffic Unavailable:</strong>{' '}
          {traffic?.summary.notice ||
            'No live HTTP/TCP traffic measurements have been recorded for this organization yet because public relay data-plane deployment is planned for Phase 9.'}
        </HonestNote>
      ) : null}

      {/* Summary KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Panel className="p-5">
          <p className="text-xs text-slate-500 dark:text-slate-400">Requests in Window</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
            {relayAvailable ? formatCompactNumber(traffic?.summary.totalRequests || 0) : 'Unavailable'}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {relayAvailable
              ? `${formatCompactNumber(traffic?.summary.successfulRequests || 0)} succeeded · ${formatCompactNumber(traffic?.summary.failedRequests || 0)} failed`
              : 'Awaiting Phase 9 relay traffic rows'}
          </p>
        </Panel>

        <Panel className="p-5">
          <p className="text-xs text-slate-500 dark:text-slate-400">Bandwidth Transferred</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-cyan-700 dark:text-cyan-400">
            {relayAvailable ? `${(traffic?.summary.bandwidthGb || 0).toFixed(2)} GB` : 'Unavailable'}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {relayAvailable
              ? `In ${formatBytesCompact(traffic?.summary.bytesIn || 0)} · Out ${formatBytesCompact(traffic?.summary.bytesOut || 0)}`
              : 'No measured byte counters'}
          </p>
        </Panel>

        <Panel className="p-5">
          <p className="text-xs text-slate-500 dark:text-slate-400">Measured Error Rate</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-amber-600 dark:text-amber-400">
            {relayAvailable ? `${(traffic?.summary.errorRatePercent || 0).toFixed(2)}%` : 'Unavailable'}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {relayAvailable ? `Avg latency: ${traffic?.summary.averageLatencyMs || 0}ms` : 'Derived strictly from relay errors'}
          </p>
        </Panel>

        <Panel className="p-5">
          <p className="text-xs text-slate-500 dark:text-slate-400">Organization Usage Scope</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
            {traffic?.organizationUsage.configuredTunnels ?? tunnels.length} tunnels
          </p>
          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            Range: {traffic?.range.rangeKey || preset} · 100% Free
          </p>
        </Panel>
      </div>

      {/* Time-Series Charts */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            Requests Over Time
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Recorded total requests vs errors across selected time window
          </p>
          {loading ? (
            <LoadingRows rows={4} />
          ) : traffic && traffic.series.length > 0 ? (
            <TrafficAreaChart data={traffic.series} metric="requests" height={250} />
          ) : (
            <EmptyState
              icon={<Activity className="w-5 h-5" />}
              title="No recorded request measurements"
              description="Time-series charts populate once relay traffic measurements exist for the selected organization and date range."
            />
          )}
        </Panel>

        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            Bandwidth Over Time (Mbps)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Inbound vs outbound stream throughput calculated from recorded bytes
          </p>
          {loading ? (
            <LoadingRows rows={4} />
          ) : traffic && traffic.series.length > 0 ? (
            <TrafficAreaChart data={traffic.series} metric="bandwidth" height={250} />
          ) : (
            <EmptyState
              icon={<Server className="w-5 h-5" />}
              title="No recorded bandwidth measurements"
              description="Bandwidth series requires real byte telemetry reported by an active public relay."
            />
          )}
        </Panel>
      </div>

      {/* Distributions + GeoIP Honest Policy */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            HTTP Status Distribution
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            2xx, 3xx, 4xx, and 5xx class counts
          </p>
          {traffic && traffic.statusDistribution.length > 0 ? (
            <RequestDistributionChart
              data={traffic.statusDistribution}
              seriesLabel={isDemoSource ? 'Requests (Demo)' : 'Measured Requests'}
              height={210}
            />
          ) : (
            <EmptyState
              title="Status distribution unavailable"
              description="Recorded status class counts are empty for this window."
            />
          )}
        </Panel>

        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            Request Method Distribution
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            HTTP verb distribution when relay method counters exist
          </p>
          {traffic && traffic.methodDistribution.length > 0 ? (
            <MethodDistributionBarChart data={traffic.methodDistribution} height={210} />
          ) : (
            <EmptyState
              title="Method distribution unavailable"
              description="No HTTP method counters have been reported for this window."
            />
          )}
        </Panel>

        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            Geographic Distribution
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Source region distribution from trusted GeoIP enrichment
          </p>
          {traffic?.geoAnalytics.available && traffic.geoAnalytics.regions.length > 0 ? (
            <div className="space-y-2.5 text-xs">
              {traffic.geoAnalytics.regions.map((g) => (
                <div key={g.region} className="flex items-center justify-between py-1.5 border-b border-slate-200 dark:border-slate-800 last:border-0">
                  <span className="font-medium text-slate-800 dark:text-slate-200">{g.region}</span>
                  <span className="font-mono text-slate-600 dark:text-slate-400">
                    {formatCompactNumber(g.requests)}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState
              icon={<Globe className="w-5 h-5" />}
              title="Geographic analytics unavailable"
              description={
                traffic?.geoAnalytics.notice ||
                'Geographic country/region charts are intentionally hidden until trustworthy relay GeoIP data is available.'
              }
            />
          )}
        </Panel>
      </div>

      {/* Per-Tunnel Breakdown Table */}
      <Panel className="overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Per-Tunnel Usage &amp; State Breakdown
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Truthful control-plane tunnel states combined with recorded relay throughput when available
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            {traffic?.perTunnelUsage.length ?? tunnels.length} tunnel(s)
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 px-5">Tunnel</th>
                <th className="py-3 px-5">Hostname</th>
                <th className="py-3 px-5">Protocol</th>
                <th className="py-3 px-5">Observed State</th>
                <th className="py-3 px-5 text-right">Requests</th>
                <th className="py-3 px-5 text-right">Bandwidth</th>
                <th className="py-3 px-5 text-right">Error Rate</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono text-xs">
              {(traffic?.perTunnelUsage || []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 px-5 text-center font-sans text-slate-500 dark:text-slate-400">
                    No tunnels configured in this organization yet.
                  </td>
                </tr>
              ) : (
                traffic!.perTunnelUsage.map((t) => (
                  <tr key={t.tunnelId} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/40">
                    <td className="py-3 px-5 font-sans font-semibold text-slate-900 dark:text-slate-100">
                      {t.tunnelName}
                    </td>
                    <td className="py-3 px-5 text-slate-600 dark:text-slate-300">{t.hostname}</td>
                    <td className="py-3 px-5 text-cyan-700 dark:text-cyan-400">{t.protocol}</td>
                    <td className="py-3 px-5 font-sans">
                      <TunnelStatusLabel status={(t.observedState || 'Pending') as never} />
                    </td>
                    <td className="py-3 px-5 text-right tabular-nums text-slate-700 dark:text-slate-200">
                      {t.telemetryAvailable ? formatCompactNumber(t.requests) : 'Relay pending'}
                    </td>
                    <td className="py-3 px-5 text-right tabular-nums text-slate-700 dark:text-slate-200">
                      {t.telemetryAvailable ? `${t.bandwidthGb.toFixed(2)} GB` : '—'}
                    </td>
                    <td className="py-3 px-5 text-right tabular-nums text-amber-600 dark:text-amber-400">
                      {t.telemetryAvailable ? `${t.errorRatePercent.toFixed(2)}%` : '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
};

export const AnalyticsPage: React.FC = () => {
  const { apiStatus, activeOrg, connectors, tunnels } = useAppState();
  const [preset, setPreset] = useState<AnalyticsTimeRangePreset>('24h');
  const [customFrom, setCustomFrom] = useState(() =>
    new Date(Date.now() - 7 * 86_400_000).toISOString().slice(0, 10),
  );
  const [customTo, setCustomTo] = useState(() => new Date().toISOString().slice(0, 10));
  const [overview, setOverview] = useState<Phase8AnalyticsOverview | null>(null);
  const [connectorMon, setConnectorMon] = useState<ConnectorMonitoringData | null>(null);
  const [loading, setLoading] = useState(false);

  const rangeCheck = useMemo(
    () => resolveAnalyticsDateWindow(preset, customFrom, customTo),
    [preset, customFrom, customTo],
  );

  const loadAnalytics = useCallback(async () => {
    if (!rangeCheck.valid) return;
    setLoading(true);
    try {
      const useLive = Boolean(API_CONFIG.baseUrl) && apiStatus === 'connected';
      const params = {
        range: preset,
        from: preset === 'custom' ? customFrom : undefined,
        to: preset === 'custom' ? customTo : undefined,
      };
      const [ovRes, connRes] = await Promise.all([
        analyticsApi.getOverview(activeOrg.id, params, useLive),
        analyticsApi.getConnectors(activeOrg.id, params, useLive),
      ]);
      setOverview(ovRes.data);
      setConnectorMon(connRes.data);
    } finally {
      setLoading(false);
    }
  }, [activeOrg.id, apiStatus, preset, customFrom, customTo, rangeCheck.valid]);

  useEffect(() => {
    void loadAnalytics();
  }, [loadAnalytics]);

  const isDemoSource = overview?.relayTraffic?.dataSource === 'demo_fixture' || apiStatus !== 'connected';
  const relayAvailable = Boolean(overview?.relayTraffic?.available);

  const activeTunnels = overview?.activeTunnels ?? tunnels.filter((t) => t.enabled).length;
  const totalTunnels = overview?.totalTunnels ?? tunnels.length;
  const onlineConnectors = overview?.onlineConnectors ?? connectors.filter((c) => c.status === 'Online').length;
  const totalConnectors = overview?.totalConnectors ?? connectors.length;
  const connectorAvailability =
    overview?.connectorAvailability ??
    (totalConnectors > 0 ? Math.round((onlineConnectors / totalConnectors) * 10000) / 100 : 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Analytics Overview
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Control-plane state, connector availability, and recorded request/bandwidth trends for{' '}
            <span className="font-medium text-slate-800 dark:text-slate-200">{activeOrg.name}</span>.
          </p>
        </div>
        <TimeRangeToolbar
          preset={preset}
          onPresetChange={setPreset}
          customFrom={customFrom}
          customTo={customTo}
          onCustomFromChange={setCustomFrom}
          onCustomToChange={setCustomTo}
          rangeError={rangeCheck.error}
        />
      </div>

      {isDemoSource ? (
        <HonestNote>
          <strong>Simulated Demo Fixture Data:</strong> Not connected to a live Go backend. Metrics below reflect seeded demo fixtures.
        </HonestNote>
      ) : !relayAvailable ? (
        <HonestNote>
          <strong>Real Control-Plane Active · Public Relay Pending (Phase 9):</strong> Active tunnels, connector availability, and recent events come directly from PostgreSQL. Live request throughput &amp; bandwidth counters remain marked unavailable until the Phase 9 relay reports measurements.
        </HonestNote>
      ) : null}

      {/* 7 Analytics KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-3.5">
        <Panel className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Total Requests</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-slate-900 dark:text-white">
            {relayAvailable ? formatCompactNumber(overview?.relayTraffic.totalRequests || 0) : 'Unavailable'}
          </p>
        </Panel>
        <Panel className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Successful Requests</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
            {relayAvailable ? formatCompactNumber(overview?.relayTraffic.successfulRequests || 0) : 'Unavailable'}
          </p>
        </Panel>
        <Panel className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Failed Requests</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-rose-600 dark:text-rose-400">
            {relayAvailable ? formatCompactNumber(overview?.relayTraffic.failedRequests || 0) : 'Unavailable'}
          </p>
        </Panel>
        <Panel className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Bandwidth</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-cyan-700 dark:text-cyan-400">
            {relayAvailable ? `${(overview?.relayTraffic.bandwidthGb || 0).toFixed(2)} GB` : 'Unavailable'}
          </p>
        </Panel>
        <Panel className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Active Tunnels</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-slate-900 dark:text-white">
            {activeTunnels} / {totalTunnels}
          </p>
        </Panel>
        <Panel className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Connector Avail.</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-orange-600 dark:text-orange-400">
            {connectorAvailability.toFixed(1)}%
          </p>
        </Panel>
        <Panel className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Error Rate</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-amber-600 dark:text-amber-400">
            {relayAvailable ? `${(overview?.relayTraffic.errorRatePercent || 0).toFixed(2)}%` : 'Unavailable'}
          </p>
        </Panel>
      </div>

      {/* Request & Traffic Trends */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            Request Trends ({overview?.range.rangeKey || preset})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Aggregated request volume and failed responses
          </p>
          {loading ? (
            <LoadingRows rows={4} />
          ) : overview && overview.requestTrends.length > 0 ? (
            <TrafficAreaChart data={overview.requestTrends} metric="requests" height={255} />
          ) : (
            <EmptyState
              title="Request trend data unavailable"
              description="No recorded request measurements exist for this organization in the selected window."
            />
          )}
        </Panel>

        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            Traffic Trends (Mbps · {overview?.range.rangeKey || preset})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Inbound and outbound throughput from recorded relay buckets
          </p>
          {loading ? (
            <LoadingRows rows={4} />
          ) : overview && overview.trafficTrends.length > 0 ? (
            <TrafficAreaChart data={overview.trafficTrends} metric="bandwidth" height={255} />
          ) : (
            <EmptyState
              title="Bandwidth trend data unavailable"
              description="Bandwidth throughput charts require Phase 9 relay data-plane traffic reporting."
            />
          )}
        </Panel>
      </div>

      {/* Connector Availability Summary + Recent Control-Plane Events */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <Panel className="p-5">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white mb-1">
            Connector Fleet Health
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            90-second heartbeat freshness policy ({onlineConnectors}/{totalConnectors} Online)
          </p>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between py-2 border-b border-slate-200 dark:border-slate-800">
              <span className="text-slate-600 dark:text-slate-400">Online Connectors</span>
              <span className="font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                {connectorMon?.onlineConnectors ?? onlineConnectors}
              </span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-200 dark:border-slate-800">
              <span className="text-slate-600 dark:text-slate-400">Offline Transitions</span>
              <span className="font-mono font-semibold text-rose-600 dark:text-rose-400">
                {connectorMon?.offlineTransitions ?? 0}
              </span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-200 dark:border-slate-800">
              <span className="text-slate-600 dark:text-slate-400">Reconnection Events</span>
              <span className="font-mono font-semibold text-cyan-600 dark:text-cyan-400">
                {connectorMon?.reconnectionEvents ?? 0}
              </span>
            </div>
            <div className="flex justify-between py-2">
              <span className="text-slate-600 dark:text-slate-400">Control-Plane Events</span>
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {overview?.controlPlaneEventsCount ?? 0}
              </span>
            </div>
          </div>
          <p className="mt-3 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
            {connectorMon?.resourceStatsNotice ||
              'Host CPU, memory, and interface byte counters remain omitted until connector host telemetry is enabled.'}
          </p>
        </Panel>

        <Panel className="xl:col-span-2 p-5">
          <div className="flex items-center justify-between gap-2 mb-4">
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Recent Control-Plane Events
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Latest redacted audit &amp; lifecycle events recorded in {activeOrg.name}
              </p>
            </div>
          </div>
          {!overview || overview.recentEvents.length === 0 ? (
            <EmptyState
              icon={<FileText className="w-5 h-5" />}
              title="No recent events in this window"
              description="Authentication, tunnel, connector, DNS, and security actions will appear here as they happen."
            />
          ) : (
            <div className="space-y-2 font-mono text-xs max-h-80 overflow-y-auto pr-1">
              {overview.recentEvents.map((ev) => (
                <div
                  key={ev.id}
                  className="p-3 rounded-lg bg-slate-50 dark:bg-[#0D1424] border border-slate-200 dark:border-slate-800/80 flex flex-col sm:flex-row sm:items-center gap-2"
                >
                  <span className="text-slate-500 shrink-0 tabular-nums">
                    {ev.timestamp.replace('T', ' ').slice(0, 19)}
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-[10px] uppercase text-slate-700 dark:text-slate-300 shrink-0">
                    {inferLogCategory(ev)}
                  </span>
                  <span
                    className={`font-semibold w-12 shrink-0 ${
                      ev.level === 'ERROR'
                        ? 'text-rose-500'
                        : ev.level === 'WARN'
                          ? 'text-amber-500'
                          : 'text-cyan-600 dark:text-cyan-400'
                    }`}
                  >
                    {ev.level}
                  </span>
                  <span className="text-slate-700 dark:text-slate-200 flex-1">{ev.message}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
};

export const LogsPage: React.FC = () => {
  const { apiStatus, wsStatus, activeOrg, tunnels, connectors, addToast } = useAppState();
  const [query, setQuery] = useState('');
  const [level, setLevel] = useState<LogLevel | 'ALL'>('ALL');
  const [category, setCategory] = useState<'all' | LogCategory>('all');
  const [tunnelId, setTunnelId] = useState('');
  const [connectorId, setConnectorId] = useState('');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [totalPages, setTotalPages] = useState(1);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(false);

  const [selectedLog, setSelectedLog] = useState<LogEntry | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const useLive = Boolean(API_CONFIG.baseUrl) && apiStatus === 'connected';
      const res = await logsApi.list(
        activeOrg.id,
        {
          level,
          category,
          tunnelId: tunnelId || undefined,
          connectorId: connectorId || undefined,
          search: query.trim() || undefined,
          from: fromDate || undefined,
          to: toDate || undefined,
          page,
          pageSize,
        },
        useLive,
      );
      setEntries(res.data);
      setTotalPages(res.pagination?.totalPages || 1);
      setTotalCount(res.pagination?.total ?? res.data.length);
    } catch (err) {
      addToast({
        title: 'Unable to load logs',
        description: err instanceof Error ? err.message : 'Query failed.',
        variant: 'error',
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg.id, apiStatus, level, category, tunnelId, connectorId, query, fromDate, toDate, page, addToast]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const handleInspectLog = async (entry: LogEntry) => {
    const sanitized = sanitizeLogEntryForDisplay(entry);
    setSelectedLog(sanitized);
    if (Boolean(API_CONFIG.baseUrl) && apiStatus === 'connected') {
      setLoadingDetail(true);
      try {
        const res = await logsApi.getById(activeOrg.id, entry.id, true);
        setSelectedLog(res.data);
      } catch {
        // Keep the sanitized row summary on transient error
      } finally {
        setLoadingDetail(false);
      }
    }
  };

  const handleExportCsv = () => {
    if (entries.length === 0) return;
    const csv = buildLogsCsv(entries);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mcqueenlink-logs-${activeOrg.slug || activeOrg.id}-p${page}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    addToast({
      title: 'CSV exported safely',
      description: `${entries.length} sanitized log row(s) downloaded.`,
      variant: 'success',
    });
  };

  const resetFilters = () => {
    setQuery('');
    setLevel('ALL');
    setCategory('all');
    setTunnelId('');
    setConnectorId('');
    setFromDate('');
    setToDate('');
    setPage(1);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Logs Explorer
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {apiStatus === 'connected'
              ? `Organization-scoped structured audit & runtime stream for ${activeOrg.name} (WS ${wsStatus}).`
              : `Simulated structured log fixtures for ${activeOrg.name} (Secrets automatically redacted).`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void loadLogs()}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={handleExportCsv}
            disabled={entries.length === 0}
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </Button>
        </div>
      </div>

      {/* Filters Toolbar */}
      <Panel className="p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search correlation ID, component, action, actor email, or message..."
              aria-label="Search structured logs"
              className="w-full pl-9 pr-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(['ALL', 'INFO', 'WARN', 'ERROR', 'DEBUG'] as const).map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => {
                  setLevel(lvl);
                  setPage(1);
                }}
                className={`px-3 py-1.5 text-xs font-mono font-medium rounded-lg cursor-pointer ${
                  level === lvl
                    ? 'bg-orange-500 text-slate-950 font-semibold'
                    : 'bg-slate-100 dark:bg-[#141E33] text-slate-600 dark:text-slate-300'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs">
          <select
            value={category}
            onChange={(e) => {
              setCategory(e.target.value as 'all' | LogCategory);
              setPage(1);
            }}
            aria-label="Filter by log category"
            className="px-2.5 py-2 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-800 dark:text-slate-100"
          >
            {LOG_CATEGORY_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <select
            value={tunnelId}
            onChange={(e) => {
              setTunnelId(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by tunnel"
            className="px-2.5 py-2 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-800 dark:text-slate-100"
          >
            <option value="">All Tunnels</option>
            {tunnels.map((t) => (
              <option key={t.id} value={t.id}>
                Tunnel: {t.name}
              </option>
            ))}
          </select>

          <select
            value={connectorId}
            onChange={(e) => {
              setConnectorId(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by connector"
            className="px-2.5 py-2 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-800 dark:text-slate-100"
          >
            <option value="">All Connectors</option>
            {connectors.map((c) => (
              <option key={c.id} value={c.id}>
                Connector: {c.name}
              </option>
            ))}
          </select>

          <input
            type="date"
            value={fromDate}
            onChange={(e) => {
              setFromDate(e.target.value);
              setPage(1);
            }}
            aria-label="Logs from date"
            className="px-2.5 py-2 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-800 dark:text-slate-100"
          />

          <div className="flex items-center gap-2">
            <input
              type="date"
              value={toDate}
              onChange={(e) => {
                setToDate(e.target.value);
                setPage(1);
              }}
              aria-label="Logs to date"
              className="flex-1 min-w-0 px-2.5 py-2 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-800 dark:text-slate-100"
            />
            <button
              type="button"
              onClick={resetFilters}
              title="Reset log filters"
              className="px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
            >
              <Filter className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </Panel>

      {/* Log Stream Table */}
      <Panel className="overflow-hidden">
        {loading ? (
          <LoadingRows rows={6} />
        ) : entries.length === 0 ? (
          <EmptyState
            title="No log entries match your active filters"
            description="Adjust the category, severity, date range, or search terms to inspect recorded events."
            action={
              <Button variant="secondary" size="sm" onClick={resetFilters}>
                Reset Filters
              </Button>
            }
          />
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800 font-mono text-xs">
            {entries.map((raw) => {
              const entry = sanitizeLogEntryForDisplay(raw);
              return (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => void handleInspectLog(entry)}
                  className="w-full text-left p-3.5 hover:bg-slate-50 dark:hover:bg-[#111A2E] flex flex-col lg:flex-row lg:items-center gap-2.5 transition-colors cursor-pointer"
                >
                  <span className="text-slate-500 dark:text-slate-400 shrink-0 tabular-nums w-40">
                    {entry.timestamp.replace('T', ' ').slice(0, 19)}
                  </span>
                  <span
                    className={`font-semibold w-14 shrink-0 ${
                      entry.level === 'ERROR'
                        ? 'text-rose-600 dark:text-rose-400'
                        : entry.level === 'WARN'
                          ? 'text-amber-600 dark:text-amber-400'
                          : entry.level === 'DEBUG'
                            ? 'text-slate-500 dark:text-slate-400'
                            : 'text-cyan-700 dark:text-cyan-400'
                    }`}
                  >
                    {entry.level}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] uppercase text-slate-700 dark:text-slate-300 w-28 shrink-0 text-center">
                    {inferLogCategory(entry)}
                  </span>
                  <span className="text-orange-600 dark:text-orange-400 w-32 shrink-0 truncate">
                    {entry.component}
                  </span>
                  <span className="text-slate-500 dark:text-slate-400 w-28 shrink-0 truncate">
                    {entry.correlationId}
                  </span>
                  <span className="text-slate-800 dark:text-slate-200 flex-1 line-clamp-2">
                    {entry.message}
                  </span>
                </button>
              );
            })}
          </div>
        )}

        {/* Pagination Footer */}
        <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
          <span>
            Showing {entries.length} of {totalCount} log event(s) · Page {page} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>Prev</span>
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              <span>Next</span>
              <ChevronRight className="w-3.5 h-3.5" />
            </Button>
          </div>
        </div>
      </Panel>

      {/* Log Detail Drawer */}
      {selectedLog && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-label="Log entry details"
        >
          <div className="w-full max-w-xl h-full bg-white dark:bg-[#0D1424] border-l border-slate-200 dark:border-slate-800 shadow-2xl p-6 overflow-y-auto flex flex-col gap-5">
            <div className="flex items-start justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <p className="text-[11px] font-mono uppercase text-orange-600 dark:text-amber-400">
                  Log Entry Inspection {loadingDetail ? '· Loading...' : ''}
                </p>
                <h2 className="mt-1 font-mono text-sm font-bold text-slate-900 dark:text-white break-all">
                  {selectedLog.id}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setSelectedLog(null)}
                aria-label="Close log details drawer"
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131D33] border border-slate-200 dark:border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400">Severity</span>
                <p className="mt-1 font-mono font-bold text-slate-900 dark:text-white">
                  {selectedLog.level}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131D33] border border-slate-200 dark:border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400">Category</span>
                <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                  {inferLogCategory(selectedLog)}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131D33] border border-slate-200 dark:border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400">Component</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-white">{selectedLog.component}</p>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131D33] border border-slate-200 dark:border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400">Correlation ID</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-white">{selectedLog.correlationId}</p>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131D33] border border-slate-200 dark:border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400">Actor / Source IP</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-white break-all">
                  {selectedLog.actorEmail || 'System'}
                  {selectedLog.sourceIp ? ` (${selectedLog.sourceIp})` : ''}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131D33] border border-slate-200 dark:border-slate-800">
                <span className="text-[10px] font-mono uppercase text-slate-400">Timestamp</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-white">
                  {selectedLog.timestamp}
                </p>
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
                Sanitized Message
              </h3>
              <div className="p-3.5 rounded-lg bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed break-words border border-slate-800">
                {selectedLog.message}
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
                Redacted Structured Metadata
              </h3>
              <pre className="p-3.5 rounded-lg bg-slate-950 text-cyan-300 font-mono text-xs overflow-x-auto border border-slate-800">
                {JSON.stringify(
                  selectedLog.metadata || {
                    organizationId: selectedLog.organizationId,
                    tunnelId: selectedLog.tunnelId || null,
                    connectorId: selectedLog.connectorId || null,
                    action: selectedLog.action || null,
                  },
                  null,
                  2,
                )}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
