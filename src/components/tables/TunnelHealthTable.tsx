import React from 'react';
import { ExternalLink, Play, RotateCw, Square, Trash2 } from 'lucide-react';
import type { Tunnel } from '../../types';
import {
  getTunnelDesiredState,
  getTunnelObservedState,
  getTunnelServiceDisplay,
} from '../../utils/tunnelState';
import { DesiredStateLabel, ObservedStateLabel } from '../ui/Primitives';

interface TunnelHealthTableProps {
  tunnels: Tunnel[];
  onInspect: (id: string) => void;
  onToggle?: (id: string) => void;
  onRestart?: (id: string) => void;
  onDelete?: (id: string) => void;
  canWrite?: boolean;
  canDelete?: boolean;
  compact?: boolean;
}

function formatShortDate(raw?: string): string {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw.slice(0, 10);
  return d.toISOString().slice(0, 10);
}

export const TunnelHealthTable: React.FC<TunnelHealthTableProps> = ({
  tunnels,
  onInspect,
  onToggle,
  onRestart,
  onDelete,
  canWrite = false,
  canDelete = false,
  compact = false,
}) => {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left border-collapse">
        <thead>
          <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <th className="py-3 px-4">Tunnel</th>
            <th className="py-3 px-4">Hostname</th>
            <th className="py-3 px-4">Local Service</th>
            <th className="py-3 px-4">Protocol</th>
            <th className="py-3 px-4">Connector</th>
            <th className="py-3 px-4">Desired</th>
            <th className="py-3 px-4">Observed State</th>
            {!compact && <th className="py-3 px-4">Last Connection</th>}
            {!compact && <th className="py-3 px-4">Created</th>}
            <th className="py-3 px-4 text-right">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200/80 dark:divide-slate-800/80 text-sm">
          {tunnels.map((tunnel) => {
            const desired = getTunnelDesiredState(tunnel);
            const observed = getTunnelObservedState(tunnel);
            const serviceDisplay = getTunnelServiceDisplay(tunnel);
            const hasConnector = Boolean(tunnel.connectorId);

            return (
              <tr
                key={tunnel.id}
                className="hover:bg-slate-50/90 dark:hover:bg-[#131F36]/70 transition-colors"
              >
                <td className="py-3.5 px-4 align-top">
                  <button
                    type="button"
                    onClick={() => onInspect(tunnel.id)}
                    className="text-left group cursor-pointer"
                  >
                    <p className="font-semibold text-slate-900 dark:text-slate-100 group-hover:text-orange-600 dark:group-hover:text-amber-400 transition-colors">
                      {tunnel.name}
                    </p>
                    <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      {tunnel.id}
                    </p>
                  </button>
                </td>
                <td className="py-3.5 px-4 align-top">
                  <p className="font-mono text-xs text-slate-800 dark:text-slate-200">
                    {tunnel.hostname}
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    {tunnel.dnsReadinessStatus || 'Pending DNS'}
                  </p>
                </td>
                <td className="py-3.5 px-4 align-top">
                  <span className="font-mono text-xs text-slate-700 dark:text-slate-300">
                    {serviceDisplay}
                  </span>
                </td>
                <td className="py-3.5 px-4 align-top">
                  <span className="font-mono text-xs font-medium text-slate-700 dark:text-slate-300">
                    {tunnel.protocol}
                  </span>
                </td>
                <td className="py-3.5 px-4 align-top">
                  <span
                    className={`font-mono text-xs ${
                      hasConnector
                        ? 'text-slate-700 dark:text-slate-300'
                        : 'text-amber-700 dark:text-amber-400'
                    }`}
                  >
                    {hasConnector ? tunnel.connectorName : 'Unassigned'}
                  </span>
                </td>
                <td className="py-3.5 px-4 align-top">
                  <DesiredStateLabel state={desired} />
                </td>
                <td className="py-3.5 px-4 align-top">
                  <ObservedStateLabel state={observed} />
                </td>
                {!compact && (
                  <td className="py-3.5 px-4 align-top font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {tunnel.lastConnectedAt
                      ? formatShortDate(tunnel.lastConnectedAt)
                      : tunnel.lastHeartbeat || 'Never connected'}
                  </td>
                )}
                {!compact && (
                  <td className="py-3.5 px-4 align-top font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {formatShortDate(tunnel.createdAt)}
                  </td>
                )}
                <td className="py-3.5 px-4 align-top">
                  <div className="flex items-center justify-end gap-1">
                    <button
                      type="button"
                      onClick={() => onInspect(tunnel.id)}
                      className="p-2 rounded-lg text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      aria-label={`Inspect ${tunnel.name}`}
                      title="Inspect tunnel details"
                    >
                      <ExternalLink className="w-4 h-4" />
                    </button>
                    {onToggle && (
                      <button
                        type="button"
                        disabled={!canWrite}
                        onClick={() => onToggle(tunnel.id)}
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
                    )}
                    {onRestart && (
                      <button
                        type="button"
                        disabled={!canWrite}
                        onClick={() => onRestart(tunnel.id)}
                        className="p-2 rounded-lg text-slate-500 hover:text-cyan-600 dark:hover:text-cyan-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                        aria-label={`Restart ${tunnel.name}`}
                        title="Request Restart"
                      >
                        <RotateCw className="w-3.5 h-3.5" />
                      </button>
                    )}
                    {onDelete && (
                      <button
                        type="button"
                        disabled={!canDelete}
                        onClick={() => onDelete(tunnel.id)}
                        className="p-2 rounded-lg text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                        aria-label={`Delete ${tunnel.name}`}
                        title={canDelete ? 'Delete tunnel' : 'Only Organization Admins can delete tunnels'}
                      >
                        <Trash2 className="w-4 h-4" />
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
  );
};
