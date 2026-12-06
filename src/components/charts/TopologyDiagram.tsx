import React, { useState } from 'react';
import { ArrowLeft, ArrowRight, Globe, Laptop, Lock, Server, ShieldCheck } from 'lucide-react';

type TopologyMode = 'public-relay' | 'self-hosted';

interface TopologyNode {
  id: string;
  step: string;
  label: string;
  sub: string;
  phase: string;
  description: string;
  constraint: string;
  icon: React.FC<{ className?: string }>;
}

const PUBLIC_RELAY_NODES: TopologyNode[] = [
  {
    id: 'users',
    step: '01',
    label: 'Internet Users',
    sub: 'myapp.example.com',
    phase: 'Public HTTPS',
    description:
      'Browsers, mobile apps, or webhook providers connect to your public tunnel hostname over standard HTTPS with TLS 1.3.',
    constraint:
      'No VPN client or custom browser configuration required for visitors accessing your public endpoint.',
    icon: Globe,
  },
  {
    id: 'relay',
    step: '02',
    label: 'MCQUEENLINK Relay',
    sub: 'TLS 1.3 · Edge Router',
    phase: 'Phase 8 Public Ingress',
    description:
      'Terminates public TLS 1.3, enforces fair-use rate limits and access policies, and routes traffic to the authenticated tunnel session.',
    constraint:
      'Enables public reachability even when your local machine sits behind residential NAT, campus Wi-Fi, or ISP CGNAT.',
    icon: ShieldCheck,
  },
  {
    id: 'quic',
    step: '03',
    label: 'Outbound Tunnel',
    sub: 'QUIC / TLS 1.3',
    phase: 'Phase 7 Engine',
    description:
      'Your connector initiates an outbound encrypted QUIC connection with mutual peer verification, heartbeats, and jittered reconnect.',
    constraint:
      'Zero inbound firewall ports or router port-forwarding rules are opened on your computer or home network.',
    icon: Lock,
  },
  {
    id: 'connector',
    step: '04',
    label: 'Win / Linux Connector',
    sub: 'Go Agent Binary',
    phase: 'Phase 7 Binary',
    description:
      'Lightweight compiled Go connector for Windows and Linux authenticating via revocable credentials and multiplexing request streams.',
    constraint:
      'Forwards traffic strictly to local origin addresses you explicitly configure—never exposes SSH or databases by default.',
    icon: Laptop,
  },
  {
    id: 'origin',
    step: '05',
    label: 'Local Application',
    sub: 'localhost:3000',
    phase: 'Your Machine / LAN',
    description:
      'Your local web app, API server, student project, or internal dashboard stays bound privately on localhost or your LAN.',
    constraint:
      'Tenant-isolated routing ensures every organization can forward traffic only to its authorized tunnels.',
    icon: Server,
  },
];

const SELF_HOSTED_NODES: TopologyNode[] = [
  {
    id: 'users',
    step: '01',
    label: 'Owned Domain DNS',
    sub: 'A / AAAA / CNAME',
    phase: 'Phase 8 DNS Routing',
    description:
      'Resolves your owned custom domain toward your publicly reachable Debian Linux server or external relay node.',
    constraint:
      'Direct self-hosted public ingress requires a reachable public IPv4 with port forwarding or public IPv6; use a relay behind CGNAT.',
    icon: Globe,
  },
  {
    id: 'relay',
    step: '02',
    label: 'Debian Ingress Proxy',
    sub: 'Go · Caddy / Nginx',
    phase: 'Phases 5 & 8',
    description:
      'Terminates TLS certificates on your Debian host and bridges incoming HTTPS requests into the MCQUEENLINK control plane.',
    constraint:
      'PostgreSQL, Redis, and admin services remain bound to localhost/private interfaces and are never exposed publicly.',
    icon: ShieldCheck,
  },
  PUBLIC_RELAY_NODES[2],
  PUBLIC_RELAY_NODES[3],
  PUBLIC_RELAY_NODES[4],
];

export const TopologyDiagram: React.FC = () => {
  const [mode, setMode] = useState<TopologyMode>('public-relay');
  const [selectedId, setSelectedId] = useState<string>('quic');

  const nodes = mode === 'public-relay' ? PUBLIC_RELAY_NODES : SELF_HOSTED_NODES;
  const active = nodes.find((n) => n.id === selectedId) || nodes[2];

  return (
    <div className="rounded-xl surface-glass-card border border-slate-200/90 dark:border-slate-700/70 p-5 sm:p-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800/90">
        <div>
          <h3 className="font-display text-sm sm:text-base font-bold text-slate-900 dark:text-white">
            Cloud Tunnel Architecture Flow
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
            Select any stage to inspect encryption boundaries, routing flow, and network requirements.
          </p>
        </div>

        <div className="inline-flex rounded-lg p-1 bg-slate-100 dark:bg-[#0A101D] border border-slate-200 dark:border-slate-800 self-start md:self-auto">
          <button
            type="button"
            onClick={() => setMode('public-relay')}
            aria-pressed={mode === 'public-relay'}
            className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${
              mode === 'public-relay'
                ? 'bg-orange-500 text-slate-950'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            Public Relay (CGNAT)
          </button>
          <button
            type="button"
            onClick={() => setMode('self-hosted')}
            aria-pressed={mode === 'self-hosted'}
            className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${
              mode === 'self-hosted'
                ? 'bg-orange-500 text-slate-950'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            Direct Debian Host
          </button>
        </div>
      </div>

      {/* 5-Stage Visual Topology */}
      <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1fr_auto_1fr_auto_1fr_auto_1fr_auto_1fr] gap-3 items-stretch">
        {nodes.map((node, index) => {
          const Icon = node.icon;
          const isSelected = node.id === active.id;
          const isOutboundArrow = index === 1 || index === 2;

          return (
            <React.Fragment key={node.id}>
              <button
                type="button"
                onClick={() => setSelectedId(node.id)}
                aria-pressed={isSelected}
                className={`group flex flex-col items-start text-left p-3.5 rounded-lg border transition-colors duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-500 ${
                  isSelected
                    ? 'bg-orange-500/10 dark:bg-orange-500/[0.13] border-orange-500/75 text-slate-900 dark:text-white'
                    : 'bg-slate-50/90 dark:bg-[#131E35]/75 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-200 hover:border-cyan-500/50'
                }`}
              >
                <div className="flex items-center justify-between w-full mb-2.5">
                  <Icon
                    className={`w-4 h-4 ${
                      isSelected
                        ? 'text-orange-600 dark:text-amber-400'
                        : 'text-cyan-600 dark:text-cyan-400'
                    }`}
                    aria-hidden="true"
                  />
                  <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {node.step}
                  </span>
                </div>
                <span className="text-xs font-semibold leading-snug">{node.label}</span>
                <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1 break-words">
                  {node.sub}
                </span>
              </button>

              {index < nodes.length - 1 && (
                <div
                  aria-hidden="true"
                  className="hidden lg:flex flex-col items-center justify-center text-slate-400 dark:text-slate-500 px-0.5"
                >
                  {isOutboundArrow ? (
                    <ArrowLeft className="w-4 h-4 text-cyan-500" />
                  ) : (
                    <ArrowRight className="w-4 h-4 text-orange-500/80" />
                  )}
                </div>
              )}
            </React.Fragment>
          );
        })}
      </div>

      {/* Selected Layer Inspector */}
      <div className="mt-5 pt-5 border-t border-slate-200 dark:border-slate-800/90 grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="md:col-span-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span className="font-semibold text-orange-600 dark:text-amber-400">{active.label}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-cyan-700 dark:text-cyan-400">{active.phase}</span>
          </div>
          <p className="mt-1.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
            {active.description}
          </p>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0A101D]/90 border border-slate-200 dark:border-slate-800">
          <p className="text-xs font-semibold text-slate-800 dark:text-slate-200">
            Security &amp; Network Boundary
          </p>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {active.constraint}
          </p>
        </div>
      </div>
    </div>
  );
};
