import React from 'react';
import {
  Activity,
  Cable,
  Cpu,
  Globe,
  KeyRound,
  Lock,
  Network,
  Shield,
  Users,
} from 'lucide-react';
import { useRouter } from '../../contexts/RouterContext';
import { Button, Panel } from '../../components/ui/Primitives';

const FEATURE_GROUPS = [
  {
    icon: Cable,
    title: 'Named Tunnels & Origin Routing',
    phase: 'Control API Live (Phase 2) · QUIC Engine (Phase 7)',
    description:
      'Generate unique tunnel IDs, bind connector agents, map hostnames and path prefixes to local origins, and toggle tunnels on or off with PostgreSQL persistence.',
    specs: ['Free unlimited workspace tunnels under fair use', 'Explicit local origin allowlist', 'HTTP/HTTPS + future TCP forwarding'],
  },
  {
    icon: Cpu,
    title: 'Cross-Platform Connector Agents',
    phase: 'Specs Ready · Go Binaries (Phase 7)',
    description:
      'Lightweight outbound-only Go connector agents designed for Debian Linux servers (amd64/arm64) and Windows developer workstations.',
    specs: ['QUIC over TLS 1.3 transport', 'Revocable per-agent credentials', 'Exponential backoff with jitter'],
  },
  {
    icon: Lock,
    title: 'Argon2id Accounts & Rotating Sessions',
    phase: 'Live Go Auth API (Phase 2)',
    description:
      'Self-service free registration with Argon2id password hashing, email verification, password reset, in-memory JWT access tokens, and HttpOnly rotating refresh cookies.',
    specs: ['Refresh token replay family revocation', 'CSRF origin & header protection', 'Per-IP sliding-window rate limits'],
  },
  {
    icon: Users,
    title: 'Multi-Tenant Organizations & RBAC',
    phase: 'Server-Enforced (Phase 2)',
    description:
      'Every new account automatically receives a personal Free Public Platform workspace with Organization Admin permissions and strict PostgreSQL tenant isolation.',
    specs: ['Never trusts client-supplied org IDs or roles', 'Organization Admin, Developer & Viewer RBAC', 'Tamper-evident audit events'],
  },
  {
    icon: Globe,
    title: 'Domain Verification & DNS Management',
    phase: 'Console Ready · Provider API (Phase 6)',
    description:
      'Verify custom domain ownership via TXT records, track automated TLS certificate issuance, and stage DNS records with strict confirmation guarantees.',
    specs: ['Zero false DNS claims before API confirmation', 'Hostname-to-tunnel binding', 'Certificate expiry tracking'],
  },
  {
    icon: Shield,
    title: 'Security & Access Control Policies',
    phase: 'Console Ready · Ingress Enforcement (Phase 8)',
    description:
      'Configure route access rules, IP allowlists and blocklists, per-path rate limits, TLS policies, and structured audit trails for your workspaces.',
    specs: ['No premature active protection claims', 'Zero open inbound ports required', 'Structured security event feed'],
  },
  {
    icon: Activity,
    title: 'Traffic Analytics, Metrics & Logs',
    phase: 'REST/WS Live (Phase 2) · Telemetry (Phase 8)',
    description:
      'Inspect throughput, status-code distributions, connector latency, and structured logs tagged with correlation IDs (never logging secrets).',
    specs: ['Recharts interactive time windows', 'Authenticated WebSocket live feed', 'Searchable error monitoring'],
  },
  {
    icon: KeyRound,
    title: 'Scoped API Tokens & OpenAPI 3.1',
    phase: 'Go REST API Ready (Phase 2)',
    description:
      'Authenticate automation scripts with least-privilege SHA-256 hashed API tokens alongside OpenAPI 3.1 documentation and typed TypeScript clients.',
    specs: ['One-time secret reveal on creation', 'Strict OpenAPI 3.1 contract', 'Centralized client error handling'],
  },
  {
    icon: Network,
    title: 'Self-Hosted Debian + Public Relay Mesh',
    phase: 'Debian Compose Ready · Relay Mesh (Phase 9)',
    description:
      'Run the full stack on your own Debian Linux server or connect through public relay nodes to traverse ISP CGNAT without changing the tunnel protocol.',
    specs: ['Health-based relay selection', 'Graceful draining & failover', 'Docker Compose + systemd deployment'],
  },
];

export const FeaturesPage: React.FC = () => {
  const { navigate } = useRouter();

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-14 lg:py-20 space-y-12">
      <div className="max-w-3xl">
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
          Platform Capabilities · 100% Free Public Cloud Tunnel Platform
        </p>
        <h1 className="mt-3 font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Complete tunnel lifecycle, free and transparent
        </h1>
        <p className="mt-4 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          Every customer capability in MCQUEENLINK TUNNEL is available free under our Fair Use
          Policy—with clear status indicators separating live Phase 2 Go APIs from upcoming
          connector and ingress milestones.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {FEATURE_GROUPS.map((feat) => {
          const Icon = feat.icon;
          return (
            <Panel key={feat.title} className="p-6 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <Icon className="w-5 h-5 text-orange-500" aria-hidden="true" />
                  <span className="text-[11px] font-mono text-cyan-700 dark:text-cyan-400 text-right">
                    {feat.phase}
                  </span>
                </div>
                <h2 className="mt-4 font-display text-lg font-bold text-slate-900 dark:text-white">
                  {feat.title}
                </h2>
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  {feat.description}
                </p>
              </div>
              <ul className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-1.5 text-xs text-slate-500 dark:text-slate-400">
                {feat.specs.map((s) => (
                  <li key={s}>· {s}</li>
                ))}
              </ul>
            </Panel>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-4 pt-6 border-t border-slate-200 dark:border-slate-800">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Create a free account or inspect the engineering documentation and OpenAPI contract.
        </p>
        <div className="flex flex-wrap gap-3">
          <Button onClick={() => navigate('/register')}>Get Started Free</Button>
          <Button variant="secondary" onClick={() => navigate('/how-it-works')}>
            How It Works
          </Button>
          <Button variant="secondary" onClick={() => navigate('/docs')}>
            Read Technical Docs
          </Button>
        </div>
      </div>
    </div>
  );
};
