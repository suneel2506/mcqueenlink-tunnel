import React, { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Cpu,
  Download,
  FileCode2,
  Globe,
  KeyRound,
  Lock,
  Monitor,
  Network,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
  Users,
  Workflow,
} from 'lucide-react';
import { useRouter } from '../../contexts/RouterContext';
import { Button, Panel } from '../../components/ui/Primitives';
import { TopologyDiagram } from '../../components/charts/TopologyDiagram';
import { PHASE10_RELEASE_BINARIES } from '../../utils/networkingEngine';

// ============================================================================
// /how-it-works — Standalone Architecture & Outbound Tunnel Walkthrough
// ============================================================================
const HANDSHAKE_STEPS = [
  {
    step: '01',
    title: 'Register a Free Account & Personal Workspace',
    detail:
      'Create an account with Argon2id password protection and email verification. MCQUEENLINK automatically provisions an isolated Free Public Platform workspace with Organization Admin permissions.',
    meta: 'POST /api/v1/auth/register · Phase 2 Live',
  },
  {
    step: '02',
    title: 'Define Named Tunnels & Target Origins',
    detail:
      'Bind a friendly hostname and path prefix (for example app.example.org -> http://127.0.0.1:3000) inside the control plane. Origins are explicitly allowlisted so no unconfigured local port is ever reachable.',
    meta: 'POST /api/v1/tunnels · Phase 2 Live',
  },
  {
    step: '03',
    title: 'Run the Outbound Connector Agent (mcqueenlink-agent)',
    detail:
      'Run the Go connector agent on Linux or Windows. The agent initiates an outbound-only TLS 1.3 connection to mcqueenlink-relay with replay-resistant HMAC-SHA256 challenge-response authentication—requiring zero inbound router port forwards.',
    meta: 'mql-tunnel/v1 over TLS 1.3 · Phase 10 Hardened',
  },
  {
    step: '04',
    title: 'Serve Public HTTP & WebSocket Traffic Behind NAT or CGNAT',
    detail:
      'Public HTTP/HTTPS and WebSocket visitors connect to mcqueenlink-relay. Phase 7 access policies, IP rules, and rate limits are enforced on the relay before requests are forwarded over the authenticated connector session to your local service.',
    meta: 'Public Relay & Reverse Proxy · Phase 10 Hardened',
  },
];

export const HowItWorksPage: React.FC = () => {
  const { navigate } = useRouter();

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 lg:py-16 space-y-12">
      <div className="max-w-3xl">
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
          Architecture Walkthrough · Outbound-Only Tunneling
        </p>
        <h1 className="mt-2 font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          How MCQUEENLINK TUNNEL connects private services safely
        </h1>
        <p className="mt-3 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          Traditional port forwarding exposes your home or office IP address directly to internet
          scanners and fails completely behind carrier-grade NAT (CGNAT). MCQUEENLINK reverses the
          connection direction: your local machine dials out over an authenticated, encrypted
          transport.
        </p>
      </div>

      <TopologyDiagram />

      <section className="space-y-4">
        <div className="flex items-center gap-2">
          <Workflow className="w-5 h-5 text-orange-500" aria-hidden="true" />
          <h2 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
            End-to-End Request Lifecycle
          </h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {HANDSHAKE_STEPS.map((item) => (
            <Panel key={item.step} className="p-6 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-orange-600 dark:text-orange-400">
                    STEP {item.step}
                  </span>
                  <span className="font-mono text-[11px] text-cyan-700 dark:text-cyan-400">
                    {item.meta}
                  </span>
                </div>
                <h3 className="mt-3 font-display text-lg font-bold text-slate-900 dark:text-white">
                  {item.title}
                </h3>
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  {item.detail}
                </p>
              </div>
            </Panel>
          ))}
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Panel className="p-6 space-y-3">
          <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
            Why Outbound Tunnels Beat Router Port Forwarding
          </h3>
          <ul className="space-y-2.5 text-sm text-slate-600 dark:text-slate-300">
            <li className="flex items-start gap-2.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" aria-hidden="true" />
              <span>Zero open inbound TCP/UDP ports on your home router or workstation firewall.</span>
            </li>
            <li className="flex items-start gap-2.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" aria-hidden="true" />
              <span>Works cleanly behind ISP CGNAT, campus Wi-Fi, or dynamic residential IP addresses once connected to a public relay.</span>
            </li>
            <li className="flex items-start gap-2.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" aria-hidden="true" />
              <span>Per-tunnel route isolation ensures PostgreSQL, SSH, or internal admin panels are never inadvertently exposed.</span>
            </li>
          </ul>
        </Panel>

        <Panel className="p-6 space-y-3">
          <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
            Honest Deployment &amp; Reachability Note
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            Owning a domain name alone does not make a private home server publicly reachable. A
            public ingress path requires either a reachable public IPv4/IPv6 endpoint on your Debian
            ingress server or an external VPS relay running <span className="font-mono text-xs">mcqueenlink-relay</span>.
          </p>
          <div className="pt-2 flex flex-wrap gap-3">
            <Button onClick={() => navigate('/register')}>
              <span>Create Free Account</span>
              <ArrowRight className="w-4 h-4" />
            </Button>
            <Button variant="secondary" onClick={() => navigate('/downloads')}>
              View Connector Specs
            </Button>
          </div>
        </Panel>
      </section>
    </div>
  );
};

// ============================================================================
// /downloads — Connector, Relay & Control Plane Release Engineering (Phase 10)
// ============================================================================
type PlatformKey = 'linux' | 'windows';

const PLATFORM_SPECS: Record<
  PlatformKey,
  {
    label: string;
    subtitle: string;
    architectures: Array<{ arch: string; packageType: string; target: string; status: string }>;
    configPath: string;
    sampleRun: string;
  }
> = {
  linux: {
    label: 'Linux (Debian / Ubuntu / Fedora)',
    subtitle:
      'Static Go binaries (mcqueenlink-agent, mcqueenlink-relay & mcqueenlink-server) with systemd service templates.',
    architectures: [
      {
        arch: 'linux/amd64',
        packageType: 'Static Go binary + SHA256SUMS + BUILD_MANIFEST.json',
        target: `${PHASE10_RELEASE_BINARIES.map((b) => b.binary).join(', ')} (Debian 12+, Ubuntu 22.04+, x86_64)`,
        status: 'Build via scripts/build-release.sh',
      },
      {
        arch: 'linux/arm64',
        packageType: 'Static Go binary + SHA256SUMS + BUILD_MANIFEST.json',
        target: `${PHASE10_RELEASE_BINARIES.map((b) => b.binary).join(', ')} (Raspberry Pi 4/5, ARM64 SBCs & cloud hosts)`,
        status: 'Build via scripts/build-release.sh',
      },
    ],
    configPath: '/etc/mcqueenlink/agent-credentials.json',
    sampleRun: `# 1. Cross-compile all 3 binaries (agent, relay, server) with embedded -ldflags & verify SHA256SUMS
./backend/scripts/build-release.sh
sha256sum -c backend/dist/release/SHA256SUMS
./backend/dist/release/mcqueenlink-agent-linux-amd64 -version

# 2. Enroll and start mcqueenlink-agent (writes 0600 credential file)
./backend/dist/release/mcqueenlink-agent-linux-amd64 \\
  -org-id <ORG_ID> \\
  -connector-id <CONNECTOR_ID> \\
  -enroll-token <ENROLLMENT_TOKEN> \\
  -credentials-file /etc/mcqueenlink/agent-credentials.json \\
  -control-url http://127.0.0.1:8080 \\
  -relay-addr 127.0.0.1:9443 \\
  -health-addr 127.0.0.1:9191`,
  },
  windows: {
    label: 'Windows (10 / 11 / Server)',
    subtitle: 'Static Go executables (.exe) with PowerShell Windows Service installer.',
    architectures: [
      {
        arch: 'windows/amd64',
        packageType: 'Static .exe + SHA256SUMS + BUILD_MANIFEST.json',
        target: `${PHASE10_RELEASE_BINARIES.map((b) => `${b.binary}.exe`).join(', ')} (Windows 10/11 & Server 2022 64-bit)`,
        status: 'Build via scripts/build-release.sh',
      },
      {
        arch: 'windows/arm64',
        packageType: 'Static .exe + SHA256SUMS + BUILD_MANIFEST.json',
        target: `${PHASE10_RELEASE_BINARIES.map((b) => `${b.binary}.exe`).join(', ')} (Windows 11 ARM64 laptops)`,
        status: 'Build via scripts/build-release.sh',
      },
    ],
    configPath: 'C:\\ProgramData\\MCQueenLink\\agent-credentials.json',
    sampleRun: `# 1. Verify SHA-256 checksum generated by scripts/build-release.sh
Get-FileHash .\\mcqueenlink-agent-windows-amd64.exe -Algorithm SHA256
.\\mcqueenlink-agent-windows-amd64.exe -version

# 2. Register and start Windows Service with restricted ProgramData ACLs
.\\backend\\packaging\\windows\\install-service.ps1 \`
  -OrgId "<ORG_ID>" \`
  -ConnectorId "<CONNECTOR_ID>" \`
  -EnrollToken "<ENROLLMENT_TOKEN>" \`
  -ControlUrl "http://127.0.0.1:8080" \`
  -RelayAddr "127.0.0.1:9443"`,
  },
};

const SAMPLE_CONFIG_YAML = `// 0600 Agent Credentials File (/etc/mcqueenlink/agent-credentials.json)
{
  "organizationId": "org_alpha",
  "connectorId": "agt_01",
  "tokenPrefix": "mql_agt_9f42a1b0",
  "agentToken": "<REDACTED_PERSISTENT_AGENT_TOKEN>",
  "controlApiUrl": "http://127.0.0.1:8080",
  "relayAddress": "127.0.0.1:9443",
  "enrolledAt": "2026-12-05T18:30:00Z"
}`;

export const DownloadsPage: React.FC = () => {
  const { navigate } = useRouter();
  const [platform, setPlatform] = useState<PlatformKey>('linux');
  const spec = PLATFORM_SPECS[platform];

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 lg:py-16 space-y-10">
      <div className="max-w-3xl">
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
          Phase 10 Release Engineering · Free for Linux &amp; Windows
        </p>
        <h1 className="mt-2 font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          MCQUEENLINK Agent, Relay &amp; Server Release Matrix (v1.0.0-phase10)
        </h1>
        <p className="mt-3 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          All three Go binaries (<code className="font-mono">mcqueenlink-agent</code>,{' '}
          <code className="font-mono">mcqueenlink-relay</code>, and{' '}
          <code className="font-mono">mcqueenlink-server</code>) compile reproducibly across{' '}
          <code className="font-mono">linux/amd64</code>, <code className="font-mono">linux/arm64</code>,{' '}
          <code className="font-mono">windows/amd64</code>, and{' '}
          <code className="font-mono">windows/arm64</code> with embedded version metadata,{' '}
          <code className="font-mono">SHA256SUMS</code>, and <code className="font-mono">BUILD_MANIFEST.json</code>.
        </p>
      </div>

      {/* Honest Phase 10 Build Banner */}
      <Panel className="p-5 border-cyan-500/40 dark:border-cyan-500/35 bg-cyan-50/70 dark:bg-cyan-500/[0.06]">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <Cpu className="w-5 h-5 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="text-sm">
              <p className="font-semibold text-cyan-950 dark:text-cyan-200">
                Phase 10 Release Build Pipeline Ready — No Fake Binary Download Links Shown
              </p>
              <p className="mt-1 text-cyan-900/90 dark:text-cyan-200/85">
                Because this preview runs inside Google AI Studio without a public CDN artifact
                bucket, download buttons remain disabled until you run{' '}
                <code className="font-mono">./backend/scripts/build-release.sh</code> on a Go 1.22+
                host to produce verified binaries, <code className="font-mono">SHA256SUMS</code>, and{' '}
                <code className="font-mono">BUILD_MANIFEST.json</code>.
              </p>
            </div>
          </div>
          <Button variant="secondary" size="sm" onClick={() => navigate('/docs')}>
            View Documentation
          </Button>
        </div>
      </Panel>

      {/* OS Selector */}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => setPlatform('linux')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold border transition-colors cursor-pointer ${
            platform === 'linux'
              ? 'bg-orange-500 text-slate-950 border-orange-500'
              : 'bg-white dark:bg-[#101829] text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700 hover:border-slate-400 dark:hover:border-slate-600'
          }`}
        >
          <Server className="w-4 h-4" aria-hidden="true" />
          <span>Linux (Debian / Ubuntu)</span>
        </button>
        <button
          type="button"
          onClick={() => setPlatform('windows')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold border transition-colors cursor-pointer ${
            platform === 'windows'
              ? 'bg-orange-500 text-slate-950 border-orange-500'
              : 'bg-white dark:bg-[#101829] text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700 hover:border-slate-400 dark:hover:border-slate-600'
          }`}
        >
          <Monitor className="w-4 h-4" aria-hidden="true" />
          <span>Windows (10 / 11 / Server)</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <Panel className="lg:col-span-7 p-6 space-y-5">
          <div>
            <h2 className="font-display text-xl font-bold text-slate-900 dark:text-white">
              {spec.label}
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{spec.subtitle}</p>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-b border-slate-200 dark:border-slate-800">
            {spec.architectures.map((item) => (
              <div
                key={item.arch}
                className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div>
                  <p className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                    {item.arch}{' '}
                    <span className="text-xs font-normal text-slate-500 dark:text-slate-400">
                      ({item.packageType})
                    </span>
                  </p>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{item.target}</p>
                </div>
                <Button variant="secondary" size="sm" disabled>
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{item.status}</span>
                </Button>
              </div>
            ))}
          </div>

          <div>
            <p className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-500" aria-hidden="true" />
              <span>Planned Verification &amp; Launch Commands ({spec.configPath})</span>
            </p>
            <pre className="p-4 rounded-lg bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto leading-relaxed">
              {spec.sampleRun}
            </pre>
          </div>
        </Panel>

        <Panel className="lg:col-span-5 p-6 space-y-4">
          <div className="flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-orange-500" aria-hidden="true" />
            <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
              Connector Config Preview
            </h2>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Connectors authenticate with revocable per-agent credentials and enforce explicit
            origin allowlists—never exposing arbitrary local ports.
          </p>
          <pre className="p-4 rounded-lg bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto leading-relaxed">
            {SAMPLE_CONFIG_YAML}
          </pre>
          <div className="pt-2 flex flex-wrap gap-3">
            <Button onClick={() => navigate('/register')}>Create Free Account</Button>
            <Button variant="secondary" onClick={() => navigate('/security')}>
              Security Model
            </Button>
          </div>
        </Panel>
      </div>
    </div>
  );
};

// ============================================================================
// /security — Security Architecture, Argon2id, Sessions & Multi-Tenant Isolation
// ============================================================================
const SECURITY_PILLARS = [
  {
    icon: KeyRound,
    title: 'Argon2id Password Hashing',
    status: 'Implemented (Phase 2)',
    description:
      'Every user password is salted with 128-bit CSPRNG entropy and hashed via Argon2id (64 MiB memory, 3 iterations, 2 threads) with constant-time comparison and timing-equalized unknown-email checks.',
  },
  {
    icon: Lock,
    title: 'HttpOnly Rotating Refresh Sessions',
    status: 'Implemented (Phase 2)',
    description:
      'Short-lived HS256 JWT access tokens live strictly in memory—never in localStorage. Refresh tokens are stored as SHA-256 hashes in PostgreSQL, delivered via HttpOnly cookies, rotated on every refresh, and revoke their entire family if replay is detected.',
  },
  {
    icon: ShieldCheck,
    title: 'Multi-Tenant Server-Side Isolation',
    status: 'Implemented (Phase 2)',
    description:
      'Every protected API query verifies organization membership server-side in PostgreSQL. Client-supplied organization IDs or elevated roles (such as Super Admin during signup) are strictly ignored or rejected with 403.',
  },
  {
    icon: Shield,
    title: 'CSRF & Brute-Force Rate Limiting',
    status: 'Implemented (Phase 2)',
    description:
      'Cookie-authenticated refresh and logout routes verify strict CORS origin allowlists and CSRF headers. Registration, login, verification, and password reset endpoints enforce per-IP sliding-window rate limits (429 Too Many Requests).',
  },
  {
    icon: Network,
    title: 'Zero-Trust Outbound QUIC / TLS 1.3',
    status: 'Architecture Ready · Phase 7 Binary',
    description:
      'Connector agents initiate outbound QUIC/TLS 1.3 tunnels using maintained Go libraries—never custom cryptography. No private database, SSH daemon, or Docker socket is ever exposed publicly by default.',
  },
  {
    icon: Globe,
    title: 'Fair Use & Abuse Prevention',
    status: 'Governance Active',
    description:
      'As a free public platform, MCQUEENLINK enforces fair-use rate limits, audit logging without secret leakage, and immediate revocation controls against malware distribution, phishing, or unauthorized scanning.',
  },
];

export const SecurityPublicPage: React.FC = () => {
  const { navigate } = useRouter();

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 lg:py-16 space-y-12">
      <div className="max-w-3xl">
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
          Security Architecture · Independent Verification
        </p>
        <h1 className="mt-2 font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Defense-in-depth from browser session to local origin
        </h1>
        <p className="mt-3 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          MCQUEENLINK TUNNEL publishes clear boundaries between active Phase 2 controls and
          upcoming transport phases. Every authentication primitive uses vetted standard algorithms
          and verifiable automated tests.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {SECURITY_PILLARS.map((pillar) => {
          const Icon = pillar.icon;
          return (
            <Panel key={pillar.title} className="p-6 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <Icon className="w-5 h-5 text-orange-500" aria-hidden="true" />
                  <span className="font-mono text-[11px] text-cyan-700 dark:text-cyan-400">
                    {pillar.status}
                  </span>
                </div>
                <h2 className="mt-4 font-display text-lg font-bold text-slate-900 dark:text-white">
                  {pillar.title}
                </h2>
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  {pillar.description}
                </p>
              </div>
            </Panel>
          );
        })}
      </div>

      <Panel className="p-6 space-y-4">
        <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
          Role-Based Access Control (RBAC) Matrix
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 pr-4">Role</th>
                <th className="py-3 px-4">Assignment Rule</th>
                <th className="py-3 pl-4">Workspace Permissions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-slate-700 dark:text-slate-300">
              <tr>
                <td className="py-3 pr-4 font-semibold text-slate-900 dark:text-white">Organization Admin</td>
                <td className="py-3 px-4 font-mono text-xs text-cyan-700 dark:text-cyan-400">Default on registration</td>
                <td className="py-3 pl-4">Full control over tunnels, connectors, domains, members, and API tokens inside owned workspaces.</td>
              </tr>
              <tr>
                <td className="py-3 pr-4 font-semibold text-slate-900 dark:text-white">Developer</td>
                <td className="py-3 px-4 font-mono text-xs text-slate-500 dark:text-slate-400">Org Admin invite</td>
                <td className="py-3 pl-4">Create, update, enable/disable, and delete tunnels and routes within authorized workspaces.</td>
              </tr>
              <tr>
                <td className="py-3 pr-4 font-semibold text-slate-900 dark:text-white">Viewer</td>
                <td className="py-3 px-4 font-mono text-xs text-slate-500 dark:text-slate-400">Org Admin invite</td>
                <td className="py-3 pl-4">Read-only access to tunnels, analytics, connectors, and logs; all mutating API requests return 403.</td>
              </tr>
              <tr>
                <td className="py-3 pr-4 font-semibold text-slate-900 dark:text-white">Super Admin</td>
                <td className="py-3 px-4 font-mono text-xs text-amber-600 dark:text-amber-400">Server-provisioned only</td>
                <td className="py-3 pl-4">Platform-wide administration. Strictly blocked from public registration self-assignment.</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div className="pt-2 flex flex-wrap gap-3">
          <Button onClick={() => navigate('/register')}>Create Free Account</Button>
          <Button variant="secondary" onClick={() => navigate('/fair-use')}>
            Read Fair Use Policy
          </Button>
        </div>
      </Panel>
    </div>
  );
};

// ============================================================================
// /community — Free Public Platform Community & Open Transparency
// ============================================================================
export const CommunityPage: React.FC = () => {
  const { navigate } = useRouter();

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 lg:py-16 space-y-10">
      <div className="max-w-3xl">
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
          Community &amp; Open Infrastructure
        </p>
        <h1 className="mt-2 font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Built for developers, students, homelabs, and independent teams
        </h1>
        <p className="mt-3 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          MCQUEENLINK TUNNEL is a 100% free public cloud tunnel platform. Every customer feature is
          accessible without paid tiers, credit cards, or artificial feature paywalls.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {[
          {
            icon: Users,
            title: 'Students & Homelab Builders',
            body: 'Expose local lab dashboards, coursework demos, and self-hosted Debian services without fighting ISP NAT restrictions or monthly SaaS subscriptions.',
          },
          {
            icon: ShieldCheck,
            title: 'Transparent Engineering',
            body: 'Every phase ships with documented API contracts, SQL migrations, security boundaries, and honest feature parity checklists—zero hidden lock-in.',
          },
          {
            icon: Globe,
            title: 'Optional Sustainability',
            body: 'Core platform usage will never require payment. Optional community sponsorship and self-hosted Debian deployments keep infrastructure sustainable.',
          },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <Panel key={card.title} className="p-6 space-y-3">
              <Icon className="w-5 h-5 text-orange-500" aria-hidden="true" />
              <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                {card.title}
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {card.body}
              </p>
            </Panel>
          );
        })}
      </div>

      <Panel className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
            Ready to join MCQUEENLINK TUNNEL?
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Register a free account or review our Fair Use Policy and technical documentation.
          </p>
        </div>
        <div className="flex flex-wrap gap-3">
          <Button onClick={() => navigate('/register')}>Get Started Free</Button>
          <Button variant="secondary" onClick={() => navigate('/fair-use')}>
            Fair Use Policy
          </Button>
        </div>
      </Panel>
    </div>
  );
};
