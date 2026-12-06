import React, { useEffect } from 'react';
import {
  Activity,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Code2,
  Globe,
  GraduationCap,
  HeartHandshake,
  Lock,
  Monitor,
  Network,
  Server,
  Shield,
  Terminal,
  Users,
} from 'lucide-react';
import { useRouter } from '../../contexts/RouterContext';
import { Button, GlassPanel, Panel, SectionHeader } from '../../components/ui/Primitives';
import { TopologyDiagram } from '../../components/charts/TopologyDiagram';

interface HomePageProps {
  initialSection?: 'how-it-works' | 'downloads' | 'security' | 'community';
}

const KEY_FEATURES = [
  {
    num: '01',
    title: 'Outbound Encrypted Cloud Tunnels',
    summary:
      'Your Windows or Linux connector dials out over QUIC and TLS 1.3 to the tunnel relay. Expose local web servers behind home routers, university networks, or ISP CGNAT without opening a single inbound port.',
    detail: 'Mutual certificate verification · Automatic jittered reconnect · Zero port forwarding',
    span: 'lg:col-span-2',
    icon: Lock,
  },
  {
    num: '02',
    title: 'Public HTTPS Hostnames',
    summary:
      'Map clean public hostnames like https://myapp.example.com directly to http://localhost:3000 or internal LAN services with explicit origin allowlists.',
    detail: 'Automated TLS termination target · Path-prefix routing',
    span: 'lg:col-span-1',
    icon: Globe,
  },
  {
    num: '03',
    title: 'Workspaces, Teams & RBAC',
    summary:
      'Start with a personal workspace or collaborate in an organization with Super Admin, Admin, Developer, and Viewer roles—completely free with no seat fees.',
    detail: 'Tenant-isolated queries · Scoped revocable API tokens',
    span: 'lg:col-span-1',
    icon: Users,
  },
  {
    num: '04',
    title: 'Real-Time Telemetry & Fair-Use Guardrails',
    summary:
      'Inspect live tunnel health, request distributions, error spikes, and structured logs while built-in rate limiting and abuse protection keep shared relays reliable for everyone.',
    detail: 'WebSocket live events · Fair-use bandwidth protection · Never paywalled',
    span: 'lg:col-span-2',
    icon: Activity,
  },
];

const HOW_IT_WORKS_STEPS = [
  {
    num: '01',
    title: 'Create a Free Account',
    detail:
      'Sign up with zero payment details and initialize a personal workspace or multi-user organization.',
    code: 'workspace: personal | organization',
  },
  {
    num: '02',
    title: 'Install Windows or Linux Connector',
    detail:
      'Run the lightweight Go connector agent on your laptop, desktop, Raspberry Pi, or Debian server.',
    code: 'os: linux (amd64/arm64) · windows (amd64)',
  },
  {
    num: '03',
    title: 'Bind Your Local Application',
    detail:
      'Point a named tunnel to an explicitly approved local origin without exposing other internal ports.',
    code: 'origin -> http://localhost:3000',
  },
  {
    num: '04',
    title: 'Share Public HTTPS Access',
    detail:
      'Traffic enters over encrypted TLS 1.3 and routes through your outbound tunnel directly to your app.',
    code: 'public -> https://myapp.example.com',
  },
];

const USE_CASES = [
  {
    title: 'Local Web Dev & Webhook Testing',
    description:
      'Receive Stripe, GitHub, or third-party webhooks directly on http://localhost:3000 while developing without redeploying to a staging server.',
    icon: Code2,
  },
  {
    title: 'Student Demos & Capstone Projects',
    description:
      'Present university web apps, APIs, and ML dashboards from a dorm laptop behind campus NAT—100% free with no credit card required.',
    icon: GraduationCap,
  },
  {
    title: 'Self-Hosted Homelab Services',
    description:
      'Publish private Git forges, Grafana dashboards, and media or home automation portals from a Debian home server safely behind CGNAT.',
    icon: Server,
  },
  {
    title: 'Team Staging & Client Previews',
    description:
      'Share live feature branches with teammates or stakeholders using organization workspaces, scoped access policies, and audit logs.',
    icon: Network,
  },
];

const CONNECTOR_PLATFORMS = [
  {
    name: 'Linux Connector',
    targets: 'Debian · Ubuntu · Fedora · Arch (amd64 & arm64)',
    runtime: 'Single static Go binary + optional systemd service unit',
    highlights: [
      'Outbound QUIC / TLS 1.3 transport with peer certificate validation',
      'Low memory footprint suited for servers, VMs, and ARM single-board hosts',
      'Explicit local origin allowlist prevents accidental SSH or DB exposure',
    ],
    icon: Terminal,
  },
  {
    name: 'Windows Connector',
    targets: 'Windows 10 · Windows 11 · Windows Server (amd64)',
    runtime: 'Native Go executable + Windows Service registration support',
    highlights: [
      'Runs cleanly behind residential firewalls and corporate outbound proxies',
      'Automatic reconnect with exponential backoff and jitter across sleep/wake',
      'Scoped revocable connector credentials stored outside public directories',
    ],
    icon: Monitor,
  },
];

const SECURITY_CONTROLS = [
  'Outbound-only connector architecture—no inbound router ports required',
  'TLS 1.3 transport encryption with certificate verification using standard libraries',
  'Server-side organization isolation and RBAC enforcement on every protected resource',
  'Argon2id password hashing and HttpOnly / Secure / SameSite session cookies (Phase 6)',
  'SHA-256 hashed API & connector tokens displayed once upon creation',
  'Zero secrets in frontend environment variables or browser localStorage',
];

const FAIR_USE_CONTROLS = [
  '100% of customer features are free—no paid plans, paywalls, or mandatory upgrades',
  'Per-account and per-organization connection quotas prevent shared relay saturation',
  'Adaptive request rate limiting and burst controls mitigate abusive traffic spikes',
  'Bandwidth monitoring and automated anomaly throttling keep latency predictable',
  'Zero tolerance for phishing, malware distribution, or unauthorized port scanning',
  'Optional community sponsorship supports relay servers without gating features',
];

export const HomePage: React.FC<HomePageProps> = ({ initialSection }) => {
  const { navigate } = useRouter();

  useEffect(() => {
    if (!initialSection) return;
    const el = document.getElementById(initialSection);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [initialSection]);

  return (
    <div className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
      {/* 1. Hero Section */}
      <section className="relative overflow-hidden">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-network-grid opacity-70 dark:opacity-100"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-0 top-0 h-[520px] bg-gradient-to-b from-orange-500/[0.09] via-cyan-500/[0.05] to-transparent dark:from-orange-500/[0.13] dark:via-cyan-500/[0.06]"
        />

        <div className="relative max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-12 pb-14 lg:pt-14 lg:pb-18">
          <div className="max-w-3xl">
            <p className="text-xs font-mono font-semibold text-orange-600 dark:text-amber-400">
              Your Network. Your Tunnels. Your Control. · Free Public Cloud Tunnel Platform
            </p>
            <h1
              className="mt-3.5 font-display font-extrabold tracking-tight text-slate-900 dark:text-white leading-[1.06]"
              style={{ fontSize: 'clamp(2.25rem, 4.2vw, 3.5rem)', textWrap: 'balance' }}
            >
              Expose local applications securely to the internet. Free forever.
            </h1>
            <p className="mt-4 text-base sm:text-lg text-slate-600 dark:text-slate-300 leading-relaxed max-w-2xl">
              MCQUEENLINK TUNNEL connects your Windows or Linux machine to public HTTPS hostnames
              through outbound encrypted QUIC/TLS 1.3 tunnels—built for developers, students, teams,
              and organizations with zero paid subscriptions or feature locks.
            </p>

            <div className="mt-6 flex flex-wrap items-center gap-3.5">
              <Button size="lg" onClick={() => navigate('/register')}>
                <span>Get Started Free</span>
                <ArrowRight className="w-4 h-4" />
              </Button>
              <Button size="lg" variant="secondary" onClick={() => navigate('/docs')}>
                <BookOpen className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
                <span>Documentation</span>
              </Button>
              <button
                type="button"
                onClick={() => navigate('/login')}
                className="px-3 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:text-orange-500 dark:hover:text-amber-400 cursor-pointer"
              >
                Sign In
              </button>
            </div>
          </div>

          {/* 4-column free-platform capability bar */}
          <div className="mt-8 grid grid-cols-2 lg:grid-cols-4 gap-5 pt-6 border-t border-slate-200/90 dark:border-slate-800/90">
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Pricing Model</p>
              <p className="mt-1 font-mono text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                100% Free Forever
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Tunnel Transport</p>
              <p className="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                Outbound QUIC · TLS 1.3
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Connector Support</p>
              <p className="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                Windows &amp; Linux
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Workspaces &amp; Teams</p>
              <p className="mt-1 font-mono text-sm font-semibold text-cyan-700 dark:text-cyan-400">
                Personal &amp; Team Orgs
              </p>
            </div>
          </div>

          {/* Interactive Architecture Illustration */}
          <div className="mt-7">
            <TopologyDiagram />
          </div>
        </div>
      </section>

      {/* 2. Key Features (Asymmetric Bento Grid) */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-20">
        <SectionHeader
          eyebrow="Core Platform Capabilities"
          title="Production-oriented tunneling without commercial paywalls"
          description="Every developer and organization gets the complete tunneling workflow—encrypted outbound transport, custom hostnames, access policies, and live observability."
        />

        <div className="mt-10 grid grid-cols-1 lg:grid-cols-3 gap-5">
          {KEY_FEATURES.map((feat) => {
            const Icon = feat.icon;
            return (
              <Panel
                key={feat.num}
                className={`p-6 flex flex-col justify-between transition-colors hover:border-slate-300 dark:hover:border-slate-700 ${feat.span}`}
              >
                <div>
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-orange-600 dark:text-amber-400">
                      {feat.num}.
                    </span>
                    <Icon className="w-4 h-4 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
                  </div>
                  <h3 className="mt-4 font-display text-lg font-bold text-slate-900 dark:text-white">
                    {feat.title}
                  </h3>
                  <p className="mt-2.5 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    {feat.summary}
                  </p>
                </div>
                <p className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-500 dark:text-slate-400">
                  {feat.detail}
                </p>
              </Panel>
            );
          })}
        </div>
      </section>

      {/* 3. Windows & Linux Support */}
      <section
        id="downloads"
        className="scroll-mt-20 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-20"
      >
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <SectionHeader
            eyebrow="Cross-Platform Connectors"
            title="Native Windows and Linux connector agents"
            description="Compiled Go connector agents initiate encrypted outbound tunnels from laptops, workstations, Raspberry Pi nodes, or production Debian servers."
          />
          <Button variant="secondary" onClick={() => navigate('/app/connectors')}>
            Inspect Connector Console
          </Button>
        </div>

        <div className="mt-10 grid grid-cols-1 lg:grid-cols-2 gap-6">
          {CONNECTOR_PLATFORMS.map((platform) => {
            const Icon = platform.icon;
            return (
              <Panel key={platform.name} className="p-6 flex flex-col justify-between">
                <div>
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <h3 className="font-display text-xl font-bold text-slate-900 dark:text-white">
                        {platform.name}
                      </h3>
                      <p className="mt-1 text-xs font-mono text-cyan-700 dark:text-cyan-400">
                        {platform.targets}
                      </p>
                    </div>
                    <div className="w-10 h-10 rounded-lg bg-slate-100 dark:bg-[#131E35] border border-slate-200 dark:border-slate-800 flex items-center justify-center shrink-0">
                      <Icon className="w-5 h-5 text-orange-500" aria-hidden="true" />
                    </div>
                  </div>
                  <p className="mt-3 text-sm text-slate-600 dark:text-slate-300">
                    {platform.runtime}
                  </p>
                  <ul className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
                    {platform.highlights.map((item) => (
                      <li key={item} className="flex items-start gap-2.5">
                        <CheckCircle2
                          className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
                <p className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-500 dark:text-slate-400">
                  Release status: Dedicated Downloads page ships in Phase 2 · Signed binaries ship in Phase 7
                </p>
              </Panel>
            );
          })}
        </div>
      </section>

      {/* 4. How Tunneling Works */}
      <section
        id="how-it-works"
        className="scroll-mt-20 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-20"
      >
        <SectionHeader
          eyebrow="How Tunneling Works"
          title="From localhost to public HTTPS in four clear steps"
          description="Outbound tunneling removes router configuration, dynamic DNS scripts, and exposed home IPs from the equation."
        />

        <div className="mt-10 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
          {HOW_IT_WORKS_STEPS.map((step) => (
            <Panel key={step.num} className="p-5 flex flex-col justify-between">
              <div>
                <span className="font-mono text-xs font-semibold text-orange-600 dark:text-amber-400">
                  {step.num}.
                </span>
                <h3 className="mt-3 font-display text-base font-bold text-slate-900 dark:text-white">
                  {step.title}
                </h3>
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  {step.detail}
                </p>
              </div>
              <div className="mt-5 px-3 py-2 rounded-lg bg-slate-100 dark:bg-[#0A101D] border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-cyan-700 dark:text-cyan-400 break-all">
                {step.code}
              </div>
            </Panel>
          ))}
        </div>
      </section>

      {/* 5. Developer, Student & Team Use Cases */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-20">
        <SectionHeader
          eyebrow="Built for Real Workloads"
          title="Who uses MCQUEENLINK TUNNEL"
          description="Whether you are testing a webhook locally, demoing a student project, or running self-hosted infrastructure, every workflow works out of the box."
        />

        <div className="mt-10 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {USE_CASES.map((uc) => {
            const Icon = uc.icon;
            return (
              <Panel key={uc.title} className="p-5">
                <Icon className="w-5 h-5 text-orange-500" aria-hidden="true" />
                <h3 className="mt-3.5 font-display text-base font-bold text-slate-900 dark:text-white">
                  {uc.title}
                </h3>
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  {uc.description}
                </p>
              </Panel>
            );
          })}
        </div>
      </section>

      {/* 6. Security & Fair-Use Architecture */}
      <section
        id="security"
        className="scroll-mt-20 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-20"
      >
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <SectionHeader
            eyebrow="Security & Fair-Use Protection"
            title="Zero-trust transport boundaries and abuse-resilient free access"
            description="Security is engineered at the protocol and server layer—never gated behind paid enterprise upgrades."
          />
          <Button variant="secondary" onClick={() => navigate('/fair-use')}>
            Read Fair-Use Policy
          </Button>
        </div>

        <div className="mt-10 grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Panel className="p-6">
            <div className="flex items-center gap-2.5">
              <Shield className="w-5 h-5 text-cyan-500" aria-hidden="true" />
              <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                Protocol &amp; Tenant Security
              </h3>
            </div>
            <ul className="mt-5 space-y-3 text-sm text-slate-700 dark:text-slate-300">
              {SECURITY_CONTROLS.map((rule) => (
                <li key={rule} className="flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{rule}</span>
                </li>
              ))}
            </ul>
          </Panel>

          <Panel className="p-6">
            <div className="flex items-center gap-2.5">
              <Lock className="w-5 h-5 text-orange-500" aria-hidden="true" />
              <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                Free Forever &amp; Fair-Use Guardrails
              </h3>
            </div>
            <ul className="mt-5 space-y-3 text-sm text-slate-700 dark:text-slate-300">
              {FAIR_USE_CONTROLS.map((rule) => (
                <li key={rule} className="flex items-start gap-2.5">
                  <CheckCircle2
                    className="w-4 h-4 text-orange-500 shrink-0 mt-0.5"
                    aria-hidden="true"
                  />
                  <span>{rule}</span>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
      </section>

      {/* 7. Community & Conversion Band */}
      <section
        id="community"
        className="scroll-mt-20 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-20"
      >
        <GlassPanel className="p-8 sm:p-10 flex flex-col lg:flex-row lg:items-center justify-between gap-8">
          <div className="max-w-2xl">
            <div className="inline-flex items-center gap-2 text-xs font-mono font-semibold text-cyan-700 dark:text-cyan-400">
              <HeartHandshake className="w-4 h-4" aria-hidden="true" />
              <span>Open Community Platform</span>
            </div>
            <h2 className="mt-3 font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white">
              Ready to test MCQUEENLINK TUNNEL?
            </h2>
            <p className="mt-2.5 text-sm sm:text-base text-slate-600 dark:text-slate-300 leading-relaxed">
              Create a free workspace or sign in to manage your tunnels, connectors, custom domains,
              access policies, and team permissions. Optional community sponsorship may support
              future relay hosting, but every platform feature remains free for all users.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <Button size="lg" onClick={() => navigate('/register')}>
              <span>Get Started Free</span>
              <ArrowRight className="w-4 h-4" />
            </Button>
            <Button size="lg" variant="secondary" onClick={() => navigate('/login')}>
              Sign In
            </Button>
          </div>
        </GlassPanel>
      </section>
    </div>
  );
};
