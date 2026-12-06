import React, { useState } from 'react';
import { CheckCircle2, AlertTriangle, Send } from 'lucide-react';
import { useRouter } from '../../contexts/RouterContext';
import { Button, DemoNoticeStrip, Panel } from '../../components/ui/Primitives';
import { isValidEmail } from '../../utils/validators';
import { useAppState } from '../../contexts/AppStateContext';

const FAIR_USE_PRINCIPLES = [
  {
    title: 'All Customer Features Free',
    summary:
      'Every developer, student, team, and organization receives full access to encrypted tunnels, Windows & Linux connectors, custom hostnames, analytics, logs, and access policies—with zero paid tiers or upgrade gates.',
    points: [
      'No subscription plans or credit card requirements',
      'Personal workspaces & multi-user organizations included',
      'Full access to DNS staging, security policies, and API tokens',
      'Optional community sponsorship never unlocks restricted features',
    ],
  },
  {
    title: 'Fair-Use Infrastructure Guardrails',
    summary:
      'To protect shared public relay stability for everyone, the platform enforces technical abuse-prevention guardrails rather than commercial paywalls.',
    points: [
      'Per-account and per-organization concurrent tunnel limits',
      'Adaptive request rate limiting and burst smoothing',
      'Bandwidth anomaly monitoring to prevent relay saturation',
      'Automated suspension of phishing, malware, or abusive endpoints',
    ],
  },
];

export const FairUsePolicyPage: React.FC = () => {
  const { navigate } = useRouter();

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-14 lg:py-20 space-y-12">
      <div className="max-w-3xl">
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-amber-400">
          Free Public Service &amp; Fair-Use Protection
        </p>
        <h1 className="mt-3 font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          100% free for everyone. Protected by fair use.
        </h1>
        <p className="mt-3 text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          MCQUEENLINK TUNNEL does not sell paid subscriptions or lock essential tunneling features
          behind upgrades. Technical quotas exist solely to keep shared infrastructure reliable and
          safe from abuse.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {FAIR_USE_PRINCIPLES.map((item) => (
          <Panel key={item.title} className="p-6 flex flex-col justify-between">
            <div>
              <h2 className="font-display text-xl font-bold text-slate-900 dark:text-white">
                {item.title}
              </h2>
              <p className="mt-2.5 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {item.summary}
              </p>
              <ul className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
                {item.points.map((pt) => (
                  <li key={pt} className="flex items-start gap-2">
                    <CheckCircle2 className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" aria-hidden="true" />
                    <span>{pt}</span>
                  </li>
                ))}
              </ul>
            </div>
          </Panel>
        ))}
      </div>

      {/* Infrastructure Protection Reference Table */}
      <Panel className="overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
            Target Default Fair-Use Quotas (Free Platform)
          </h2>
          <span className="text-xs font-mono text-cyan-700 dark:text-cyan-400">
            Cost: $0 Forever · No Paywalls
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 px-6">Protection Control</th>
                <th className="py-3 px-6">Personal Workspace</th>
                <th className="py-3 px-6">Organization Workspace</th>
                <th className="py-3 px-6">Purpose</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono text-xs">
              {[
                ['Subscription Cost', '$0 / Free', '$0 / Free', 'Open access for developers & students'],
                ['Connector Platforms', 'Windows & Linux', 'Windows & Linux', 'Cross-platform outbound agents'],
                ['Rate Limiting', 'Adaptive Burst Guard', 'Per-Route Configurable', 'Prevent flood & brute-force abuse'],
                ['Connection Quotas', 'Fair-Use Cap', 'Fair-Use Cap (Adjustable)', 'Keep public relays responsive'],
                ['Abuse Mitigation', 'Automated Filtering', 'Automated + Audit Logs', 'Block malware, phishing & scanning'],
              ].map(([cap, c1, c2, purpose]) => (
                <tr key={cap}>
                  <td className="py-3 px-6 font-sans font-medium text-slate-800 dark:text-slate-200">{cap}</td>
                  <td className="py-3 px-6 text-slate-700 dark:text-slate-200">{c1}</td>
                  <td className="py-3 px-6 text-slate-700 dark:text-slate-200">{c2}</td>
                  <td className="py-3 px-6 font-sans text-slate-600 dark:text-slate-400">{purpose}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="flex flex-wrap items-center gap-3">
        <Button size="lg" onClick={() => navigate('/register')}>
          Get Started Free
        </Button>
        <Button size="lg" variant="secondary" onClick={() => navigate('/docs')}>
          Read Platform Docs
        </Button>
      </div>
    </div>
  );
};

export const StatusPage: React.FC = () => {
  const subsystems = [
    { name: 'Public Website & Design System (Phase 1)', state: 'Operational (Active Preview)', phase: 'Phase 1', ready: true },
    { name: 'Go Control Plane REST API & WebSockets', state: 'Local Foundation Ready (Phase 5 Expand)', phase: 'Phase 5', ready: true },
    { name: 'Multi-User Auth & Tenant Isolation', state: 'Planned (Phase 6)', phase: 'Phase 6', ready: false },
    { name: 'Windows & Linux Connector Engine (QUIC / TLS 1.3)', state: 'Not Deployed (Phase 7)', phase: 'Phase 7', ready: false },
    { name: 'Public Cloud Relay & Automated TLS Ingress', state: 'Not Deployed (Phase 8)', phase: 'Phase 8', ready: false },
    { name: 'Fair-Use Abuse Prevention & Production Hardening', state: 'Not Deployed (Phases 9–10)', phase: 'Phases 9–10', ready: false },
  ];

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 py-14 space-y-8">
      <div>
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-amber-400">
          Honest Operational Status
        </p>
        <h1 className="mt-2 font-display text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Platform Component Status
        </h1>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          MCQUEENLINK TUNNEL never fabricates live uptime telemetry for undeployed services. Each
          subsystem below reflects its true build milestone status.
        </p>
      </div>

      <DemoNoticeStrip
        title="Platform Rollout Status"
        detail="Public web platform, customer authentication, organization management, and control-plane APIs run on the Go + PostgreSQL backend. Public relay edge nodes and downloadable connector binaries roll out in upcoming releases."
      />

      <Panel className="divide-y divide-slate-200 dark:divide-slate-800">
        {subsystems.map((sub) => (
          <div
            key={sub.name}
            className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
          >
            <div>
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{sub.name}</p>
              <p className="text-xs text-slate-500 dark:text-slate-400">Target milestone: {sub.phase}</p>
            </div>
            <div className="flex items-center gap-4 text-xs font-mono">
              <span
                className={
                  sub.ready
                    ? 'text-emerald-600 dark:text-emerald-400 font-semibold flex items-center gap-1.5'
                    : 'text-amber-600 dark:text-amber-400 flex items-center gap-1.5'
                }
              >
                {sub.ready ? (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5" />
                )}
                {sub.state}
              </span>
            </div>
          </div>
        ))}
      </Panel>
    </div>
  );
};

export const ContactPage: React.FC = () => {
  const { addToast } = useAppState();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [environment, setEnvironment] = useState('Debian Linux Home Server');
  const [message, setMessage] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [submitted, setSubmitted] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const nextErrors: Record<string, string> = {};
    if (name.trim().length < 2) nextErrors.name = 'Please enter your name.';
    if (!isValidEmail(email)) nextErrors.email = 'Enter a valid email address.';
    if (message.trim().length < 15) nextErrors.message = 'Provide at least 15 characters describing your inquiry.';
    if (Object.keys(nextErrors).length > 0) {
      setErrors(nextErrors);
      return;
    }
    setErrors({});
    setSubmitted(true);
    addToast({
      title: 'Inquiry captured (Demo Preview)',
      description: 'Backend mail delivery activates once Phase 2 API endpoints are live.',
      variant: 'success',
    });
  };

  return (
    <div className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 py-14 space-y-8">
      <div>
        <p className="text-xs font-mono font-medium text-orange-600 dark:text-orange-400">
          Deployment &amp; Architecture Support
        </p>
        <h1 className="mt-2 font-display text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          Contact MCQUEENLINK Engineering
        </h1>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          Share your Debian home server topology, ISP CGNAT constraints, or enterprise relay
          requirements.
        </p>
      </div>

      <Panel className="p-6 sm:p-8">
        {submitted ? (
          <div className="text-center py-8 space-y-3">
            <CheckCircle2 className="w-10 h-10 text-emerald-500 mx-auto" />
            <h2 className="font-display text-xl font-bold text-slate-900 dark:text-white">
              Message Recorded (Phase 1 Preview)
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 max-w-md mx-auto">
              Thank you, {name}. Your deployment notes for <span className="font-medium">{environment}</span> were
              validated locally. Live form submission connects in Phase 2.
            </p>
            <div className="pt-3">
              <Button
                variant="secondary"
                onClick={() => {
                  setSubmitted(false);
                  setName('');
                  setEmail('');
                  setMessage('');
                }}
              >
                Send Another Inquiry
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-5" noValidate>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="contact-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Full Name
                </label>
                <input
                  id="contact-name"
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Mercer"
                  className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                />
                {errors.name && <p className="mt-1 text-xs text-rose-500">{errors.name}</p>}
              </div>
              <div>
                <label htmlFor="contact-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Work Email
                </label>
                <input
                  id="contact-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="ops@example.org"
                  className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                />
                {errors.email && <p className="mt-1 text-xs text-rose-500">{errors.email}</p>}
              </div>
            </div>

            <div>
              <label htmlFor="contact-env" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Target Environment
              </label>
              <select
                id="contact-env"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
                className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              >
                <option value="Debian Linux Home Server">Debian Linux Home Server</option>
                <option value="Debian + External VPS Relay (CGNAT)">Debian + External VPS Relay (CGNAT)</option>
                <option value="Hybrid Debian + Windows Agents">Hybrid Debian + Windows Agents</option>
                <option value="Multi-Organization Team Deployment">Multi-Organization Team Deployment</option>
              </select>
            </div>

            <div>
              <label htmlFor="contact-msg" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Deployment Notes or Questions
              </label>
              <textarea
                id="contact-msg"
                rows={4}
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Describe your public IP/CGNAT status, owned domains, and local services..."
                className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
              {errors.message && <p className="mt-1 text-xs text-rose-500">{errors.message}</p>}
            </div>

            <div className="flex justify-end">
              <Button type="submit" size="lg">
                <Send className="w-4 h-4" />
                <span>Submit Inquiry</span>
              </Button>
            </div>
          </form>
        )}
      </Panel>
    </div>
  );
};
