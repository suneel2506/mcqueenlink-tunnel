import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Building2,
  Check,
  Globe,
  Info,
  Network,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import {
  composeLocalOrigin,
  computeDnsReadiness,
  deriveObservedState,
  generateTunnelId,
  resolveWizardHostname,
  type TunnelWizardDraft,
  validateTunnelWizardStep,
} from '../../utils/validators';
import {
  checkHostnameConflict,
  isDomainOwnershipVerified,
} from '../../utils/domainManagement';
import { Button, DesiredStateLabel, ObservedStateLabel } from '../../components/ui/Primitives';
import { Modal } from '../../components/ui/Modal';
import type { Tunnel, TunnelDesiredState } from '../../types';

interface CreateTunnelModalProps {
  open: boolean;
  onClose: () => void;
  onCreated?: (tunnel: Tunnel) => void;
}

const STEPS = [
  { id: 1 as const, label: 'Basic Info', icon: Info },
  { id: 2 as const, label: 'Local Service', icon: Server },
  { id: 3 as const, label: 'Hostname', icon: Globe },
  { id: 4 as const, label: 'Connector', icon: Network },
  { id: 5 as const, label: 'Review', icon: ShieldCheck },
];

export const CreateTunnelModal: React.FC<CreateTunnelModalProps> = ({
  open,
  onClose,
  onCreated,
}) => {
  const { activeOrg, connectors, domains, tunnels, tunnelHostnames, createTunnel } = useAppState();
  const [step, setStep] = useState<1 | 2 | 3 | 4 | 5>(1);
  const [tunnelId, setTunnelId] = useState(() => generateTunnelId());
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});

  const defaultDomain = domains[0];
  const [draft, setDraft] = useState<TunnelWizardDraft>(() => ({
    name: '',
    description: '',
    serviceAddress: '127.0.0.1',
    servicePort: '8080',
    protocol: 'HTTP',
    servicePath: '/',
    domainId: defaultDomain?.id || '',
    domainName: defaultDomain?.domainName || '',
    subdomain: '',
    customHostname: '',
    useCustomHostname: !defaultDomain,
    connectorId: connectors[0]?.id || '',
    desiredState: 'running',
  }));

  const wasOpenRef = useRef(false);

  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!justOpened) return;

    setStep(1);
    setTunnelId(generateTunnelId());
    setErrors({});
    setSubmitError(null);
    setSubmitting(false);
    const firstDomain = domains[0];
    setDraft({
      name: '',
      description: '',
      serviceAddress: '127.0.0.1',
      servicePort: '8080',
      protocol: 'HTTP',
      servicePath: '/',
      domainId: firstDomain?.id || '',
      domainName: firstDomain?.domainName || '',
      subdomain: '',
      customHostname: '',
      useCustomHostname: !firstDomain,
      connectorId: connectors[0]?.id || '',
      desiredState: 'running',
    });
  }, [open, domains, connectors]);

  useEffect(() => {
    if (!open || domains.length === 0) return;
    setDraft((prev) => {
      if (prev.domainId || prev.customHostname.trim()) return prev;
      return {
        ...prev,
        domainId: domains[0].id,
        domainName: domains[0].domainName,
        useCustomHostname: false,
      };
    });
  }, [open, domains]);

  const resolvedHostname = useMemo(() => resolveWizardHostname(draft), [draft]);
  const selectedDomain = useMemo(
    () => domains.find((d) => d.id === draft.domainId),
    [domains, draft.domainId],
  );
  const selectedConnector = useMemo(
    () => connectors.find((c) => c.id === draft.connectorId),
    [connectors, draft.connectorId],
  );
  const dnsReadiness = useMemo(
    () => computeDnsReadiness(draft.useCustomHostname ? undefined : selectedDomain?.status, resolvedHostname),
    [draft.useCustomHostname, selectedDomain, resolvedHostname],
  );
  const parsedPort = Number(draft.servicePort);
  const composedOrigin = useMemo(
    () =>
      composeLocalOrigin(
        draft.protocol,
        draft.serviceAddress || '127.0.0.1',
        Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 8080,
        draft.servicePath || '/',
      ),
    [draft.protocol, draft.serviceAddress, parsedPort, draft.servicePath],
  );
  const expectedObservedState = useMemo(
    () => deriveObservedState(draft.desiredState, draft.connectorId),
    [draft.desiredState, draft.connectorId],
  );
  const hostnameConflict = useMemo(
    () => checkHostnameConflict(resolvedHostname, tunnels, tunnelHostnames),
    [resolvedHostname, tunnels, tunnelHostnames],
  );

  const updateDraft = <K extends keyof TunnelWizardDraft>(key: K, value: TunnelWizardDraft[K]) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setErrors((prev) => {
      if (!prev[key] && !prev.hostname) return prev;
      const next = { ...prev };
      delete next[key];
      if (key === 'subdomain' || key === 'customHostname' || key === 'domainId') {
        delete next.hostname;
      }
      return next;
    });
  };

  const handleNext = (e?: React.MouseEvent<HTMLButtonElement>) => {
    e?.preventDefault();
    const check = validateTunnelWizardStep(step, draft);
    if (!check.valid) {
      setErrors(check.errors);
      return;
    }
    if (step === 3 && hostnameConflict.conflict) {
      setErrors({ hostname: hostnameConflict.reason || 'Hostname is already assigned.' });
      return;
    }
    setErrors({});
    if (step < 5) {
      setStep((prev) => (prev + 1) as 1 | 2 | 3 | 4 | 5);
    }
  };

  const handleBack = () => {
    setErrors({});
    setSubmitError(null);
    if (step > 1) {
      setStep((prev) => (prev - 1) as 1 | 2 | 3 | 4 | 5);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateTunnelWizardStep(5, draft);
    if (!check.valid) {
      setErrors(check.errors);
      return;
    }
    setSubmitting(true);
    setSubmitError(null);

    try {
      const created = await createTunnel({
        id: tunnelId,
        name: draft.name.trim(),
        description: draft.description.trim(),
        connectorId: draft.connectorId,
        hostname: resolvedHostname,
        domainId: draft.useCustomHostname ? '' : draft.domainId,
        subdomain: draft.useCustomHostname
          ? resolvedHostname.split('.')[0] || ''
          : draft.subdomain.trim().toLowerCase(),
        localOrigin: composedOrigin,
        serviceAddress: draft.serviceAddress.trim().toLowerCase(),
        servicePort: Number(draft.servicePort),
        servicePath: draft.servicePath.trim() || '/',
        protocol: draft.protocol,
        desiredState: draft.desiredState,
        enabled: draft.desiredState === 'running',
      });
      if (!created) {
        setSubmitError('Unable to create tunnel. Please verify your inputs and permissions.');
        return;
      }
      onClose();
      onCreated?.(created);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Failed to create tunnel.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create Tunnel"
      description="Configure a free organization-scoped tunnel in 5 guided steps. Actual live traffic starts once a connector connects."
      maxWidthClass="max-w-2xl"
    >
      {/* 5-Step Progress Indicator */}
      <nav aria-label="Create tunnel steps" className="mb-6">
        <ol className="grid grid-cols-5 gap-2">
          {STEPS.map((item) => {
            const Icon = item.icon;
            const isCurrent = step === item.id;
            const isCompleted = step > item.id;
            return (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => {
                    if (item.id < step) {
                      setErrors({});
                      setStep(item.id);
                    }
                  }}
                  disabled={item.id > step}
                  className={`w-full flex flex-col items-center gap-1.5 p-2 rounded-lg border text-center transition-colors ${
                    isCurrent
                      ? 'border-orange-500/70 bg-orange-500/10 text-orange-600 dark:text-amber-400'
                      : isCompleted
                        ? 'border-emerald-500/40 bg-emerald-500/5 text-emerald-700 dark:text-emerald-400 cursor-pointer'
                        : 'border-slate-200 dark:border-slate-800 text-slate-400 dark:text-slate-500 cursor-not-allowed'
                  }`}
                >
                  <span className="flex items-center justify-center w-6 h-6 rounded-full text-xs font-mono font-bold">
                    {isCompleted ? <Check className="w-3.5 h-3.5" /> : <Icon className="w-3.5 h-3.5" />}
                  </span>
                  <span className="text-[11px] font-medium leading-tight">{item.label}</span>
                </button>
              </li>
            );
          })}
        </ol>
      </nav>

      <form onSubmit={handleCreate} className="space-y-5" noValidate>
        {/* STEP 1 — Basic Information */}
        {step === 1 && (
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-3 p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2.5 min-w-0">
                <Building2 className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />
                <div className="min-w-0">
                  <p className="text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Active Organization
                  </p>
                  <p className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                    {activeOrg.name}
                  </p>
                </div>
              </div>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400 shrink-0">
                {tunnelId}
              </span>
            </div>

            <div>
              <label
                htmlFor="wizard-tunnel-name"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Tunnel Name
              </label>
              <input
                id="wizard-tunnel-name"
                type="text"
                value={draft.name}
                onChange={(e) => updateDraft('name', e.target.value)}
                placeholder="e.g. HomeLab Grafana Dashboard"
                autoFocus
                className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
              />
              {errors.name && (
                <p className="mt-1 text-xs text-rose-600 dark:text-rose-400">{errors.name}</p>
              )}
            </div>

            <div>
              <label
                htmlFor="wizard-tunnel-desc"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Description <span className="font-normal text-slate-400">(optional)</span>
              </label>
              <textarea
                id="wizard-tunnel-desc"
                rows={3}
                value={draft.description}
                onChange={(e) => updateDraft('description', e.target.value)}
                placeholder="Describe what local service or workload this tunnel exposes for your team."
                className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
              />
              <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                <span>{errors.description ? <span className="text-rose-500">{errors.description}</span> : 'Visible to organization members'}</span>
                <span className="font-mono">{draft.description.length}/280</span>
              </div>
            </div>
          </div>
        )}

        {/* STEP 2 — Local Service */}
        {step === 2 && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div className="sm:col-span-2">
                <label
                  htmlFor="wizard-service-address"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Local Service Address
                </label>
                <input
                  id="wizard-service-address"
                  type="text"
                  value={draft.serviceAddress}
                  onChange={(e) => updateDraft('serviceAddress', e.target.value)}
                  placeholder="127.0.0.1 or localhost or 192.168.1.20"
                  className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
                />
                {errors.serviceAddress && (
                  <p className="mt-1 text-xs text-rose-600 dark:text-rose-400">{errors.serviceAddress}</p>
                )}
              </div>

              <div>
                <label
                  htmlFor="wizard-service-port"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Local Port
                </label>
                <input
                  id="wizard-service-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={draft.servicePort}
                  onChange={(e) => updateDraft('servicePort', e.target.value)}
                  placeholder="8080"
                  className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
                />
                {errors.servicePort && (
                  <p className="mt-1 text-xs text-rose-600 dark:text-rose-400">{errors.servicePort}</p>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
                  Protocol
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {(['HTTP', 'HTTPS', 'WebSocket'] as const).map((proto) => (
                    <button
                      key={proto}
                      type="button"
                      onClick={() => updateDraft('protocol', proto)}
                      className={`h-10 rounded-lg border text-xs font-mono font-semibold cursor-pointer transition-colors ${
                        draft.protocol === proto
                          ? 'border-orange-500 bg-orange-500/15 text-orange-700 dark:text-amber-300'
                          : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-[#141E33] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#1B2842]'
                      }`}
                    >
                      {proto}
                    </button>
                  ))}
                </div>
                {errors.protocol && (
                  <p className="mt-1 text-xs text-rose-600 dark:text-rose-400">{errors.protocol}</p>
                )}
              </div>

              <div>
                <label
                  htmlFor="wizard-service-path"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Path Prefix <span className="font-normal text-slate-400">(optional)</span>
                </label>
                <input
                  id="wizard-service-path"
                  type="text"
                  value={draft.servicePath}
                  onChange={(e) => updateDraft('servicePath', e.target.value)}
                  placeholder="/"
                  className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
                />
                {errors.servicePath && (
                  <p className="mt-1 text-xs text-rose-600 dark:text-rose-400">{errors.servicePath}</p>
                )}
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-500 dark:text-slate-400">Resolved Local Origin</span>
                <span className="font-mono font-semibold text-cyan-700 dark:text-cyan-400">
                  {composedOrigin}
                </span>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Security policy: Targets must be loopback (<code className="font-mono">127.0.0.1</code> / <code className="font-mono">localhost</code>), private LAN RFC1918 IPs, or internal container service names. Public internet IPs and metadata endpoints (<code className="font-mono">169.254.169.254</code>) are blocked.
              </p>
            </div>
          </div>
        )}

        {/* STEP 3 — Hostname Configuration */}
        {step === 3 && (
          <div className="space-y-4">
            {domains.length > 0 && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => updateDraft('useCustomHostname', false)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${
                    !draft.useCustomHostname
                      ? 'border-orange-500 bg-orange-500/15 text-orange-700 dark:text-amber-300'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Organization Domain
                </button>
                <button
                  type="button"
                  onClick={() => updateDraft('useCustomHostname', true)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${
                    draft.useCustomHostname
                      ? 'border-orange-500 bg-orange-500/15 text-orange-700 dark:text-amber-300'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Custom Hostname
                </button>
              </div>
            )}

            {!draft.useCustomHostname && domains.length > 0 ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="wizard-subdomain"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Subdomain
                  </label>
                  <input
                    id="wizard-subdomain"
                    type="text"
                    value={draft.subdomain}
                    onChange={(e) => updateDraft('subdomain', e.target.value)}
                    placeholder="e.g. app or grafana"
                    className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
                  />
                </div>
                <div>
                  <label
                    htmlFor="wizard-domain-select"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Domain
                  </label>
                  <select
                    id="wizard-domain-select"
                    value={draft.domainId}
                    onChange={(e) => {
                      const d = domains.find((dom) => dom.id === e.target.value);
                      setDraft((prev) => ({
                        ...prev,
                        domainId: e.target.value,
                        domainName: d?.domainName || '',
                      }));
                    }}
                    className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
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
                  htmlFor="wizard-custom-hostname"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Public Hostname (FQDN)
                </label>
                <input
                  id="wizard-custom-hostname"
                  type="text"
                  value={draft.customHostname}
                  onChange={(e) => updateDraft('customHostname', e.target.value)}
                  placeholder="e.g. app.myservice.example.com"
                  className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
                />
              </div>
            )}

            {errors.hostname && (
              <p className="text-xs text-rose-600 dark:text-rose-400">{errors.hostname}</p>
            )}

            <div className="p-4 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-slate-500 dark:text-slate-400">Configured Hostname</span>
                <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                  {resolvedHostname || 'Enter a hostname above'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-slate-500 dark:text-slate-400">DNS Readiness</span>
                <span className="font-mono text-xs text-amber-700 dark:text-amber-400">
                  {dnsReadiness}
                </span>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                DNS routing records are not automatically published yet. After creating the tunnel, review the Hostname tab for CNAME configuration instructions.
              </p>
              {!draft.useCustomHostname &&
                selectedDomain &&
                !isDomainOwnershipVerified(selectedDomain.status) && (
                  <p className="text-[11px] text-amber-700 dark:text-amber-300 bg-amber-500/10 border border-amber-500/25 rounded-md px-2.5 py-2 leading-relaxed">
                    Ownership of <strong>{selectedDomain.domainName}</strong> is currently{' '}
                    <strong>{selectedDomain.status}</strong>. Verify TXT ownership in Domains before
                    binding permanent production ingress hostnames.
                  </p>
                )}
            </div>
          </div>
        )}

        {/* STEP 4 — Connector Selection */}
        {step === 4 && (
          <div className="space-y-4">
            {connectors.length === 0 ? (
              <div className="p-5 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-800/60 space-y-2.5">
                <div className="flex items-start gap-3">
                  <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
                      No Connectors Registered in {activeOrg.name}
                    </h4>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                      You can still save this tunnel configuration now. Its observed connection state will honestly remain{' '}
                      <span className="font-mono font-semibold text-amber-700 dark:text-amber-300">
                        Waiting for connector
                      </span>{' '}
                      until a Windows or Linux connector is installed and bound to this organization.
                    </p>
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-2.5">
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Select Registered Connector
                </label>
                <button
                  type="button"
                  onClick={() => updateDraft('connectorId', '')}
                  className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                    draft.connectorId === ''
                      ? 'border-orange-500 bg-orange-500/10'
                      : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141E33] hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-slate-900 dark:text-white">
                      Leave unassigned for now
                    </span>
                    <span className="text-[11px] font-mono text-amber-700 dark:text-amber-400">
                      Waiting for connector
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    Bind a connector later from the tunnel&apos;s Connector tab.
                  </p>
                </button>

                {connectors.map((connector) => {
                  const selected = draft.connectorId === connector.id;
                  return (
                    <button
                      key={connector.id}
                      type="button"
                      onClick={() => updateDraft('connectorId', connector.id)}
                      className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                        selected
                          ? 'border-orange-500 bg-orange-500/10'
                          : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141E33] hover:border-slate-300 dark:hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                          {connector.name}
                        </span>
                        <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                          {connector.status}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                        {connector.platform} · {connector.transport} · {connector.id}
                      </p>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* STEP 5 — Review & Create */}
        {step === 5 && (
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#141E33]/70 divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              <div className="p-3.5 flex items-center justify-between gap-4">
                <span className="text-slate-500 dark:text-slate-400">Tunnel Name &amp; ID</span>
                <span className="font-semibold text-slate-900 dark:text-white text-right">
                  {draft.name} <span className="font-mono font-normal text-slate-500">({tunnelId})</span>
                </span>
              </div>
              <div className="p-3.5 flex items-center justify-between gap-4">
                <span className="text-slate-500 dark:text-slate-400">Organization</span>
                <span className="font-medium text-slate-900 dark:text-white">{activeOrg.name}</span>
              </div>
              <div className="p-3.5 flex items-center justify-between gap-4">
                <span className="text-slate-500 dark:text-slate-400">Local Service</span>
                <span className="font-mono text-cyan-700 dark:text-cyan-400">
                  {composedOrigin} ({draft.protocol})
                </span>
              </div>
              <div className="p-3.5 flex items-center justify-between gap-4">
                <span className="text-slate-500 dark:text-slate-400">Public Hostname</span>
                <span className="font-mono text-slate-900 dark:text-white">{resolvedHostname}</span>
              </div>
              <div className="p-3.5 flex items-center justify-between gap-4">
                <span className="text-slate-500 dark:text-slate-400">DNS Readiness</span>
                <span className="font-mono text-amber-700 dark:text-amber-400">{dnsReadiness}</span>
              </div>
              <div className="p-3.5 flex items-center justify-between gap-4">
                <span className="text-slate-500 dark:text-slate-400">Connector</span>
                <span className="font-mono text-slate-900 dark:text-white">
                  {selectedConnector ? selectedConnector.name : 'Unassigned'}
                </span>
              </div>
              <div className="p-3.5 flex items-center justify-between gap-4">
                <span className="text-slate-500 dark:text-slate-400">Initial Desired &amp; Observed State</span>
                <div className="flex items-center gap-3">
                  <DesiredStateLabel state={draft.desiredState} />
                  <span className="text-slate-400">/</span>
                  <ObservedStateLabel state={expectedObservedState} />
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E1628]">
              <div>
                <p className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Initial Desired State
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Choose whether the control plane marks this tunnel as desired running or stopped on creation.
                </p>
              </div>
              <div className="inline-flex rounded-lg p-0.5 bg-slate-100 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700">
                {(['running', 'stopped'] as TunnelDesiredState[]).map((ds) => (
                  <button
                    key={ds}
                    type="button"
                    onClick={() => updateDraft('desiredState', ds)}
                    className={`px-3 py-1 rounded-md text-xs font-mono cursor-pointer ${
                      draft.desiredState === ds
                        ? 'bg-orange-500 text-slate-950 font-semibold'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {ds}
                  </button>
                ))}
              </div>
            </div>

            {submitError && (
              <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-xs text-rose-700 dark:text-rose-300">
                {submitError}
              </div>
            )}
          </div>
        )}

        {/* Footer Controls */}
        <div className="flex items-center justify-between gap-3 pt-4 border-t border-slate-200 dark:border-slate-800">
          <div>
            {step > 1 ? (
              <Button variant="secondary" onClick={handleBack} disabled={submitting}>
                <ArrowLeft className="w-4 h-4" />
                <span>Back</span>
              </Button>
            ) : (
              <Button variant="ghost" onClick={onClose} disabled={submitting}>
                Cancel
              </Button>
            )}
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs font-mono text-slate-500 mr-2">
              Step {step} of 5
            </span>
            {step < 5 ? (
              <Button key="wizard-continue" type="button" onClick={handleNext}>
                <span>Continue</span>
                <ArrowRight className="w-4 h-4" />
              </Button>
            ) : (
              <Button key="wizard-submit" type="submit" disabled={submitting}>
                <span>{submitting ? 'Creating Tunnel...' : 'Create Tunnel'}</span>
              </Button>
            )}
          </div>
        </div>
      </form>
    </Modal>
  );
};
