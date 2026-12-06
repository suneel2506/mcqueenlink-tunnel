import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  Copy,
  KeyRound,
  Laptop,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type {
  ConnectorEnrollmentResult,
  ConnectorOS,
  ConnectorPlatform,
} from '../../types';
import { useAppState } from '../../contexts/AppStateContext';
import { ConnectorStatusLabel, HonestNote } from '../../components/ui/Primitives';
import {
  buildReferenceInstallExamples,
  validateConnectorWizardStep,
} from '../../utils/validators';
import { evaluateConnectorStatus } from '../../utils/validators';

interface RegisterConnectorModalProps {
  onClose: () => void;
  onNavigate?: (path: string) => void;
}

const WIZARD_STEPS = [
  { step: 1, title: 'Connector Name' },
  { step: 2, title: 'Operating System' },
  { step: 3, title: 'Enrollment Token' },
  { step: 4, title: 'Install Commands' },
  { step: 5, title: 'Verify Status' },
] as const;

export const RegisterConnectorModal: React.FC<RegisterConnectorModalProps> = ({
  onClose,
  onNavigate,
}) => {
  const { connectors, createConnectorEnrollment, simulateConnectorHeartbeat, refreshBackendData } =
    useAppState();

  const [step, setStep] = useState<1 | 2 | 3 | 4 | 5>(1);
  const [name, setName] = useState('edge-node-01');
  const [description, setDescription] = useState('Self-hosted connector agent');
  const [selectedOS, setSelectedOS] = useState<ConnectorOS>('Linux');
  const [selectedArch, setSelectedArch] = useState<'amd64' | 'arm64'>('amd64');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [enrollmentResult, setEnrollmentResult] = useState<ConnectorEnrollmentResult | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [installTab, setInstallTab] = useState<ConnectorOS>('Linux');
  const [isSimulatingHeartbeat, setIsSimulatingHeartbeat] = useState(false);

  const selectedPlatform: ConnectorPlatform =
    selectedOS === 'Windows'
      ? 'Windows amd64'
      : selectedArch === 'arm64'
        ? 'Linux arm64'
        : 'Linux amd64';

  const copyText = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value);
    setCopiedField(key);
    setTimeout(() => setCopiedField((prev) => (prev === key ? null : prev)), 2000);
  };

  const handleNextFromStep1 = () => {
    const check = validateConnectorWizardStep(1, {
      name,
      description,
      os: selectedOS,
      platform: selectedPlatform,
    });
    if (!check.valid) {
      setErrors(check.errors);
      return;
    }
    const dup = connectors.some(
      (c) => c.name.trim().toLowerCase() === name.trim().toLowerCase(),
    );
    if (dup) {
      setErrors({
        name: `A connector named "${name.trim()}" already exists in this organization.`,
      });
      return;
    }
    setErrors({});
    setStep(2);
  };

  const handleNextFromStep2 = () => {
    const check = validateConnectorWizardStep(2, {
      name,
      description,
      os: selectedOS,
      platform: selectedPlatform,
    });
    if (!check.valid) {
      setErrors(check.errors);
      return;
    }
    setErrors({});
    setInstallTab(selectedOS);
    setStep(3);
  };

  const handleGenerateToken = async () => {
    if (enrollmentResult) {
      setStep(4);
      return;
    }
    setIsSubmitting(true);
    setErrors({});
    try {
      const res = await createConnectorEnrollment({
        name: name.trim(),
        description: description.trim(),
        os: selectedOS,
        platform: selectedPlatform,
      });
      if (!res) {
        setErrors({
          submit: 'Could not generate enrollment token. Please verify your inputs and permissions.',
        });
        return;
      }
      setEnrollmentResult(res);
    } finally {
      setIsSubmitting(false);
    }
  };

  const liveConnector = enrollmentResult
    ? connectors.find((c) => c.id === enrollmentResult.connector.id) || enrollmentResult.connector
    : null;
  const effectiveStatus = liveConnector ? evaluateConnectorStatus(liveConnector) : 'Pending';

  const installExamples = enrollmentResult
    ? enrollmentResult.installExamples
    : buildReferenceInstallExamples(name.trim() || 'edge-node-01', selectedOS, '<SINGLE_USE_ENROLLMENT_TOKEN>');

  const handleSimulateHeartbeat = async () => {
    if (!liveConnector) return;
    setIsSimulatingHeartbeat(true);
    try {
      await simulateConnectorHeartbeat(liveConnector.id);
    } finally {
      setIsSimulatingHeartbeat(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="register-connector-wizard-title"
    >
      <div className="flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-slate-300 bg-white shadow-2xl dark:border-neutral-800 dark:bg-neutral-900">
        {/* Modal Header */}
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-neutral-800">
          <div>
            <h2
              id="register-connector-wizard-title"
              className="text-base font-bold text-slate-900 dark:text-neutral-100"
            >
              Register Connector Agent
            </h2>
            <p className="text-xs text-slate-500 dark:text-neutral-400">
              Guided 5-step connector registration with single-use enrollment credentials
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close registration wizard"
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-neutral-800 dark:hover:text-neutral-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Stepper Bar */}
        <div className="grid grid-cols-5 border-b border-slate-200 bg-slate-50/80 px-4 py-2.5 dark:border-neutral-800 dark:bg-neutral-950/60">
          {WIZARD_STEPS.map((item) => {
            const isCurrent = step === item.step;
            const isCompleted = step > item.step;
            return (
              <div key={item.step} className="flex items-center gap-1.5">
                <span
                  className={`flex h-5 w-5 shrink-0 items-center justify-center rounded text-[11px] font-mono font-bold ${
                    isCurrent
                      ? 'bg-amber-600 text-white dark:bg-amber-500 dark:text-neutral-950'
                      : isCompleted
                        ? 'bg-emerald-600/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                        : 'bg-slate-200 text-slate-600 dark:bg-neutral-800 dark:text-neutral-400'
                  }`}
                >
                  {isCompleted ? <Check className="h-3 w-3" /> : item.step}
                </span>
                <span
                  className={`truncate text-[11px] font-medium ${
                    isCurrent
                      ? 'font-semibold text-slate-900 dark:text-neutral-100'
                      : 'text-slate-500 dark:text-neutral-400'
                  }`}
                >
                  {item.title}
                </span>
              </div>
            );
          })}
        </div>

        {/* Step Body */}
        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {step === 1 && (
            <div className="space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                  Step 1: Name Your Connector
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-neutral-400">
                  Assign a clear, unique identifier for the host machine or server running this connector agent.
                </p>
              </div>

              <div>
                <label
                  htmlFor="connector-name-input"
                  className="mb-1 block text-xs font-medium text-slate-700 dark:text-neutral-300"
                >
                  Connector Name <span className="text-rose-500">*</span>
                </label>
                <input
                  id="connector-name-input"
                  type="text"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value);
                    if (errors.name) setErrors({});
                  }}
                  placeholder="debian-homelab-01"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-amber-500 focus:outline-hidden dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100"
                />
                {errors.name ? (
                  <p className="mt-1 text-xs text-rose-600 dark:text-rose-400">{errors.name}</p>
                ) : (
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-neutral-400">
                    3–64 characters. Letters, numbers, hyphens, underscores, or spaces.
                  </p>
                )}
              </div>

              <div>
                <label
                  htmlFor="connector-desc-input"
                  className="mb-1 block text-xs font-medium text-slate-700 dark:text-neutral-300"
                >
                  Description (Optional)
                </label>
                <textarea
                  id="connector-desc-input"
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Primary Debian home server or Windows developer workstation"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-amber-500 focus:outline-hidden dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100"
                />
                {errors.description && (
                  <p className="mt-1 text-xs text-rose-600 dark:text-rose-400">{errors.description}</p>
                )}
              </div>

              <HonestNote>
                Registering a connector creates a record in <strong>Pending</strong> status. A connector is never marked{' '}
                <strong>Online</strong> until an agent authenticates and sends a verified heartbeat to the control plane.
              </HonestNote>
            </div>
          )}

          {step === 2 && (
            <div className="space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                  Step 2: Select Operating System & Architecture
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-neutral-400">
                  Choose the target operating system where the outbound connector agent will run.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => setSelectedOS('Linux')}
                  className={`flex flex-col items-start rounded-lg border p-4 text-left transition-colors ${
                    selectedOS === 'Linux'
                      ? 'border-amber-500 bg-amber-500/10 dark:border-amber-500 dark:bg-amber-500/10'
                      : 'border-slate-200 bg-white hover:border-slate-300 dark:border-neutral-800 dark:bg-neutral-950 dark:hover:border-neutral-700'
                  }`}
                >
                  <div className="flex w-full items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Server className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                      <span className="text-sm font-bold text-slate-900 dark:text-neutral-100">
                        Linux
                      </span>
                    </div>
                    {selectedOS === 'Linux' && (
                      <span className="rounded bg-amber-600 px-1.5 py-0.5 text-[10px] font-semibold text-white dark:bg-amber-500 dark:text-neutral-950">
                        Selected
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-xs text-slate-600 dark:text-neutral-400">
                    Debian, Ubuntu, RHEL, Alpine, or Raspberry Pi via <code className="font-mono">systemd</code> daemon service.
                  </p>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setSelectedOS('Windows');
                    setSelectedArch('amd64');
                  }}
                  className={`flex flex-col items-start rounded-lg border p-4 text-left transition-colors ${
                    selectedOS === 'Windows'
                      ? 'border-amber-500 bg-amber-500/10 dark:border-amber-500 dark:bg-amber-500/10'
                      : 'border-slate-200 bg-white hover:border-slate-300 dark:border-neutral-800 dark:bg-neutral-950 dark:hover:border-neutral-700'
                  }`}
                >
                  <div className="flex w-full items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Laptop className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                      <span className="text-sm font-bold text-slate-900 dark:text-neutral-100">
                        Windows
                      </span>
                    </div>
                    {selectedOS === 'Windows' && (
                      <span className="rounded bg-amber-600 px-1.5 py-0.5 text-[10px] font-semibold text-white dark:bg-amber-500 dark:text-neutral-950">
                        Selected
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-xs text-slate-600 dark:text-neutral-400">
                    Windows 10/11 or Windows Server 2022+ via PowerShell & Windows Service Control Manager (<code className="font-mono">sc.exe</code>).
                  </p>
                </button>
              </div>

              {selectedOS === 'Linux' && (
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-neutral-300">
                    CPU Architecture
                  </label>
                  <div className="grid grid-cols-2 gap-2.5">
                    {(['amd64', 'arm64'] as const).map((arch) => (
                      <button
                        key={arch}
                        type="button"
                        onClick={() => setSelectedArch(arch)}
                        className={`rounded-md border px-3 py-2 text-left text-xs font-mono transition-colors ${
                          selectedArch === arch
                            ? 'border-amber-500 bg-amber-500/10 font-semibold text-amber-800 dark:text-amber-300'
                            : 'border-slate-200 text-slate-600 hover:bg-slate-50 dark:border-neutral-800 dark:text-neutral-400 dark:hover:bg-neutral-800'
                        }`}
                      >
                        Linux {arch} {arch === 'amd64' ? '(x86_64 Server / VM)' : '(ARM64 / SBC)'}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600 dark:border-neutral-800 dark:bg-neutral-950 dark:text-neutral-400">
                Target platform profile:{' '}
                <span className="font-mono font-semibold text-slate-900 dark:text-neutral-200">
                  {selectedOS} · {selectedPlatform}
                </span>
              </div>
            </div>
          )}

          {step === 3 && (
            <div className="space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                  Step 3: Generate Single-Use Enrollment Credential
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-neutral-400">
                  Enrollment tokens are cryptographically random, single-use, expire after 15 minutes, and are stored only as a SHA-256 hash.
                </p>
              </div>

              {!enrollmentResult ? (
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-neutral-800 dark:bg-neutral-950">
                  <div className="flex items-start gap-3">
                    <KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
                    <div className="space-y-2 text-xs">
                      <p className="font-semibold text-slate-900 dark:text-neutral-100">
                        Ready to issue enrollment token for <span className="font-mono">{name.trim()}</span> ({selectedPlatform})
                      </p>
                      <p className="text-slate-600 dark:text-neutral-400">
                        Click <strong>Generate Enrollment Token</strong> below to create the connector record in{' '}
                        <span className="font-mono font-semibold">Pending</span> state and issue a one-time enrollment credential.
                      </p>
                    </div>
                  </div>
                  {errors.submit && (
                    <p className="mt-3 text-xs font-medium text-rose-600 dark:text-rose-400">
                      {errors.submit}
                    </p>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-950 dark:text-amber-200">
                    <div className="flex items-center gap-2 font-semibold">
                      <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                      One-Time Enrollment Credential — Copy Now
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed opacity-90">
                      {enrollmentResult.message} After you close this wizard, the full token can never be retrieved again.
                    </p>
                  </div>

                  <div className="rounded-md border border-slate-300 bg-slate-950 p-3.5 text-neutral-100 dark:border-neutral-700">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-mono uppercase tracking-wider text-neutral-400">
                        Single-Use Enrollment Token
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText('token', enrollmentResult.enrollmentToken)}
                        className="inline-flex items-center gap-1 rounded bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-200 hover:bg-neutral-700"
                      >
                        {copiedField === 'token' ? (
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
                    <code
                      data-testid="enrollment-token-value"
                      className="mt-1.5 block break-all font-mono text-xs text-amber-300 select-all"
                    >
                      {enrollmentResult.enrollmentToken}
                    </code>
                  </div>

                  <div className="grid grid-cols-3 gap-2.5 text-xs">
                    <div className="rounded-md border border-slate-200 bg-slate-50 p-2.5 dark:border-neutral-800 dark:bg-neutral-950">
                      <div className="text-[10px] uppercase text-slate-400">Connector ID</div>
                      <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                        {enrollmentResult.connector.id}
                      </div>
                    </div>
                    <div className="rounded-md border border-slate-200 bg-slate-50 p-2.5 dark:border-neutral-800 dark:bg-neutral-950">
                      <div className="text-[10px] uppercase text-slate-400">Token Prefix</div>
                      <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                        {enrollmentResult.tokenPrefix}...
                      </div>
                    </div>
                    <div className="rounded-md border border-slate-200 bg-slate-50 p-2.5 dark:border-neutral-800 dark:bg-neutral-950">
                      <div className="text-[10px] uppercase text-slate-400">Expires At</div>
                      <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-neutral-100">
                        {enrollmentResult.expiresAt.slice(11, 19)} UTC
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                    Step 4: Reference Installation & Service Commands
                  </h3>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-neutral-400">
                    Enroll the connector and register it as a background service on your host.
                  </p>
                </div>
                <div className="inline-flex rounded-md border border-slate-200 bg-slate-100 p-0.5 dark:border-neutral-800 dark:bg-neutral-950">
                  {(['Linux', 'Windows'] as const).map((osTab) => (
                    <button
                      key={osTab}
                      type="button"
                      onClick={() => setInstallTab(osTab)}
                      className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                        installTab === osTab
                          ? 'bg-white text-slate-900 shadow-2xs dark:bg-neutral-800 dark:text-neutral-100'
                          : 'text-slate-600 hover:text-slate-900 dark:text-neutral-400'
                      }`}
                    >
                      {osTab}
                    </button>
                  ))}
                </div>
              </div>

              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-950 dark:text-amber-200">
                <div className="flex items-center gap-2 font-semibold">
                  <Terminal className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                  Reference Command Examples (Phase 5 Control Plane Ready · Phase 7 Agent Binary Pending)
                </div>
                <p className="mt-1 text-[11px] leading-relaxed opacity-90">
                  {installExamples.notice} No fake download links are provided. You can test the enrollment and heartbeat API endpoints directly today or use the verification simulator in Step 5.
                </p>
              </div>

              {installTab === 'Linux' ? (
                <div className="space-y-3">
                  <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-mono text-neutral-400">
                        1. Linux Enrollment Command (Reference Example)
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText('linux-cmd', installExamples.linuxCommand)}
                        className="inline-flex items-center gap-1 rounded bg-neutral-800 px-2 py-0.5 text-[11px] text-neutral-200 hover:bg-neutral-700"
                      >
                        {copiedField === 'linux-cmd' ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-emerald-300">
                      {installExamples.linuxCommand}
                    </pre>
                  </div>

                  <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-mono text-neutral-400">
                        2. Linux systemd Service Management (Reference Example)
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText('linux-systemd', installExamples.linuxSystemd)}
                        className="inline-flex items-center gap-1 rounded bg-neutral-800 px-2 py-0.5 text-[11px] text-neutral-200 hover:bg-neutral-700"
                      >
                        {copiedField === 'linux-systemd' ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-sky-300">
                      {installExamples.linuxSystemd}
                    </pre>
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-mono text-neutral-400">
                        1. Windows PowerShell Enrollment (Reference Example)
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText('win-cmd', installExamples.windowsCommand)}
                        className="inline-flex items-center gap-1 rounded bg-neutral-800 px-2 py-0.5 text-[11px] text-neutral-200 hover:bg-neutral-700"
                      >
                        {copiedField === 'win-cmd' ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-emerald-300">
                      {installExamples.windowsCommand}
                    </pre>
                  </div>

                  <div className="rounded-md border border-slate-300 bg-slate-950 p-3 text-neutral-100 dark:border-neutral-800">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-mono text-neutral-400">
                        2. Windows Service Control Manager (Reference Example)
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText('win-svc', installExamples.windowsService)}
                        className="inline-flex items-center gap-1 rounded bg-neutral-800 px-2 py-0.5 text-[11px] text-neutral-200 hover:bg-neutral-700"
                      >
                        {copiedField === 'win-svc' ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] leading-relaxed text-sky-300">
                      {installExamples.windowsService}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          )}

          {step === 5 && liveConnector && (
            <div className="space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                  Step 5: Verify Registration & Heartbeat Status
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-neutral-400">
                  Connectors remain in <span className="font-mono font-semibold">Pending</span> status until the agent completes enrollment and sends a verified heartbeat.
                </p>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-neutral-800 dark:bg-neutral-950">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-bold text-slate-900 dark:text-neutral-100">
                        {liveConnector.name}
                      </span>
                      <span className="font-mono text-xs text-slate-500">
                        ({liveConnector.id})
                      </span>
                    </div>
                    <div className="mt-1 text-xs text-slate-500 dark:text-neutral-400">
                      {liveConnector.os || selectedOS} · {liveConnector.platform} · Heartbeat timeout:{' '}
                      {liveConnector.heartbeatTimeoutSec || 90}s
                    </div>
                  </div>
                  <ConnectorStatusLabel status={effectiveStatus} />
                </div>

                <div className="mt-4 grid grid-cols-2 gap-3 border-t border-slate-200 pt-3 text-xs sm:grid-cols-3 dark:border-neutral-800">
                  <div>
                    <div className="text-[10px] uppercase text-slate-400">Agent Version</div>
                    <div className="mt-0.5 font-mono text-slate-800 dark:text-neutral-200">
                      {liveConnector.version || 'Pending enrollment'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-slate-400">Last Heartbeat</div>
                    <div className="mt-0.5 font-mono text-slate-800 dark:text-neutral-200">
                      {liveConnector.lastHeartbeatAt
                        ? liveConnector.lastHeartbeatAt.replace('T', ' ').slice(0, 19)
                        : liveConnector.lastSeen}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-slate-400">Reported Host / IP</div>
                    <div className="mt-0.5 font-mono text-slate-800 dark:text-neutral-200">
                      {liveConnector.hostname
                        ? `${liveConnector.hostname} (${liveConnector.ipAddress})`
                        : liveConnector.ipAddress}
                    </div>
                  </div>
                </div>
              </div>

              {effectiveStatus === 'Pending' ? (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3.5 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-amber-800 dark:text-amber-300">
                    <Clock className="h-4 w-4 shrink-0" />
                    Awaiting First Agent Enrollment & Heartbeat
                  </div>
                  <p className="mt-1 text-slate-600 dark:text-neutral-400">
                    The connector record is persisted in your workspace. To test the{' '}
                    <span className="font-mono">Pending → Online</span> transition in this preview environment without running a physical daemon, you can trigger a simulated heartbeat below.
                  </p>
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void refreshBackendData()}
                      className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-200"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      Check Status
                    </button>
                    <button
                      type="button"
                      disabled={isSimulatingHeartbeat}
                      onClick={() => void handleSimulateHeartbeat()}
                      className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-500/25 dark:text-amber-300"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      {isSimulatingHeartbeat
                        ? 'Recording Heartbeat...'
                        : 'Simulate Agent Heartbeat (Demo Preview)'}
                    </button>
                  </div>
                </div>
              ) : (
                <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-xs text-emerald-950 dark:text-emerald-200">
                  <div className="flex items-center gap-2 font-semibold">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    Verified Agent Heartbeat Received — Connector Online
                  </div>
                  <p className="mt-1 text-[11px] opacity-90">
                    Connector <span className="font-mono font-semibold">{liveConnector.name}</span> reported a valid heartbeat and is ready to be bound to organization tunnels.
                  </p>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-5 py-3.5 dark:border-neutral-800 dark:bg-neutral-950">
          <div>
            {step > 1 && step < 5 && (
              <button
                key={`back-step-${step}`}
                type="button"
                onClick={() => setStep((prev) => (prev > 1 ? ((prev - 1) as 1 | 2 | 3 | 4 | 5) : prev))}
                className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300 dark:hover:bg-neutral-800"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Back
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              key="cancel-wizard-btn"
              type="button"
              onClick={onClose}
              className="rounded-md px-3 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-200/70 dark:text-neutral-400 dark:hover:bg-neutral-800"
            >
              {step === 5 ? 'Close' : 'Cancel'}
            </button>

            {step === 1 && (
              <button
                key="next-step-1"
                type="button"
                onClick={handleNextFromStep1}
                className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
              >
                Continue to OS Selection
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            )}

            {step === 2 && (
              <button
                key="next-step-2"
                type="button"
                onClick={handleNextFromStep2}
                className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
              >
                Continue to Credential
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            )}

            {step === 3 && !enrollmentResult && (
              <button
                key="generate-token-step-3"
                type="button"
                disabled={isSubmitting}
                onClick={() => void handleGenerateToken()}
                className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {isSubmitting ? 'Generating...' : 'Generate Enrollment Token'}
              </button>
            )}

            {step === 3 && enrollmentResult && (
              <button
                key="next-step-3"
                type="button"
                onClick={() => setStep(4)}
                className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
              >
                View Install Instructions
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            )}

            {step === 4 && (
              <button
                key="next-step-4"
                type="button"
                onClick={() => setStep(5)}
                className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
              >
                Verify Registration Status
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            )}

            {step === 5 && liveConnector && (
              <button
                key="finish-step-5"
                type="button"
                onClick={() => {
                  onClose();
                  onNavigate?.(`/app/connectors/${liveConnector.id}`);
                }}
                className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
              >
                Open Connector Details
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
