import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Globe,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import type { DomainDetail, DomainVerifyResult } from '../../types';
import { validateDomainInput } from '../../utils/domainManagement';
import { Button, HonestNote } from '../../components/ui/Primitives';
import { Modal } from '../../components/ui/Modal';

interface AddDomainModalProps {
  open: boolean;
  onClose: () => void;
  onOpenDomain?: (domainId: string) => void;
}

const STEPS = [
  { id: 1 as const, label: 'Domain Info', icon: Globe },
  { id: 2 as const, label: 'TXT Record', icon: ShieldCheck },
  { id: 3 as const, label: 'Verify', icon: CheckCircle2 },
];

const DNS_PROVIDER_CHOICES = [
  'Manual Customer DNS',
  'External Registrar (Manual)',
  'Cloud / Authoritative DNS (Manual Instructions)',
];

export const AddDomainModal: React.FC<AddDomainModalProps> = ({
  open,
  onClose,
  onOpenDomain,
}) => {
  const { activeOrg, createDomain, verifyDomain, addToast } = useAppState();
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [domainName, setDomainName] = useState('');
  const [dnsProvider, setDnsProvider] = useState(DNS_PROVIDER_CHOICES[0]);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [createdDetail, setCreatedDetail] = useState<DomainDetail | null>(null);
  const [verifyResult, setVerifyResult] = useState<DomainVerifyResult | null>(null);

  useEffect(() => {
    if (!open) return;
    setStep(1);
    setDomainName('');
    setDnsProvider(DNS_PROVIDER_CHOICES[0]);
    setError('');
    setSubmitting(false);
    setVerifying(false);
    setCreatedDetail(null);
    setVerifyResult(null);
  }, [open]);

  const copyValue = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      addToast({ title: `${label} copied`, variant: 'info' });
    } catch {
      addToast({ title: `Copy ${label} manually`, variant: 'info' });
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateDomainInput(domainName);
    if (!check.valid) {
      setError(check.error || 'Enter a valid domain name.');
      return;
    }
    setError('');
    setSubmitting(true);
    try {
      const detail = await createDomain({
        domainName: check.normalized,
        dnsProvider,
      });
      if (!detail) return;
      setCreatedDetail(detail);
      setStep(2);
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyCheck = async () => {
    if (!createdDetail) return;
    setVerifying(true);
    try {
      const res = await verifyDomain(createdDetail.domain.id, false);
      if (res) {
        setVerifyResult(res);
      }
    } finally {
      setVerifying(false);
    }
  };

  const challenge = createdDetail?.activeChallenge;
  const txtHost =
    challenge?.recordName ||
    (createdDetail ? `_mcqueenlink-verification.${createdDetail.domain.domainName}` : '');
  const txtValue =
    challenge?.challengeValue || createdDetail?.domain.verificationToken || '';

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add Owned Domain"
      description={`Register a custom domain in ${activeOrg.name} and verify ownership via DNS TXT.`}
      maxWidthClass="max-w-2xl"
    >
      <nav aria-label="Add domain steps" className="mb-6">
        <ol className="grid grid-cols-3 gap-2">
          {STEPS.map((item) => {
            const Icon = item.icon;
            const current = step === item.id;
            const done = step > item.id || (item.id === 3 && Boolean(verifyResult?.verified));
            return (
              <li key={item.id}>
                <div
                  className={`flex items-center justify-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium ${
                    current
                      ? 'border-orange-500/70 bg-orange-500/10 text-orange-700 dark:text-amber-300'
                      : done
                        ? 'border-emerald-500/40 bg-emerald-500/5 text-emerald-700 dark:text-emerald-400'
                        : 'border-slate-200 dark:border-slate-800 text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {done ? <Check className="w-3.5 h-3.5 shrink-0" /> : <Icon className="w-3.5 h-3.5 shrink-0" />}
                  <span>{item.label}</span>
                </div>
              </li>
            );
          })}
        </ol>
      </nav>

      {step === 1 && (
        <form onSubmit={handleRegister} className="space-y-4" noValidate>
          <div>
            <label
              htmlFor="add-domain-name"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Domain Name
            </label>
            <input
              id="add-domain-name"
              type="text"
              value={domainName}
              onChange={(e) => {
                setDomainName(e.target.value);
                setError('');
              }}
              placeholder="services.yourdomain.org"
              autoFocus
              className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
            />
            {error && <p className="mt-1.5 text-xs text-rose-600 dark:text-rose-400">{error}</p>}
          </div>

          <div>
            <label
              htmlFor="add-domain-provider"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
            >
              DNS Management Mode
            </label>
            <select
              id="add-domain-provider"
              value={dnsProvider}
              onChange={(e) => setDnsProvider(e.target.value)}
              className="w-full h-10 px-3 rounded-lg bg-white dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-500/70"
            >
              {DNS_PROVIDER_CHOICES.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>

          <HonestNote>
            MCQUEENLINK generates a unique single-purpose TXT challenge token and verifies
            ownership with a real DNS lookup. Your external DNS zone is never modified automatically
            unless a provider integration is configured on the server.
          </HonestNote>

          <div className="flex justify-end gap-2 pt-3 border-t border-slate-200 dark:border-slate-800">
            <Button variant="secondary" onClick={onClose} disabled={submitting}>
              Cancel
            </Button>
            <Button type="submit" disabled={submitting}>
              <span>{submitting ? 'Generating Challenge...' : 'Continue to TXT Challenge'}</span>
              <ArrowRight className="w-4 h-4" />
            </Button>
          </div>
        </form>
      )}

      {step === 2 && createdDetail && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#141E33] p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-slate-900 dark:text-white">
                Publish this TXT Record at your DNS Provider
              </span>
              <span className="font-mono text-amber-700 dark:text-amber-300">
                {createdDetail.domain.status}
              </span>
            </div>

            <div className="space-y-2">
              <div>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">Record Name / Host</span>
                <div className="mt-1 flex items-center justify-between gap-2 rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-700 px-3 py-2">
                  <code className="font-mono text-slate-900 dark:text-slate-100 break-all">
                    {txtHost}
                  </code>
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label="Copy verification TXT hostname"
                    onClick={() => void copyValue(txtHost, 'TXT hostname')}
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>

              <div>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">Record Type &amp; Value</span>
                <div className="mt-1 flex items-center justify-between gap-2 rounded-lg bg-white dark:bg-[#0E1628] border border-slate-200 dark:border-slate-700 px-3 py-2">
                  <code className="font-mono text-cyan-700 dark:text-cyan-300 break-all">
                    TXT {txtValue}
                  </code>
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label="Copy verification TXT token value"
                    onClick={() => void copyValue(txtValue, 'TXT verification value')}
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>
            </div>

            {challenge?.expiresAt && (
              <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Challenge expires: {challenge.expiresAt.replace('T', ' ').slice(0, 19)} UTC · TTL 300s recommended
              </p>
            )}
          </div>

          <div className="flex items-center justify-between gap-2 pt-3 border-t border-slate-200 dark:border-slate-800">
            <Button
              variant="secondary"
              onClick={() => {
                onClose();
                onOpenDomain?.(createdDetail.domain.id);
              }}
            >
              Verify Later &amp; Open Details
            </Button>
            <Button onClick={() => setStep(3)}>
              <span>Check Ownership Now</span>
              <ArrowRight className="w-4 h-4" />
            </Button>
          </div>
        </div>
      )}

      {step === 3 && createdDetail && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#141E33] p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="font-mono font-bold text-sm text-slate-900 dark:text-white">
                  {createdDetail.domain.domainName}
                </p>
                <p className="mt-0.5 text-slate-500 dark:text-slate-400">
                  Target TXT: <code className="font-mono">{txtHost}</code>
                </p>
              </div>
              <Button size="sm" onClick={() => void handleVerifyCheck()} disabled={verifying}>
                <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
                <span>{verifying ? 'Checking DNS...' : 'Run Verification Check'}</span>
              </Button>
            </div>

            {verifyResult ? (
              <div
                className={`rounded-lg border p-3 ${
                  verifyResult.verified
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-900 dark:text-emerald-200'
                    : 'border-amber-500/40 bg-amber-500/10 text-amber-950 dark:text-amber-200'
                }`}
              >
                <div className="flex items-start gap-2">
                  {verifyResult.verified ? (
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                  )}
                  <div className="space-y-1">
                    <p className="font-semibold">{verifyResult.message}</p>
                    <p className="font-mono text-[11px]">
                      Observed TXT records:{' '}
                      {verifyResult.recordsObserved.length > 0
                        ? verifyResult.recordsObserved.join(', ')
                        : 'None returned for this hostname'}
                    </p>
                  </div>
                </div>
              </div>
            ) : (
              <p className="text-slate-600 dark:text-slate-300">
                Click <strong>Run Verification Check</strong> after saving the TXT record at your DNS
                registrar, or finish now and verify from the domain details page once propagation completes.
              </p>
            )}
          </div>

          <div className="flex items-center justify-between gap-2 pt-3 border-t border-slate-200 dark:border-slate-800">
            <Button variant="secondary" onClick={() => setStep(2)}>
              <ArrowLeft className="w-4 h-4" />
              <span>Back to TXT Record</span>
            </Button>
            <div className="flex items-center gap-2">
              <Button variant="ghost" onClick={onClose}>
                Close
              </Button>
              <Button
                onClick={() => {
                  onClose();
                  onOpenDomain?.(createdDetail.domain.id);
                }}
              >
                Open Domain Details
              </Button>
            </div>
          </div>
        </div>
      )}
    </Modal>
  );
};
