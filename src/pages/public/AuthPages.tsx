import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  MailCheck,
  ShieldCheck,
} from 'lucide-react';
import { useRouter } from '../../contexts/RouterContext';
import { useAuth } from '../../contexts/AuthContext';
import { useAppState } from '../../contexts/AppStateContext';
import { ApiClientError } from '../../services/apiClient';
import {
  evaluatePasswordStrength,
  isValidEmail,
  validateRegistrationInput,
  validateResetPasswordInput,
} from '../../utils/validators';
import { parseSafeNextPath } from '../../utils/authGuard';
import { Button, Panel } from '../../components/ui/Primitives';
import type { RegisterResult } from '../../types';

// Shared Password Strength Meter UI
const PasswordStrengthMeter: React.FC<{ password: string }> = ({ password }) => {
  const evaluation = useMemo(() => evaluatePasswordStrength(password), [password]);
  const barColors: Record<number, string> = {
    0: 'bg-slate-200 dark:bg-slate-800',
    1: 'bg-rose-500',
    2: 'bg-amber-500',
    3: 'bg-cyan-500',
    4: 'bg-emerald-500',
  };
  const labelColors: Record<number, string> = {
    0: 'text-slate-500 dark:text-slate-400',
    1: 'text-rose-600 dark:text-rose-400',
    2: 'text-amber-600 dark:text-amber-400',
    3: 'text-cyan-600 dark:text-cyan-400',
    4: 'text-emerald-600 dark:text-emerald-400',
  };

  return (
    <div className="mt-2 space-y-2" aria-live="polite">
      <div className="flex items-center justify-between text-xs">
        <span className="text-slate-500 dark:text-slate-400">Password strength</span>
        <span className={`font-semibold ${labelColors[evaluation.score]}`}>
          {evaluation.label}
        </span>
      </div>
      <div className="grid grid-cols-4 gap-1.5" role="progressbar" aria-valuenow={evaluation.score} aria-valuemin={0} aria-valuemax={4}>
        {[1, 2, 3, 4].map((seg) => (
          <div
            key={seg}
            className={`h-1.5 rounded-full transition-colors ${
              evaluation.score >= seg ? barColors[evaluation.score] : 'bg-slate-200 dark:bg-slate-800'
            }`}
          />
        ))}
      </div>
      <ul className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
        <li className={evaluation.checks.minLength ? 'text-emerald-600 dark:text-emerald-400' : ''}>
          {evaluation.checks.minLength ? '✓' : '·'} 10+ characters
        </li>
        <li className={evaluation.checks.hasUpper ? 'text-emerald-600 dark:text-emerald-400' : ''}>
          {evaluation.checks.hasUpper ? '✓' : '·'} Uppercase letter
        </li>
        <li className={evaluation.checks.hasLower ? 'text-emerald-600 dark:text-emerald-400' : ''}>
          {evaluation.checks.hasLower ? '✓' : '·'} Lowercase letter
        </li>
        <li className={evaluation.checks.hasDigit ? 'text-emerald-600 dark:text-emerald-400' : ''}>
          {evaluation.checks.hasDigit ? '✓' : '·'} Number (0–9)
        </li>
      </ul>
    </div>
  );
};

// Shared Auth Layout Shell
const AuthShell: React.FC<{
  eyebrow: string;
  title: string;
  subtitle: string;
  children: React.ReactNode;
}> = ({ eyebrow, title, subtitle, children }) => (
  <div className="max-w-lg mx-auto px-4 sm:px-6 py-12 lg:py-16">
    <div className="mb-6">
      <p className="text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
        {eyebrow}
      </p>
      <h1 className="mt-2 font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
        {title}
      </h1>
      <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">{subtitle}</p>
    </div>
    {children}
  </div>
);

const ServiceUnavailableBanner: React.FC = () => (
  <div
    role="alert"
    className="mb-5 p-3.5 rounded-xl border border-amber-400/50 dark:border-amber-500/35 bg-amber-50/80 dark:bg-amber-500/[0.07] text-xs text-amber-950 dark:text-amber-200"
  >
    <div className="flex items-start gap-2">
      <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
      <p className="leading-relaxed">
        <strong>Service temporarily unavailable.</strong> Unable to connect to the MCQUEENLINK
        authentication service right now. Please try again in a few moments.
      </p>
    </div>
  </div>
);

// ============================================================================
// /login — Customer Authentication (Argon2id + In-Memory JWT + HttpOnly Cookie)
// ============================================================================
export const LoginPage: React.FC = () => {
  const { navigate, search } = useRouter();
  const { backendConfigured, login } = useAuth();
  const { addToast } = useAppState();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [needsVerification, setNeedsVerification] = useState(false);

  const nextPath = useMemo(() => parseSafeNextPath(search, '/app/overview'), [search]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNeedsVerification(false);

    if (!isValidEmail(email)) {
      setError('Enter a valid email address.');
      return;
    }
    if (!password) {
      setError('Enter your password.');
      return;
    }

    setSubmitting(true);
    try {
      const session = await login(email.trim(), password);
      addToast({
        title: `Welcome back, ${session.user.name}`,
        description: 'You are signed in to your MCQUEENLINK workspace.',
        variant: 'success',
      });
      navigate(nextPath);
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.code === 'EMAIL_NOT_VERIFIED') {
          setNeedsVerification(true);
        }
        setError(err.message);
      } else {
        setError('Unable to sign in right now. Please try again shortly.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      eyebrow="MCQUEENLINK Account"
      title="Sign in to your workspace"
      subtitle="Access your tunnels, connectors, domains, and team workspaces."
    >
      <Panel className="p-6 sm:p-7">
        {!backendConfigured && <ServiceUnavailableBanner />}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Email Address
            </label>
            <input
              id="login-email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                setError('');
              }}
              placeholder="you@example.com"
              className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
            />
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label htmlFor="login-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Password
              </label>
              <button
                type="button"
                onClick={() => navigate('/forgot-password')}
                className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
              >
                Forgot password?
              </button>
            </div>
            <div className="relative mt-1.5">
              <input
                id="login-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setError('');
                }}
                placeholder="Enter your password"
                className="w-full pl-3.5 pr-10 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-700 dark:text-rose-300 space-y-2">
              <p>{error}</p>
              {needsVerification && (
                <button
                  type="button"
                  onClick={() => navigate('/verify-email')}
                  className="font-semibold text-orange-600 dark:text-amber-300 hover:underline cursor-pointer"
                >
                  Verify your email address now →
                </button>
              )}
            </div>
          )}

          <Button type="submit" disabled={submitting} className="w-full py-2.5">
            {submitting ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Signing in...</span>
              </>
            ) : (
              <>
                <Lock className="w-4 h-4" />
                <span>Sign In</span>
              </>
            )}
          </Button>
        </form>

        <div className="mt-5 pt-5 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span>
            New to MCQUEENLINK?{' '}
            <button
              type="button"
              onClick={() => navigate('/register')}
              className="text-orange-600 dark:text-orange-400 font-semibold hover:underline cursor-pointer"
            >
              Create free account
            </button>
          </span>
          <button
            type="button"
            onClick={() => navigate('/verify-email')}
            className="text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer text-left sm:text-right"
          >
            Have a verification token?
          </button>
        </div>
      </Panel>
    </AuthShell>
  );
};

// ============================================================================
// /register — Free Account & Personal Workspace Registration
// ============================================================================
export const RegisterPage: React.FC = () => {
  const { navigate } = useRouter();
  const { backendConfigured, register } = useAuth();
  const { addToast } = useAppState();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [workspaceName, setWorkspaceName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [acceptTerms, setAcceptTerms] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<RegisterResult | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');

    const check = validateRegistrationInput({
      fullName,
      email,
      password,
      confirmPassword,
      workspaceName,
      acceptTerms,
    });
    if (!check.valid) {
      setFieldErrors(check.errors);
      return;
    }

    setFieldErrors({});
    setSubmitting(true);
    try {
      const regResult = await register({
        fullName: fullName.trim(),
        email: email.trim(),
        password,
        confirmPassword,
        workspaceName: workspaceName.trim() || undefined,
        acceptTerms,
      });
      setResult(regResult);
      addToast({
        title: 'Account & workspace created',
        description: regResult.emailVerificationRequired
          ? 'Verify your email address to activate sign-in.'
          : 'You can sign in immediately.',
        variant: 'success',
      });
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.field) {
          setFieldErrors({ [err.field]: err.message });
        } else {
          setFormError(err.message);
        }
      } else {
        setFormError('Unable to complete registration right now. Please try again shortly.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      eyebrow="100% Free Public Platform · Zero Credit Card"
      title="Create your free account"
      subtitle="Register once to create your personal workspace, connect your machines, and publish secure tunnels."
    >
      <Panel className="p-6 sm:p-7">
        {result ? (
          <div className="space-y-5">
            <div className="flex items-start gap-3 p-4 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-300/70 dark:border-emerald-500/30">
              <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="text-sm">
                <p className="font-semibold text-emerald-950 dark:text-emerald-200">
                  Workspace &ldquo;{result.organization.name}&rdquo; Provisioned
                </p>
                <p className="mt-1 text-emerald-900/90 dark:text-emerald-200/85">
                  {result.message}
                </p>
              </div>
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs p-4 rounded-xl bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Account Email</dt>
                <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white">{result.user.email}</dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Assigned Role</dt>
                <dd className="mt-0.5 font-mono font-semibold text-cyan-700 dark:text-cyan-400">{result.user.role}</dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Workspace Plan</dt>
                <dd className="mt-0.5 font-semibold text-slate-900 dark:text-white">{result.organization.plan}</dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Workspace Slug</dt>
                <dd className="mt-0.5 font-mono text-slate-700 dark:text-slate-300">{result.organization.slug}</dd>
              </div>
            </dl>

            {result.devVerificationToken && (
              <div className="p-3.5 rounded-xl bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-300/60 dark:border-cyan-500/30 text-xs space-y-2">
                <p className="font-semibold text-cyan-950 dark:text-cyan-200">
                  Local Development Verification Token (APP_ENV=development)
                </p>
                <p className="font-mono break-all text-cyan-900 dark:text-cyan-100">
                  {result.devVerificationToken}
                </p>
                <Button
                  size="sm"
                  onClick={() =>
                    navigate(`/verify-email?token=${encodeURIComponent(result.devVerificationToken || '')}`)
                  }
                >
                  <span>Verify Email Now</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Button>
              </div>
            )}

            <div className="flex flex-wrap gap-3">
              {result.emailVerificationRequired && !result.devVerificationToken && (
                <Button onClick={() => navigate('/verify-email')}>
                  <MailCheck className="w-4 h-4" />
                  <span>Enter Verification Token</span>
                </Button>
              )}
              <Button variant="secondary" onClick={() => navigate('/login')}>
                Go to Sign In
              </Button>
            </div>
          </div>
        ) : (
          <>
            {!backendConfigured && <ServiceUnavailableBanner />}

            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              <div>
                <label htmlFor="reg-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Full Name
                </label>
                <input
                  id="reg-name"
                  type="text"
                  autoComplete="name"
                  value={fullName}
                  onChange={(e) => {
                    setFullName(e.target.value);
                    setFieldErrors((prev) => ({ ...prev, fullName: '' }));
                  }}
                  placeholder="Alex Mercer"
                  className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                />
                {fieldErrors.fullName && (
                  <p className="mt-1 text-xs text-rose-500">{fieldErrors.fullName}</p>
                )}
              </div>

              <div>
                <label htmlFor="reg-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Email Address
                </label>
                <input
                  id="reg-email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    setFieldErrors((prev) => ({ ...prev, email: '' }));
                  }}
                  placeholder="you@example.com"
                  className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                />
                {fieldErrors.email && (
                  <p className="mt-1 text-xs text-rose-500">{fieldErrors.email}</p>
                )}
              </div>

              <div>
                <label htmlFor="reg-workspace" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Personal Workspace / Organization Name{' '}
                  <span className="text-slate-400 font-normal">(optional)</span>
                </label>
                <input
                  id="reg-workspace"
                  type="text"
                  value={workspaceName}
                  onChange={(e) => {
                    setWorkspaceName(e.target.value);
                    setFieldErrors((prev) => ({ ...prev, workspaceName: '' }));
                  }}
                  placeholder="Defaults to your personal workspace"
                  className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                />
                {fieldErrors.workspaceName && (
                  <p className="mt-1 text-xs text-rose-500">{fieldErrors.workspaceName}</p>
                )}
              </div>

              <div>
                <label htmlFor="reg-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Password
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="reg-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setFieldErrors((prev) => ({ ...prev, password: '' }));
                    }}
                    placeholder="Minimum 10 characters with uppercase, lowercase, number"
                    className="w-full pl-3.5 pr-10 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                <PasswordStrengthMeter password={password} />
                {fieldErrors.password && (
                  <p className="mt-1 text-xs text-rose-500">{fieldErrors.password}</p>
                )}
              </div>

              <div>
                <label htmlFor="reg-confirm-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Confirm Password
                </label>
                <input
                  id="reg-confirm-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => {
                    setConfirmPassword(e.target.value);
                    setFieldErrors((prev) => ({ ...prev, confirmPassword: '' }));
                  }}
                  placeholder="Re-enter your password"
                  className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                />
                {fieldErrors.confirmPassword && (
                  <p className="mt-1 text-xs text-rose-500">{fieldErrors.confirmPassword}</p>
                )}
              </div>

              <div className="pt-1">
                <label className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                  <input
                    id="reg-terms"
                    type="checkbox"
                    checked={acceptTerms}
                    onChange={(e) => {
                      setAcceptTerms(e.target.checked);
                      setFieldErrors((prev) => ({ ...prev, acceptTerms: '' }));
                    }}
                    className="mt-0.5 rounded border-slate-400 accent-orange-500"
                  />
                  <span>
                    I accept the MCQUEENLINK{' '}
                    <button
                      type="button"
                      onClick={() => navigate('/fair-use')}
                      className="text-orange-600 dark:text-orange-400 font-semibold hover:underline cursor-pointer"
                    >
                      Free &amp; Fair Use Policy
                    </button>
                    , Terms of Service, and Privacy Policy.
                  </span>
                </label>
                {fieldErrors.acceptTerms && (
                  <p className="mt-1 text-xs text-rose-500">{fieldErrors.acceptTerms}</p>
                )}
              </div>

              {formError && (
                <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
                  {formError}
                </div>
              )}

              <Button type="submit" disabled={submitting} className="w-full py-2.5">
                {submitting ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Creating account &amp; workspace...</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-4 h-4" />
                    <span>Create Free Account</span>
                  </>
                )}
              </Button>
            </form>

            <p className="mt-5 pt-5 border-t border-slate-200 dark:border-slate-800 text-xs text-center text-slate-500 dark:text-slate-400">
              Already have an account?{' '}
              <button
                type="button"
                onClick={() => navigate('/login')}
                className="text-orange-600 dark:text-orange-400 font-semibold hover:underline cursor-pointer"
              >
                Sign in
              </button>
            </p>
          </>
        )}
      </Panel>
    </AuthShell>
  );
};

// ============================================================================
// /forgot-password — Non-Enumerating Password Reset Request
// ============================================================================
export const ForgotPasswordPage: React.FC = () => {
  const { navigate } = useRouter();
  const { backendConfigured, forgotPassword } = useAuth();

  const [email, setEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [submittedMsg, setSubmittedMsg] = useState('');
  const [devResetToken, setDevResetToken] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!isValidEmail(email)) {
      setError('Enter a valid email address.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await forgotPassword(email.trim());
      setSubmittedMsg(res.message);
      setDevResetToken(res.devResetToken || '');
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to submit password reset request right now. Please try again shortly.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      eyebrow="Account Recovery"
      title="Forgot your password?"
      subtitle="Enter your account email to request a time-limited single-use password reset token."
    >
      <Panel className="p-6 sm:p-7">
        {!backendConfigured && <ServiceUnavailableBanner />}

        {submittedMsg ? (
          <div className="space-y-4">
            <div className="flex items-start gap-3 p-4 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-300/70 dark:border-emerald-500/30 text-sm text-emerald-950 dark:text-emerald-200">
              <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
              <p>{submittedMsg}</p>
            </div>

            {devResetToken && (
              <div className="p-3.5 rounded-xl bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-300/60 dark:border-cyan-500/30 text-xs space-y-2">
                <p className="font-semibold text-cyan-950 dark:text-cyan-200">
                  Local Development Reset Token (APP_ENV=development)
                </p>
                <p className="font-mono break-all text-cyan-900 dark:text-cyan-100">{devResetToken}</p>
                <Button
                  size="sm"
                  onClick={() => navigate(`/reset-password?token=${encodeURIComponent(devResetToken)}`)}
                >
                  Continue to Reset Password
                </Button>
              </div>
            )}

            <div className="flex flex-wrap gap-3">
              {!devResetToken && (
                <Button onClick={() => navigate('/reset-password')}>
                  Enter Reset Token
                </Button>
              )}
              <Button variant="secondary" onClick={() => navigate('/login')}>
                Back to Sign In
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div>
              <label htmlFor="forgot-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Account Email Address
              </label>
              <input
                id="forgot-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  setError('');
                }}
                placeholder="you@example.com"
                className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
            </div>

            {error && (
              <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
                {error}
              </div>
            )}

            <Button type="submit" disabled={submitting} className="w-full py-2.5">
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Sending reset instructions...</span>
                </>
              ) : (
                <>
                  <KeyRound className="w-4 h-4" />
                  <span>Request Password Reset</span>
                </>
              )}
            </Button>

            <div className="pt-2 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={() => navigate('/login')}
                className="text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
              >
                ← Back to Sign In
              </button>
              <button
                type="button"
                onClick={() => navigate('/reset-password')}
                className="hover:underline cursor-pointer"
              >
                Already have a token?
              </button>
            </div>
          </form>
        )}
      </Panel>
    </AuthShell>
  );
};

// ============================================================================
// /reset-password — Complete Password Reset with Single-Use Token
// ============================================================================
export const ResetPasswordPage: React.FC = () => {
  const { navigate, search } = useRouter();
  const { backendConfigured, resetPassword } = useAuth();
  const { addToast } = useAppState();

  const initialToken = useMemo(() => {
    const params = new URLSearchParams(search);
    return (params.get('token') || '').trim();
  }, [search]);

  const [token, setToken] = useState(initialToken);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [doneMessage, setDoneMessage] = useState('');

  useEffect(() => {
    if (initialToken) {
      setToken(initialToken);
    }
  }, [initialToken]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');

    const check = validateResetPasswordInput({ token, password, confirmPassword });
    if (!check.valid) {
      setFieldErrors(check.errors);
      return;
    }

    setFieldErrors({});
    setSubmitting(true);
    try {
      const res = await resetPassword({
        token: token.trim(),
        password,
        confirmPassword,
      });
      setDoneMessage(res.message);
      addToast({
        title: 'Password updated',
        description: 'All prior refresh sessions were revoked. Sign in with your new password.',
        variant: 'success',
      });
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.field) {
          setFieldErrors({ [err.field]: err.message });
        } else {
          setFormError(err.message);
        }
      } else {
        setFormError('Unable to reset your password right now. Please try again shortly.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      eyebrow="Account Recovery"
      title="Set a new password"
      subtitle="Completing a password reset immediately signs out all existing sessions across devices."
    >
      <Panel className="p-6 sm:p-7">
        {!backendConfigured && <ServiceUnavailableBanner />}

        {doneMessage ? (
          <div className="space-y-4">
            <div className="flex items-start gap-3 p-4 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-300/70 dark:border-emerald-500/30 text-sm text-emerald-950 dark:text-emerald-200">
              <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
              <p>{doneMessage}</p>
            </div>
            <Button onClick={() => navigate('/login')} className="w-full">
              Sign In with New Password
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div>
              <label htmlFor="reset-token" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Reset Token
              </label>
              <input
                id="reset-token"
                type="text"
                value={token}
                onChange={(e) => {
                  setToken(e.target.value);
                  setFieldErrors((prev) => ({ ...prev, token: '' }));
                }}
                placeholder="Paste your single-use password reset token"
                className="mt-1.5 w-full px-3.5 py-2.5 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
              {fieldErrors.token && <p className="mt-1 text-xs text-rose-500">{fieldErrors.token}</p>}
            </div>

            <div>
              <label htmlFor="reset-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                New Password
              </label>
              <input
                id="reset-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setFieldErrors((prev) => ({ ...prev, password: '' }));
                }}
                placeholder="Minimum 10 characters with uppercase, lowercase, number"
                className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
              <PasswordStrengthMeter password={password} />
              {fieldErrors.password && <p className="mt-1 text-xs text-rose-500">{fieldErrors.password}</p>}
            </div>

            <div>
              <label htmlFor="reset-confirm" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Confirm New Password
              </label>
              <input
                id="reset-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  setFieldErrors((prev) => ({ ...prev, confirmPassword: '' }));
                }}
                placeholder="Re-enter your new password"
                className="mt-1.5 w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
              {fieldErrors.confirmPassword && (
                <p className="mt-1 text-xs text-rose-500">{fieldErrors.confirmPassword}</p>
              )}
            </div>

            {formError && (
              <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
                {formError}
              </div>
            )}

            <Button type="submit" disabled={submitting} className="w-full py-2.5">
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Updating password...</span>
                </>
              ) : (
                <span>Update Password</span>
              )}
            </Button>

            <div className="pt-2 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={() => navigate('/forgot-password')}
                className="text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
              >
                Need a new reset token?
              </button>
              <button
                type="button"
                onClick={() => navigate('/login')}
                className="hover:underline cursor-pointer"
              >
                Back to Sign In
              </button>
            </div>
          </form>
        )}
      </Panel>
    </AuthShell>
  );
};

// ============================================================================
// /verify-email — Single-Use Email Verification Workflow
// ============================================================================
export const VerifyEmailPage: React.FC = () => {
  const { navigate, search } = useRouter();
  const { backendConfigured, verifyEmail } = useAuth();
  const { addToast } = useAppState();

  const initialToken = useMemo(() => {
    const params = new URLSearchParams(search);
    return (params.get('token') || '').trim();
  }, [search]);

  const [token, setToken] = useState(initialToken);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [verifiedEmail, setVerifiedEmail] = useState('');
  const autoTriedRef = useRef(false);

  const runVerification = async (rawToken: string) => {
    const trimmed = rawToken.trim();
    if (trimmed.length < 16) {
      setError('Enter a valid email verification token.');
      return;
    }
    setError('');
    setSubmitting(true);
    try {
      const res = await verifyEmail(trimmed);
      setVerifiedEmail(res.email);
      addToast({
        title: 'Email address verified',
        description: 'Your account is ready to sign in.',
        variant: 'success',
      });
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to verify your email right now. Please try again shortly.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  useEffect(() => {
    if (initialToken && backendConfigured && !autoTriedRef.current) {
      autoTriedRef.current = true;
      void runVerification(initialToken);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialToken, backendConfigured]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runVerification(token);
  };

  return (
    <AuthShell
      eyebrow="Account Activation"
      title="Verify your email address"
      subtitle="Enter your verification token to activate sign-in for your MCQUEENLINK account."
    >
      <Panel className="p-6 sm:p-7">
        {!backendConfigured && <ServiceUnavailableBanner />}

        {verifiedEmail ? (
          <div className="space-y-4">
            <div className="flex items-start gap-3 p-4 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-300/70 dark:border-emerald-500/30 text-sm text-emerald-950 dark:text-emerald-200">
              <MailCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <p className="font-semibold">Email Verified Successfully</p>
                <p className="mt-1">
                  <span className="font-mono text-xs">{verifiedEmail}</span> is now verified. You
                  can sign in to access your personal workspace.
                </p>
              </div>
            </div>
            <Button onClick={() => navigate('/login')} className="w-full">
              <span>Continue to Sign In</span>
              <ArrowRight className="w-4 h-4" />
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div>
              <label htmlFor="verify-token" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Email Verification Token
              </label>
              <input
                id="verify-token"
                type="text"
                value={token}
                onChange={(e) => {
                  setToken(e.target.value);
                  setError('');
                }}
                placeholder="Paste your single-use verification token"
                className="mt-1.5 w-full px-3.5 py-2.5 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
              />
            </div>

            {error && (
              <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
                {error}
              </div>
            )}

            <Button type="submit" disabled={submitting} className="w-full py-2.5">
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Verifying token...</span>
                </>
              ) : (
                <>
                  <MailCheck className="w-4 h-4" />
                  <span>Verify Email Address</span>
                </>
              )}
            </Button>

            <div className="pt-2 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={() => navigate('/login')}
                className="text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
              >
                ← Back to Sign In
              </button>
              <button
                type="button"
                onClick={() => navigate('/register')}
                className="hover:underline cursor-pointer"
              >
                Create new account
              </button>
            </div>
          </form>
        )}
      </Panel>
    </AuthShell>
  );
};
