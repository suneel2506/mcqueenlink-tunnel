import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  CircleSlash,
  Clock,
  Info,
  Link2Off,
  Loader2,
  Play,
  Square,
  WifiOff,
  X,
  XCircle,
} from 'lucide-react';
import type {
  ConnectorStatus,
  ToastMessage,
  TunnelDesiredState,
  TunnelObservedState,
  TunnelStatus,
} from '../../types';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'cyan';
  size?: 'sm' | 'md' | 'lg';
}

export const Button: React.FC<ButtonProps> = ({
  variant = 'primary',
  size = 'md',
  className = '',
  type = 'button',
  ...props
}) => {
  const base =
    'inline-flex items-center justify-center gap-2 font-medium rounded-lg transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-500/80 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-[#070B14] disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0 cursor-pointer';

  const variants: Record<NonNullable<ButtonProps['variant']>, string> = {
    primary:
      'bg-gradient-to-r from-orange-500 to-amber-500 hover:from-orange-400 hover:to-amber-400 text-slate-950 font-semibold shadow-xs',
    cyan: 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold shadow-xs',
    secondary:
      'bg-white dark:bg-[#131E35] text-slate-800 dark:text-slate-100 border border-slate-300 dark:border-slate-700/80 hover:bg-slate-100 dark:hover:bg-[#192642]',
    ghost:
      'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800/70',
    danger: 'bg-rose-600 hover:bg-rose-700 text-white font-semibold',
  };

  const sizes: Record<NonNullable<ButtonProps['size']>, string> = {
    sm: 'px-3.5 py-1.5 text-xs min-h-[34px]',
    md: 'px-4 py-2 text-sm min-h-[40px]',
    lg: 'px-5 py-2.5 text-sm min-h-[44px]',
  };

  return <button type={type} className={`${base} ${variants[variant]} ${sizes[size]} ${className}`} {...props} />;
};

export const Panel: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <div
    className={`rounded-xl bg-white dark:bg-[#0E1628]/92 border border-slate-200 dark:border-slate-800/90 ${className}`}
  >
    {children}
  </div>
);

export const GlassPanel: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <div
    className={`rounded-xl surface-glass-card border border-slate-200/90 dark:border-slate-700/60 ${className}`}
  >
    {children}
  </div>
);

export const PanelCard = Panel;

export const SectionHeader: React.FC<{
  eyebrow?: string;
  title: string;
  description?: string;
  subtitle?: string;
  actions?: React.ReactNode;
  className?: string;
}> = ({ eyebrow, title, description, subtitle, actions, className = '' }) => {
  const desc = description ?? subtitle;
  if (actions) {
    return (
      <div className={`flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between ${className}`}>
        <div className="max-w-2xl">
          {eyebrow && (
            <p className="text-xs font-mono font-semibold tracking-wide text-orange-600 dark:text-amber-400">
              {eyebrow}
            </p>
          )}
          <h2 className="font-display text-xl sm:text-2xl font-bold tracking-tight text-slate-900 dark:text-white leading-tight">
            {title}
          </h2>
          {desc && (
            <p className="mt-1 text-xs sm:text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              {desc}
            </p>
          )}
        </div>
        <div className="shrink-0">{actions}</div>
      </div>
    );
  }
  return (
    <div className={`max-w-2xl ${className}`}>
      {eyebrow && (
        <p className="text-xs font-mono font-semibold tracking-wide text-orange-600 dark:text-amber-400">
          {eyebrow}
        </p>
      )}
      <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white leading-tight">
        {title}
      </h2>
      {desc && (
        <p className="mt-3 text-sm sm:text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          {desc}
        </p>
      )}
    </div>
  );
};

export const DesiredStateLabel: React.FC<{ state: TunnelDesiredState }> = ({ state }) => {
  if (state === 'running') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-mono font-medium text-cyan-700 dark:text-cyan-400 whitespace-nowrap">
        <Play className="w-3 h-3 shrink-0 fill-current" aria-hidden="true" />
        <span>running</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-mono font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
      <Square className="w-3 h-3 shrink-0 fill-current" aria-hidden="true" />
      <span>stopped</span>
    </span>
  );
};

export const ObservedStateLabel: React.FC<{ state: TunnelObservedState }> = ({ state }) => {
  switch (state) {
    case 'Configured':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-700 dark:text-cyan-400 whitespace-nowrap">
          <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Configured</span>
        </span>
      );
    case 'Waiting for connector':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 whitespace-nowrap">
          <Link2Off className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Waiting for connector</span>
        </span>
      );
    case 'Pending':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-orange-700 dark:text-amber-300 whitespace-nowrap">
          <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Pending</span>
        </span>
      );
    case 'Offline':
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
          <WifiOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Offline</span>
        </span>
      );
  }
};

export const TunnelStatusLabel: React.FC<{ status: TunnelStatus }> = ({ status }) => {
  switch (status) {
    case 'Configured':
    case 'Waiting for connector':
    case 'Pending':
    case 'Offline':
      return <ObservedStateLabel state={status} />;
    case 'Connected':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Connected</span>
        </span>
      );
    case 'Connecting':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 whitespace-nowrap">
          <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin" aria-hidden="true" />
          <span>Connecting</span>
        </span>
      );
    case 'Error':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 dark:text-rose-400 whitespace-nowrap">
          <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Error</span>
        </span>
      );
    case 'Disconnected':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap">
          <WifiOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Disconnected</span>
        </span>
      );
    case 'Disabled':
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-500 whitespace-nowrap">
          <CircleSlash className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Disabled</span>
        </span>
      );
  }
};

export const ConnectorStatusLabel: React.FC<{ status: ConnectorStatus }> = ({ status }) => {
  switch (status) {
    case 'Online':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Online</span>
        </span>
      );
    case 'Pending':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-orange-700 dark:text-amber-300 whitespace-nowrap">
          <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Pending</span>
        </span>
      );
    case 'Revoked':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 dark:text-rose-400 whitespace-nowrap">
          <CircleSlash className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Revoked</span>
        </span>
      );
    case 'Error':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 dark:text-rose-400 whitespace-nowrap">
          <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Error</span>
        </span>
      );
    case 'Degraded':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 whitespace-nowrap">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Degraded</span>
        </span>
      );
    case 'Connecting':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-700 dark:text-cyan-400 whitespace-nowrap">
          <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin" aria-hidden="true" />
          <span>Connecting</span>
        </span>
      );
    case 'Offline':
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
          <WifiOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Offline</span>
        </span>
      );
  }
};

export const EmptyState: React.FC<{
  icon?: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="flex flex-col items-center justify-center text-center py-12 px-6">
    {icon && (
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-lg border border-slate-200 bg-slate-100 text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
        {icon}
      </div>
    )}
    <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">{title}</h3>
    <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 max-w-md">{description}</p>
    {action && <div className="mt-5">{action}</div>}
  </div>
);

export const HonestNote: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <div
    className={`flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-950 dark:text-amber-200 ${className}`}
  >
    <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
    <div className="leading-relaxed">{children}</div>
  </div>
);

export const ConfirmModal: React.FC<{
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}> = ({
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  danger = false,
  onConfirm,
  onCancel,
}) => (
  <div
    className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
    role="dialog"
    aria-modal="true"
  >
    <div className="w-full max-w-md rounded-xl border border-slate-300 bg-white p-6 shadow-2xl dark:border-slate-800 dark:bg-[#0E1628]">
      <div className="flex items-start gap-3">
        <AlertTriangle
          className={`mt-0.5 h-5 w-5 shrink-0 ${
            danger ? 'text-rose-600 dark:text-rose-400' : 'text-amber-600 dark:text-amber-400'
          }`}
        />
        <div>
          <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">{title}</h3>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            {description}
          </p>
        </div>
      </div>
      <div className="mt-5 flex justify-end gap-2">
        <Button variant="secondary" size="sm" onClick={onCancel}>
          {cancelLabel}
        </Button>
        <Button variant={danger ? 'danger' : 'primary'} size="sm" onClick={onConfirm}>
          {confirmLabel}
        </Button>
      </div>
    </div>
  </div>
);

export const DemoNoticeStrip: React.FC<{
  title: string;
  detail: string;
  action?: React.ReactNode;
}> = ({ title, detail, action }) => (
  <div
    role="status"
    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-xl bg-amber-50/90 dark:bg-amber-500/[0.08] border border-amber-300/70 dark:border-amber-500/25 text-sm"
  >
    <div className="flex items-start gap-2.5">
      <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
      <div>
        <span className="font-semibold text-amber-950 dark:text-amber-200">{title}</span>
        <span className="mx-2 text-amber-700/60 dark:text-amber-300/50" aria-hidden="true">
          ·
        </span>
        <span className="text-amber-900/90 dark:text-amber-200/85">{detail}</span>
      </div>
    </div>
    {action && <div className="shrink-0">{action}</div>}
  </div>
);

export const LoadingRows: React.FC<{ rows?: number }> = ({ rows = 4 }) => (
  <div className="divide-y divide-slate-200 dark:divide-slate-800 p-4 space-y-3" aria-busy="true" aria-label="Loading records">
    {Array.from({ length: rows }).map((_, idx) => (
      <div key={idx} className="pt-3 first:pt-0 flex items-center justify-between gap-4 animate-pulse">
        <div className="space-y-2 flex-1">
          <div className="h-3.5 w-44 rounded bg-slate-200 dark:bg-slate-800" />
          <div className="h-3 w-64 rounded bg-slate-100 dark:bg-slate-800/70" />
        </div>
        <div className="h-3.5 w-20 rounded bg-slate-200 dark:bg-slate-800" />
      </div>
    ))}
  </div>
);

export const ApiErrorBanner: React.FC<{
  message: string;
  onRetry?: () => void;
}> = ({ message, onRetry }) => (
  <div
    role="alert"
    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-300 dark:border-rose-500/30 text-sm"
  >
    <div className="flex items-start gap-2.5">
      <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
      <span className="text-rose-900 dark:text-rose-200">{message}</span>
    </div>
    {onRetry && (
      <Button variant="secondary" size="sm" onClick={onRetry}>
        Retry
      </Button>
    )}
  </div>
);

export const ToastViewport: React.FC<{
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;
  const visibleToasts = toasts.slice(-2);
  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 left-4 right-4 sm:left-auto sm:w-full sm:max-w-sm z-50 flex flex-col gap-2 pointer-events-none"
    >
      {visibleToasts.map((t) => {
        const icon =
          t.variant === 'success' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
          ) : t.variant === 'error' ? (
            <XCircle className="w-4 h-4 text-rose-500 shrink-0 mt-0.5" />
          ) : t.variant === 'warning' ? (
            <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
          ) : (
            <Info className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
          );
        return (
          <div
            key={t.id}
            className="pointer-events-auto flex items-start gap-3 p-3.5 rounded-xl bg-white dark:bg-[#131E35] border border-slate-200 dark:border-slate-700/80 shadow-lg"
          >
            {icon}
            <div className="flex-1 min-w-0">
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{t.title}</p>
              {t.description && (
                <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">{t.description}</p>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              aria-label={`Dismiss notification ${t.title}`}
              className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 p-1 rounded cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
};
