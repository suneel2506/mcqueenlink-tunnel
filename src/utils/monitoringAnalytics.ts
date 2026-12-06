import type {
  AnalyticsRangeWindow,
  AnalyticsTimeRangePreset,
  Connector,
  LogCategory,
  LogEntry,
  LogLevel,
} from '../types';

export const MAX_ANALYTICS_RANGE_DAYS = 90;

export const LOG_CATEGORY_OPTIONS: Array<{ value: 'all' | LogCategory; label: string }> = [
  { value: 'all', label: 'All Categories' },
  { value: 'authentication', label: 'Authentication' },
  { value: 'organization', label: 'Organization Activity' },
  { value: 'tunnel', label: 'Tunnel Lifecycle' },
  { value: 'connector', label: 'Connector Lifecycle' },
  { value: 'domain_dns', label: 'Domain / DNS Events' },
  { value: 'security', label: 'Security Events' },
  { value: 'api', label: 'API Events' },
  { value: 'system', label: 'System Events' },
];

export const ANALYTICS_RANGE_PRESETS: Array<{ value: AnalyticsTimeRangePreset; label: string }> = [
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'custom', label: 'Custom range' },
];

const MQL_TOKEN_REGEX = /mql_(?:tok|enr|agt)_[A-Za-z0-9_-]+/g;
const JWT_REGEX = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
const BEARER_REGEX = /\b(bearer\s+)[A-Za-z0-9._\-+/=]{8,}/gi;
const PEM_KEY_REGEX = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const KV_SECRET_REGEX =
  /\b(password|passwd|secret|api_?key|private_?key|access_?token|refresh_?token|enrollment_?token|agent_?token|client_?secret|cookie|set-cookie)\s*([:=])\s*([^\s,;]+)/gi;

export interface ResolvedDateWindowResult {
  valid: boolean;
  error?: string;
  window?: AnalyticsRangeWindow;
}

export function resolveAnalyticsDateWindow(
  preset: AnalyticsTimeRangePreset,
  customFrom?: string,
  customTo?: string,
  now: Date = new Date(),
): ResolvedDateWindowResult {
  const to = new Date(now.getTime());
  if (Number.isNaN(to.getTime())) {
    return { valid: false, error: 'Invalid reference timestamp.' };
  }

  if (preset === '1h') {
    return {
      valid: true,
      window: {
        rangeKey: '1h',
        from: new Date(to.getTime() - 60 * 60 * 1000).toISOString(),
        to: to.toISOString(),
      },
    };
  }
  if (preset === '24h') {
    return {
      valid: true,
      window: {
        rangeKey: '24h',
        from: new Date(to.getTime() - 24 * 60 * 60 * 1000).toISOString(),
        to: to.toISOString(),
      },
    };
  }
  if (preset === '7d') {
    return {
      valid: true,
      window: {
        rangeKey: '7d',
        from: new Date(to.getTime() - 7 * 24 * 60 * 60 * 1000).toISOString(),
        to: to.toISOString(),
      },
    };
  }
  if (preset === '30d') {
    return {
      valid: true,
      window: {
        rangeKey: '30d',
        from: new Date(to.getTime() - 30 * 24 * 60 * 60 * 1000).toISOString(),
        to: to.toISOString(),
      },
    };
  }

  const trimmedFrom = (customFrom || '').trim();
  const trimmedTo = (customTo || '').trim();
  if (!trimmedFrom) {
    return { valid: false, error: 'Custom date range requires a start date.' };
  }

  const fromDate = parseFlexibleDate(trimmedFrom, false);
  if (!fromDate) {
    return { valid: false, error: 'Invalid start date format.' };
  }
  const toDate = trimmedTo ? parseFlexibleDate(trimmedTo, true) : to;
  if (!toDate) {
    return { valid: false, error: 'Invalid end date format.' };
  }
  if (toDate.getTime() < fromDate.getTime()) {
    return { valid: false, error: 'End date must not be earlier than start date.' };
  }
  const maxMs = MAX_ANALYTICS_RANGE_DAYS * 24 * 60 * 60 * 1000;
  if (toDate.getTime() - fromDate.getTime() > maxMs) {
    return { valid: false, error: `Date range cannot exceed ${MAX_ANALYTICS_RANGE_DAYS} days.` };
  }

  return {
    valid: true,
    window: {
      rangeKey: 'custom',
      from: fromDate.toISOString(),
      to: toDate.toISOString(),
    },
  };
}

function parseFlexibleDate(raw: string, endOfDay: boolean): Date | null {
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
    const suffix = endOfDay ? 'T23:59:59.999Z' : 'T00:00:00.000Z';
    const d = new Date(`${raw}${suffix}`);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? null : d;
}

/**
 * Redacts raw tokens, JWTs, Bearer credentials, PEM private keys, and secret assignments.
 */
export function redactSensitiveLogText(raw: string): string {
  if (!raw) return raw;
  return raw
    .replace(PEM_KEY_REGEX, '[REDACTED_PRIVATE_KEY]')
    .replace(MQL_TOKEN_REGEX, '[REDACTED_TOKEN]')
    .replace(JWT_REGEX, '[REDACTED_JWT]')
    .replace(BEARER_REGEX, '$1[REDACTED]')
    .replace(KV_SECRET_REGEX, '$1$2[REDACTED]');
}

function isSensitiveKey(key: string): boolean {
  const k = key.trim().toLowerCase();
  if (!k || k.endsWith('prefix') || k === 'publickeyid') return false;
  return [
    'password',
    'passwd',
    'secret',
    'token',
    'plaintext',
    'privatekey',
    'private_key',
    'credential',
    'hash',
    'cookie',
    'authorization',
    'jwt',
    'apikey',
    'api_key',
  ].some((fragment) => k.includes(fragment));
}

export function sanitizeMetadataForDisplay(
  metadata?: Record<string, unknown>,
): Record<string, unknown> | undefined {
  if (!metadata) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(metadata)) {
    const lower = k.trim().toLowerCase();
    if (lower.endsWith('prefix') || lower === 'publickeyid') {
      out[k] = typeof v === 'string' && v.length <= 24 ? v : '[REDACTED]';
    } else if (isSensitiveKey(k)) {
      out[k] = '[REDACTED]';
    } else if (typeof v === 'string') {
      out[k] = redactSensitiveLogText(v);
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      out[k] = sanitizeMetadataForDisplay(v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function inferLogCategory(entry: LogEntry): LogCategory {
  if (entry.category) return entry.category;
  const comp = (entry.component || '').toLowerCase();
  if (comp.includes('auth')) return 'authentication';
  if (comp.includes('org') || comp.includes('member')) return 'organization';
  if (comp.includes('connector') || comp.includes('agent')) return 'connector';
  if (comp.includes('dns') || comp.includes('domain') || comp.includes('tls')) return 'domain_dns';
  if (comp.includes('sec') || comp.includes('policy')) return 'security';
  if (comp.includes('tunnel') || comp.includes('quic') || comp.includes('ingress')) return 'tunnel';
  if (comp.includes('api')) return 'api';
  return 'system';
}

export function sanitizeLogEntryForDisplay(entry: LogEntry): LogEntry {
  return {
    ...entry,
    category: inferLogCategory(entry),
    message: redactSensitiveLogText(entry.message),
    metadata: sanitizeMetadataForDisplay(entry.metadata),
  };
}

/**
 * Neutralizes CSV/spreadsheet formula injection (=, +, -, @, tab, CR) and applies RFC 4180 quoting.
 */
export function sanitizeCsvCell(value: unknown): string {
  const raw = value === undefined || value === null ? '' : String(value);
  const redacted = redactSensitiveLogText(raw).replace(/\r\n/g, '\n');
  const trimmedLeading = redacted.replace(/^\s+/, '');
  const firstChar = trimmedLeading.charAt(0);
  const needsFormulaEscape =
    firstChar === '=' ||
    firstChar === '+' ||
    firstChar === '-' ||
    firstChar === '@' ||
    redacted.startsWith('\t') ||
    redacted.startsWith('\r');
  const safeValue = needsFormulaEscape ? `'${redacted}` : redacted;
  return `"${safeValue.replace(/"/g, '""')}"`;
}

export function buildLogsCsv(logs: LogEntry[]): string {
  const headers = [
    'id',
    'timestamp',
    'level',
    'category',
    'component',
    'action',
    'correlationId',
    'organizationId',
    'tunnelId',
    'connectorId',
    'actorEmail',
    'sourceIp',
    'message',
  ];
  const rows = [headers.map((h) => sanitizeCsvCell(h)).join(',')];
  for (const raw of logs) {
    const entry = sanitizeLogEntryForDisplay(raw);
    rows.push(
      [
        entry.id,
        entry.timestamp,
        entry.level,
        entry.category || inferLogCategory(entry),
        entry.component,
        entry.action || '',
        entry.correlationId,
        entry.organizationId,
        entry.tunnelId || '',
        entry.connectorId || '',
        entry.actorEmail || '',
        entry.sourceIp || '',
        entry.message,
      ]
        .map((cell) => sanitizeCsvCell(cell))
        .join(','),
    );
  }
  return rows.join('\n');
}

export function computeConnectorAvailability(connectors: Connector[]): {
  total: number;
  online: number;
  offline: number;
  pending: number;
  revoked: number;
  availabilityPercent: number;
} {
  const total = connectors.length;
  let online = 0;
  let offline = 0;
  let pending = 0;
  let revoked = 0;
  for (const c of connectors) {
    if (c.status === 'Online') online++;
    else if (c.status === 'Offline') offline++;
    else if (c.status === 'Pending') pending++;
    else if (c.status === 'Revoked') revoked++;
  }
  const availabilityPercent = total > 0 ? Math.round((online / total) * 10000) / 100 : 0;
  return { total, online, offline, pending, revoked, availabilityPercent };
}

export function filterLogsLocal(
  logs: LogEntry[],
  filters: {
    query?: string;
    level?: LogLevel | 'ALL';
    category?: 'all' | LogCategory;
    tunnelId?: string;
    connectorId?: string;
    from?: string;
    to?: string;
  },
): LogEntry[] {
  const q = (filters.query || '').trim().toLowerCase();
  const fromDate = filters.from ? parseFlexibleDate(filters.from, false) : null;
  const toDate = filters.to ? parseFlexibleDate(filters.to, true) : null;

  return logs
    .map(sanitizeLogEntryForDisplay)
    .filter((entry) => {
      if (filters.level && filters.level !== 'ALL' && entry.level !== filters.level) return false;
      if (filters.category && filters.category !== 'all' && inferLogCategory(entry) !== filters.category) {
        return false;
      }
      if (filters.tunnelId && entry.tunnelId !== filters.tunnelId) return false;
      if (filters.connectorId && entry.connectorId !== filters.connectorId) return false;

      if (fromDate || toDate) {
        const ts = new Date(
          entry.timestamp.includes('T') ? entry.timestamp : entry.timestamp.replace(' ', 'T') + 'Z',
        );
        if (!Number.isNaN(ts.getTime())) {
          if (fromDate && ts.getTime() < fromDate.getTime()) return false;
          if (toDate && ts.getTime() > toDate.getTime()) return false;
        }
      }

      if (!q) return true;
      return (
        entry.message.toLowerCase().includes(q) ||
        entry.component.toLowerCase().includes(q) ||
        entry.correlationId.toLowerCase().includes(q) ||
        (entry.action || '').toLowerCase().includes(q) ||
        (entry.tunnelName || '').toLowerCase().includes(q) ||
        (entry.connectorName || '').toLowerCase().includes(q) ||
        (entry.actorEmail || '').toLowerCase().includes(q)
      );
    });
}

export function computeWsBackoffDelay(attempt: number, jitterMs = 0): number {
  const normalizedAttempt = Math.max(1, attempt);
  const exp = Math.min(15000, 1000 * Math.pow(2, normalizedAttempt - 1));
  const boundedJitter = Math.max(0, Math.min(400, Math.round(jitterMs)));
  return exp + boundedJitter;
}

export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let value = bytes;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[idx]}`;
}
