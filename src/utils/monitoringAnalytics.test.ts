import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildLogsCsv,
  computeConnectorAvailability,
  computeWsBackoffDelay,
  filterLogsLocal,
  redactSensitiveLogText,
  resolveAnalyticsDateWindow,
  sanitizeCsvCell,
  sanitizeLogEntryForDisplay,
} from './monitoringAnalytics.ts';
import type { Connector, LogEntry } from '../types/index.ts';

test('resolveAnalyticsDateWindow supports 1h, 24h, 7d, 30d and rejects invalid or >90d custom ranges', () => {
  const now = new Date('2026-12-05T12:00:00.000Z');
  const r1h = resolveAnalyticsDateWindow('1h', '', '', now);
  assert.equal(r1h.valid, true);
  assert.equal(r1h.window?.from, '2026-12-05T11:00:00.000Z');

  const r30d = resolveAnalyticsDateWindow('30d', '', '', now);
  assert.equal(r30d.valid, true);
  assert.equal(r30d.window?.from, '2026-11-05T12:00:00.000Z');

  const customValid = resolveAnalyticsDateWindow('custom', '2026-12-01', '2026-12-05', now);
  assert.equal(customValid.valid, true);
  assert.equal(customValid.window?.rangeKey, 'custom');

  const reversed = resolveAnalyticsDateWindow('custom', '2026-12-06', '2026-12-05', now);
  assert.equal(reversed.valid, false);

  const tooWide = resolveAnalyticsDateWindow('custom', '2026-01-01', '2026-12-05', now);
  assert.equal(tooWide.valid, false);
});

test('redactSensitiveLogText strips mql secrets, JWTs, Bearer values, passwords, and PEM keys', () => {
  const sample =
    'Authorization: Bearer abcdef1234567890 token=mql_tok_secret999 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345 password=MySecretPassword! -----BEGIN PRIVATE KEY-----\nXYZ\n-----END PRIVATE KEY-----';
  const redacted = redactSensitiveLogText(sample);
  assert.ok(!redacted.includes('mql_tok_secret999'));
  assert.ok(!redacted.includes('MySecretPassword!'));
  assert.ok(!redacted.includes('eyJhbGciOiJIUzI1NiJ9'));
  assert.ok(!redacted.includes('XYZ'));
  assert.ok(redacted.includes('[REDACTED_TOKEN]'));
  assert.ok(redacted.includes('[REDACTED_JWT]'));
  assert.ok(redacted.includes('[REDACTED_PRIVATE_KEY]'));
});

test('sanitizeCsvCell and buildLogsCsv neutralize spreadsheet formulas and redact secrets', () => {
  assert.equal(sanitizeCsvCell('=CMD("calc")'), '"\'=CMD(""calc"")"');
  assert.equal(sanitizeCsvCell('+1+1'), '"\'+1+1"');
  assert.equal(sanitizeCsvCell('  -SUM(A1:A2)'), '"\'  -SUM(A1:A2)"');
  assert.equal(sanitizeCsvCell('@evil'), '"\'@evil"');

  const logs: LogEntry[] = [
    {
      id: 'log_1',
      organizationId: 'org_1',
      timestamp: '2026-12-05T10:00:00Z',
      level: 'WARN',
      category: 'security',
      component: 'security-service',
      action: 'token.issued',
      correlationId: 'corr_1',
      message: '=HYPERLINK("http://evil") secret=mql_enr_rawtoken123',
      metadata: { tokenPrefix: 'mql_tok_abc', plaintextToken: 'mql_tok_should_hide' },
    },
  ];

  const sanitizedEntry = sanitizeLogEntryForDisplay(logs[0]);
  assert.equal(sanitizedEntry.metadata?.tokenPrefix, 'mql_tok_abc');
  assert.equal(sanitizedEntry.metadata?.plaintextToken, '[REDACTED]');

  const csv = buildLogsCsv(logs);
  assert.ok(!csv.includes('mql_enr_rawtoken123'));
  assert.ok(csv.includes('"\'=HYPERLINK(""http://evil"")'));
});

test('computeConnectorAvailability calculates truthful availability without inventing resources', () => {
  const connectors: Connector[] = [
    {
      id: 'con_1',
      organizationId: 'org_1',
      name: 'edge-1',
      platform: 'Linux amd64',
      version: '0.5.0',
      transport: 'QUIC / TLS 1.3',
      status: 'Online',
      ipAddress: '10.0.0.1',
      publicKeyId: 'pk1',
      assignedTunnels: 2,
      lastSeen: 'just now',
    },
    {
      id: 'con_2',
      organizationId: 'org_1',
      name: 'edge-2',
      platform: 'Windows amd64',
      version: '0.5.0',
      transport: 'QUIC / TLS 1.3',
      status: 'Offline',
      ipAddress: '10.0.0.2',
      publicKeyId: 'pk2',
      assignedTunnels: 0,
      lastSeen: '5m ago',
    },
  ];
  const summary = computeConnectorAvailability(connectors);
  assert.equal(summary.total, 2);
  assert.equal(summary.online, 1);
  assert.equal(summary.offline, 1);
  assert.equal(summary.availabilityPercent, 50);
});

test('filterLogsLocal filters by category, level, connector, date range, and redacted message query', () => {
  const entries: LogEntry[] = [
    {
      id: 'l1',
      organizationId: 'org_1',
      connectorId: 'con_a',
      timestamp: '2026-12-05T09:00:00Z',
      level: 'INFO',
      category: 'connector',
      component: 'connector-service',
      correlationId: 'corr_a',
      message: 'Connector heartbeat verified token=mql_agt_secretval',
    },
    {
      id: 'l2',
      organizationId: 'org_1',
      tunnelId: 'tun_b',
      timestamp: '2026-12-04T09:00:00Z',
      level: 'ERROR',
      category: 'security',
      component: 'security-service',
      correlationId: 'corr_b',
      message: 'Blocked suspicious login attempt',
    },
  ];

  const filtered = filterLogsLocal(entries, {
    category: 'connector',
    connectorId: 'con_a',
    from: '2026-12-05',
    to: '2026-12-05',
    query: 'heartbeat',
  });
  assert.equal(filtered.length, 1);
  assert.ok(!filtered[0].message.includes('mql_agt_secretval'));
});

test('computeWsBackoffDelay bounds exponential backoff with jitter cleanly', () => {
  assert.equal(computeWsBackoffDelay(1, 0), 1000);
  assert.equal(computeWsBackoffDelay(2, 150), 2150);
  assert.equal(computeWsBackoffDelay(10, 200), 15200);
});
