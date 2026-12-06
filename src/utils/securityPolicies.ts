import type {
  AccessPolicy,
  ApiToken,
  AuditLog,
  CreateAccessPolicyInput,
  CreateApiTokenInput,
  CreateIpRuleInput,
  CreateRateLimitRuleInput,
  IdentityProviderStatus,
  IpRule,
  PolicyAction,
  PolicyAuthMode,
  PolicyEvaluationRequest,
  PolicyEvaluationResult,
  PolicyEvaluationStep,
  RateLimitAction,
  RateLimitRule,
  Role,
  SecurityEvent,
} from '../types';

export interface ApiScopeDescriptor {
  scope: string;
  label: string;
  group: 'Tunnels' | 'Connectors' | 'Domains & DNS' | 'Security & Audit' | 'Organization';
}

export const VALID_API_TOKEN_SCOPES: ApiScopeDescriptor[] = [
  { scope: 'tunnels:read', label: 'Read tunnels & lifecycle status', group: 'Tunnels' },
  { scope: 'tunnels:write', label: 'Create, update, start, stop & delete tunnels', group: 'Tunnels' },
  { scope: 'connectors:read', label: 'Read connectors & heartbeats', group: 'Connectors' },
  { scope: 'connectors:write', label: 'Update, rotate tokens & revoke connectors', group: 'Connectors' },
  { scope: 'connectors:register', label: 'Create single-use connector enrollment tokens', group: 'Connectors' },
  { scope: 'dns:read', label: 'Read DNS records & verification challenges', group: 'Domains & DNS' },
  { scope: 'dns:write', label: 'Manage DNS records & tunnel hostnames', group: 'Domains & DNS' },
  { scope: 'domains:read', label: 'Read custom domains & certificates', group: 'Domains & DNS' },
  { scope: 'domains:write', label: 'Add, verify & delete domains', group: 'Domains & DNS' },
  { scope: 'security:read', label: 'Read access policies, IP rules, rate limits & audit logs', group: 'Security & Audit' },
  { scope: 'security:write', label: 'Create & manage security policies, IP rules & rate limits', group: 'Security & Audit' },
  { scope: 'tokens:read', label: 'List organization API token metadata', group: 'Security & Audit' },
  { scope: 'tokens:write', label: 'Issue & revoke organization API tokens', group: 'Security & Audit' },
  { scope: 'logs:read', label: 'Read control-plane logs & events', group: 'Security & Audit' },
  { scope: 'analytics:read', label: 'Read organization overview analytics', group: 'Security & Audit' },
  { scope: 'org:read', label: 'Read organizations, members & invitations', group: 'Organization' },
  { scope: 'org:write', label: 'Manage organization settings & team memberships', group: 'Organization' },
];

export const VALID_API_SCOPE_SET = new Set(VALID_API_TOKEN_SCOPES.map((s) => s.scope));

function parseIPv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function formatIPv4FromBigInt(val: bigint): string {
  return [
    Number((val >> 24n) & 0xffn),
    Number((val >> 16n) & 0xffn),
    Number((val >> 8n) & 0xffn),
    Number(val & 0xffn),
  ].join('.');
}

function parseIPv6ToBigInt(ip: string): bigint | null {
  if (!ip || ip.includes('%') || ip.includes(' ')) return null;
  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (segStr: string): number[] | null => {
    if (!segStr) return [];
    const rawParts = segStr.split(':');
    const out: number[] = [];
    for (let i = 0; i < rawParts.length; i++) {
      const part = rawParts[i];
      if (!part) return null;
      if (part.includes('.')) {
        // Dotted IPv4 tail allowed only in final segment
        if (i !== rawParts.length - 1) return null;
        const ipv4 = parseIPv4ToBigInt(part);
        if (ipv4 === null) return null;
        out.push(Number((ipv4 >> 16n) & 0xffffn));
        out.push(Number(ipv4 & 0xffffn));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
        out.push(parseInt(part, 16));
      }
    }
    return out;
  };

  let words: number[] = [];
  if (doubleColonParts.length === 2) {
    const left = parseSegmentList(doubleColonParts[0]);
    const right = parseSegmentList(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    words = [...left, ...Array(missing).fill(0), ...right];
  } else {
    const segs = parseSegmentList(ip);
    if (!segs || segs.length !== 8) return null;
    words = segs;
  }

  let acc = 0n;
  for (const w of words) {
    acc = (acc << 16n) | BigInt(w & 0xffff);
  }
  return acc;
}

function formatIPv6Canonical(val: bigint): string {
  const words: number[] = [];
  for (let i = 7; i >= 0; i--) {
    words.push(Number((val >> BigInt(i * 16)) & 0xffffn));
  }
  // Find longest run of zeroes >= 2 for RFC 5952 compression
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (words[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return words.map((w) => w.toString(16)).join(':');
  }
  const left = words.slice(0, bestStart).map((w) => w.toString(16)).join(':');
  const right = words.slice(bestStart + bestLen).map((w) => w.toString(16)).join(':');
  return `${left}::${right}`;
}

export function parseIPAddress(raw: string): { version: 4 | 6; value: bigint } | null {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  if (trimmed.includes(':')) {
    const v6 = parseIPv6ToBigInt(trimmed);
    return v6 === null ? null : { version: 6, value: v6 };
  }
  const v4 = parseIPv4ToBigInt(trimmed);
  return v4 === null ? null : { version: 4, value: v4 };
}

export function parseAndNormalizeCIDR(raw: string): {
  valid: boolean;
  normalized?: string;
  ipVersion?: 4 | 6;
  prefixLen?: number;
  error?: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: 'CIDR block is required (e.g. 203.0.113.0/24 or 2001:db8::/32).' };
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, error: 'CIDR block cannot contain whitespace.' };
  }
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1 || slashIdx !== trimmed.lastIndexOf('/')) {
    return { valid: false, error: 'CIDR must include a prefix length such as /24 or /64.' };
  }
  const addrPart = trimmed.slice(0, slashIdx);
  const maskPart = trimmed.slice(slashIdx + 1);
  if (!/^\d{1,3}$/.test(maskPart) || (maskPart.length > 1 && maskPart.startsWith('0'))) {
    return { valid: false, error: 'Invalid CIDR prefix length.' };
  }
  const prefixLen = Number(maskPart);
  const parsed = parseIPAddress(addrPart);
  if (!parsed) {
    return { valid: false, error: `Invalid IPv4 or IPv6 network address in "${trimmed}".` };
  }

  if (parsed.version === 4) {
    if (prefixLen < 0 || prefixLen > 32) {
      return { valid: false, error: 'IPv4 CIDR prefix length must be between 0 and 32.' };
    }
    const shift = BigInt(32 - prefixLen);
    const mask = shift === 32n ? 0n : (~0n << shift) & 0xffffffffn;
    const masked = parsed.value & mask;
    return {
      valid: true,
      normalized: `${formatIPv4FromBigInt(masked)}/${prefixLen}`,
      ipVersion: 4,
      prefixLen,
    };
  }

  if (prefixLen < 0 || prefixLen > 128) {
    return { valid: false, error: 'IPv6 CIDR prefix length must be between 0 and 128.' };
  }
  const all128 = (1n << 128n) - 1n;
  const shift = BigInt(128 - prefixLen);
  const mask = shift === 128n ? 0n : (all128 << shift) & all128;
  const masked = parsed.value & mask;
  return {
    valid: true,
    normalized: `${formatIPv6Canonical(masked)}/${prefixLen}`,
    ipVersion: 6,
    prefixLen,
  };
}

export function ipMatchesCidr(ipRaw: string, cidrRaw: string): boolean {
  const ip = parseIPAddress(ipRaw);
  const cidr = parseAndNormalizeCIDR(cidrRaw);
  if (!ip || !cidr.valid || cidr.ipVersion === undefined || cidr.prefixLen === undefined) {
    return false;
  }
  if (ip.version !== cidr.ipVersion) return false;
  const slashIdx = cidr.normalized!.indexOf('/');
  const netIp = parseIPAddress(cidr.normalized!.slice(0, slashIdx));
  if (!netIp) return false;

  if (ip.version === 4) {
    const shift = BigInt(32 - cidr.prefixLen);
    const mask = shift === 32n ? 0n : (~0n << shift) & 0xffffffffn;
    return (ip.value & mask) === netIp.value;
  }
  const all128 = (1n << 128n) - 1n;
  const shift = BigInt(128 - cidr.prefixLen);
  const mask = shift === 128n ? 0n : (all128 << shift) & all128;
  return (ip.value & mask) === netIp.value;
}

export function ipMatchesCidrs(ipRaw: string, cidrs: string[]): string | null {
  for (const cidr of cidrs) {
    if (ipMatchesCidr(ipRaw, cidr)) {
      return cidr;
    }
  }
  return null;
}

export function validateCIDRListInput(rawText: string): { valid: boolean; cidrs: string[]; error?: string } {
  const parts = rawText
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length > 100) {
    return { valid: false, cidrs: [], error: 'Cannot specify more than 100 CIDR entries per rule.' };
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const entry of parts) {
    const res = parseAndNormalizeCIDR(entry);
    if (!res.valid || !res.normalized) {
      return { valid: false, cidrs: [], error: res.error || `Invalid CIDR: ${entry}` };
    }
    if (!seen.has(res.normalized)) {
      seen.add(res.normalized);
      out.push(res.normalized);
    }
  }
  return { valid: true, cidrs: out };
}

export function validateAccessPolicyInput(input: Partial<CreateAccessPolicyInput>): {
  valid: boolean;
  errors: Record<string, string>;
} {
  const errors: Record<string, string> = {};
  const name = (input.name || '').trim();
  if (name.length < 3 || name.length > 80) {
    errors.name = 'Policy name must be between 3 and 80 characters.';
  }
  if (!input.authMode || !['public', 'authenticated', 'token', 'idp_unavailable'].includes(input.authMode)) {
    errors.authMode = 'Select a valid authentication mode.';
  }
  if (!input.action || !['allow', 'deny', 'require_auth'].includes(input.action)) {
    errors.action = 'Select a valid policy action.';
  }
  const priority = input.priority ?? 100;
  if (!Number.isInteger(priority) || priority < 1 || priority > 10000) {
    errors.priority = 'Priority must be an integer between 1 and 10000.';
  }
  const targetHost = (input.targetHostname || '').trim();
  if (targetHost && (targetHost.length > 253 || /[\s/]/.test(targetHost))) {
    errors.targetHostname = 'Target hostname must be a hostname pattern (e.g. app.example.com or *.example.com).';
  }
  if (Array.isArray(input.ipAllowCidrs)) {
    for (const c of input.ipAllowCidrs) {
      const check = parseAndNormalizeCIDR(c);
      if (!check.valid) {
        errors.ipAllowCidrs = check.error || `Invalid allow CIDR: ${c}`;
        break;
      }
    }
  }
  if (Array.isArray(input.ipDenyCidrs)) {
    for (const c of input.ipDenyCidrs) {
      const check = parseAndNormalizeCIDR(c);
      if (!check.valid) {
        errors.ipDenyCidrs = check.error || `Invalid deny CIDR: ${c}`;
        break;
      }
    }
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function validateIpRuleInput(input: Partial<CreateIpRuleInput>): {
  valid: boolean;
  normalizedCidr?: string;
  ipVersion?: 4 | 6;
  errors: Record<string, string>;
} {
  const errors: Record<string, string> = {};
  const cidrCheck = parseAndNormalizeCIDR(input.cidr || '');
  if (!cidrCheck.valid) {
    errors.cidr = cidrCheck.error || 'Invalid CIDR block.';
  }
  if (input.mode !== 'Allowlist' && input.mode !== 'Blocklist') {
    errors.mode = 'Mode must be Allowlist or Blocklist.';
  }
  const sortOrder = input.sortOrder ?? 100;
  if (!Number.isInteger(sortOrder) || sortOrder < 1 || sortOrder > 10000) {
    errors.sortOrder = 'Sort order must be between 1 and 10000.';
  }
  if ((input.description || '').trim().length > 200) {
    errors.description = 'Description cannot exceed 200 characters.';
  }
  return {
    valid: Object.keys(errors).length === 0,
    normalizedCidr: cidrCheck.normalized,
    ipVersion: cidrCheck.ipVersion,
    errors,
  };
}

export function validateRateLimitRuleInput(input: Partial<CreateRateLimitRuleInput>): {
  valid: boolean;
  errors: Record<string, string>;
} {
  const errors: Record<string, string> = {};
  const name = (input.name || '').trim();
  if (name.length < 3 || name.length > 80) {
    errors.name = 'Rule name must be between 3 and 80 characters.';
  }
  if (input.scope !== 'per_ip' && input.scope !== 'per_tunnel') {
    errors.scope = 'Scope must be per_ip or per_tunnel.';
  }
  const path = (input.pathPattern || '/*').trim();
  if (!path.startsWith('/') || path.length > 128) {
    errors.pathPattern = 'Path pattern must begin with "/" and be 128 characters or fewer.';
  }
  const rpm = Number(input.requestsPerMinute);
  if (!Number.isInteger(rpm) || rpm < 1 || rpm > 100000) {
    errors.requestsPerMinute = 'Requests limit must be between 1 and 100000.';
  }
  const win = input.windowSec ?? 60;
  if (!Number.isInteger(win) || win < 1 || win > 86400) {
    errors.windowSec = 'Window seconds must be between 1 and 86400.';
  }
  const burst = input.burst ?? 20;
  if (!Number.isInteger(burst) || burst < 1 || burst > 100000) {
    errors.burst = 'Burst capacity must be between 1 and 100000.';
  }
  if (input.action !== 'block_429' && input.action !== 'log_only') {
    errors.action = 'Action must be block_429 or log_only.';
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function validateApiTokenInput(input: Partial<CreateApiTokenInput>): {
  valid: boolean;
  errors: Record<string, string>;
} {
  const errors: Record<string, string> = {};
  const name = (input.name || '').trim();
  if (name.length < 3 || name.length > 80) {
    errors.name = 'Token name must be between 3 and 80 characters.';
  }
  const scopes = Array.isArray(input.scopes) ? input.scopes : [];
  if (scopes.length === 0) {
    errors.scopes = 'Select at least one API scope.';
  } else if (scopes.some((s) => !VALID_API_SCOPE_SET.has(s))) {
    errors.scopes = 'One or more selected scopes are unsupported.';
  }
  const days = Number(input.expiresDays);
  if (!Number.isInteger(days) || days < 1 || days > 365) {
    errors.expiresDays = 'Expiration must be between 1 and 365 days.';
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

function hostnameMatchesPattern(pattern: string, host: string): boolean {
  const p = pattern.trim().toLowerCase();
  const h = host.trim().toLowerCase();
  if (!p || p === '*') return true;
  if (!h) return false;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1);
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return p === h;
}

function identityMatchesAny(identity: string, patterns: string[]): boolean {
  const id = identity.trim().toLowerCase();
  if (!id) return false;
  return patterns.some((raw) => {
    const p = raw.trim().toLowerCase();
    if (!p) return false;
    if (p === '*' || p === id) return true;
    if (p.startsWith('*@') && id.endsWith(p.slice(1))) return true;
    return false;
  });
}

export function normalizePolicyAuthMode(policy: AccessPolicy): PolicyAuthMode {
  if (policy.authMode) return policy.authMode;
  if (policy.action === 'Allow') return 'public';
  if (policy.action === 'Deny') return 'authenticated';
  return 'authenticated';
}

export function normalizePolicyAction(action: AccessPolicy['action']): PolicyAction {
  if (action === 'allow' || action === 'deny' || action === 'require_auth') return action;
  if (action === 'Allow') return 'allow';
  if (action === 'Deny') return 'deny';
  return 'require_auth';
}

export function normalizeRateLimitAction(action: RateLimitRule['action']): RateLimitAction {
  if (action === 'block_429' || action === 'log_only') return action;
  return action === 'Log Only' ? 'log_only' : 'block_429';
}

/**
 * Deterministic fail-closed policy evaluation matching Go SecurityService.EvaluateAccessPolicy.
 * Used as preview/offline evaluator and for client verification tests.
 */
export function evaluateAccessPolicyDeterministic(params: {
  policies: AccessPolicy[];
  ipRules: IpRule[];
  request: PolicyEvaluationRequest;
  idpStatus?: IdentityProviderStatus;
}): PolicyEvaluationResult {
  const steps: PolicyEvaluationStep[] = [];
  const clientIp = (params.request.sourceIp || '').trim();
  const idpStatus: IdentityProviderStatus = params.idpStatus || {
    mode: 'unconfigured',
    status: 'Unavailable',
    supportedAuthModes: ['public', 'authenticated', 'token'],
    message: 'External Identity Providers (OIDC / SAML) are not configured; policies fail closed.',
  };

  if (!parseIPAddress(clientIp)) {
    steps.push({
      stage: 'ip_validation',
      outcome: 'deny',
      detail: 'Client IP address is missing or invalid; failing closed.',
    });
    return {
      allowed: false,
      decision: 'deny',
      reason: 'Invalid or missing source IP address; request denied (fail closed).',
      enforcementMode: 'simulated',
      failClosed: true,
      clientIp,
      evaluatedSteps: steps,
    };
  }

  const orderedIpRules = [...params.ipRules].sort((a, b) => (a.sortOrder ?? 100) - (b.sortOrder ?? 100));
  const enabledBlock = orderedIpRules.filter((r) => r.enabled && r.mode === 'Blocklist');
  const enabledAllow = orderedIpRules.filter((r) => r.enabled && r.mode === 'Allowlist');

  for (const r of enabledBlock) {
    if (ipMatchesCidr(clientIp, r.cidr)) {
      steps.push({
        stage: 'org_ip_blocklist',
        outcome: 'deny',
        detail: `Matched organization blocklist rule ${r.cidr}.`,
      });
      return {
        allowed: false,
        decision: 'deny',
        reason: `Client IP ${clientIp} is blocked by organization denylist CIDR ${r.cidr}.`,
        enforcementMode: 'configured',
        failClosed: true,
        matchedRule: r.cidr,
        clientIp,
        evaluatedSteps: steps,
      };
    }
  }
  steps.push({
    stage: 'org_ip_blocklist',
    outcome: 'pass',
    detail: 'No organization blocklist rule matched.',
  });

  if (enabledAllow.length > 0) {
    const matchedAllow = ipMatchesCidrs(
      clientIp,
      enabledAllow.map((r) => r.cidr),
    );
    if (!matchedAllow) {
      steps.push({
        stage: 'org_ip_allowlist',
        outcome: 'deny',
        detail: 'Client IP did not match any enabled organization allowlist CIDR.',
      });
      return {
        allowed: false,
        decision: 'deny',
        reason: `Client IP ${clientIp} is outside enabled organization IP allowlist CIDRs.`,
        enforcementMode: 'configured',
        failClosed: true,
        clientIp,
        evaluatedSteps: steps,
      };
    }
    steps.push({
      stage: 'org_ip_allowlist',
      outcome: 'pass',
      detail: `Matched organization allowlist CIDR ${matchedAllow}.`,
    });
  }

  const orderedPolicies = [...params.policies].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));
  const reqHost = (params.request.hostname || '').trim().toLowerCase();
  const reqTunnel = (params.request.tunnelId || '').trim();
  const matchedPolicy = orderedPolicies.find((p) => {
    if (!p.enabled) return false;
    if (p.tunnelId && (!reqTunnel || p.tunnelId !== reqTunnel)) return false;
    if (p.targetHostname && !hostnameMatchesPattern(p.targetHostname, reqHost)) return false;
    return true;
  });

  const provider = (params.request.authProvider || '').trim().toLowerCase();

  if (!matchedPolicy) {
    if (provider === 'oidc' || provider === 'saml') {
      steps.push({
        stage: 'identity_provider',
        outcome: 'unavailable',
        detail: idpStatus.message,
      });
      return {
        allowed: false,
        decision: 'deny',
        reason: 'External Identity Provider unavailable; failing closed.',
        enforcementMode: 'unavailable',
        failClosed: true,
        clientIp,
        idpStatus: idpStatus.status,
        evaluatedSteps: steps,
      };
    }
    steps.push({
      stage: 'access_policy_match',
      outcome: 'pass',
      detail: 'No tunnel/hostname access policy restricted this request.',
    });
    return {
      allowed: true,
      decision: 'allow',
      reason: 'Allowed: passed IP checks with no matching restrictive access policy.',
      enforcementMode: 'configured',
      failClosed: false,
      clientIp,
      idpStatus: idpStatus.status,
      evaluatedSteps: steps,
    };
  }

  const authMode = normalizePolicyAuthMode(matchedPolicy);
  const action = normalizePolicyAction(matchedPolicy.action);
  steps.push({
    stage: 'access_policy_match',
    outcome: 'match',
    detail: `Matched policy "${matchedPolicy.name}" (priority ${matchedPolicy.priority ?? 100}, mode=${authMode}, action=${action}).`,
  });

  const denyMatch = ipMatchesCidrs(clientIp, matchedPolicy.ipDenyCidrs || []);
  if (denyMatch) {
    steps.push({
      stage: 'policy_ip_deny',
      outcome: 'deny',
      detail: `Matched policy IP denylist ${denyMatch}.`,
    });
    return {
      allowed: false,
      decision: 'deny',
      reason: `Denied by policy "${matchedPolicy.name}" IP denylist CIDR ${denyMatch}.`,
      enforcementMode: 'configured',
      failClosed: true,
      matchedPolicyId: matchedPolicy.id,
      matchedPolicyName: matchedPolicy.name,
      matchedRule: denyMatch,
      clientIp,
      idpStatus: idpStatus.status,
      evaluatedSteps: steps,
    };
  }

  if ((matchedPolicy.ipAllowCidrs || []).length > 0) {
    const allowMatch = ipMatchesCidrs(clientIp, matchedPolicy.ipAllowCidrs || []);
    if (!allowMatch) {
      steps.push({
        stage: 'policy_ip_allow',
        outcome: 'deny',
        detail: 'Client IP did not match policy allowlist CIDRs.',
      });
      return {
        allowed: false,
        decision: 'deny',
        reason: `Client IP ${clientIp} is not in policy "${matchedPolicy.name}" allowlist CIDRs.`,
        enforcementMode: 'configured',
        failClosed: true,
        matchedPolicyId: matchedPolicy.id,
        matchedPolicyName: matchedPolicy.name,
        clientIp,
        idpStatus: idpStatus.status,
        evaluatedSteps: steps,
      };
    }
    steps.push({
      stage: 'policy_ip_allow',
      outcome: 'pass',
      detail: `Matched policy allowlist CIDR ${allowMatch}.`,
    });
  }

  if (action === 'deny') {
    steps.push({
      stage: 'policy_action',
      outcome: 'deny',
      detail: 'Policy action is explicit deny.',
    });
    return {
      allowed: false,
      decision: 'deny',
      reason: `Blocked by explicit deny action on policy "${matchedPolicy.name}".`,
      enforcementMode: 'configured',
      failClosed: true,
      matchedPolicyId: matchedPolicy.id,
      matchedPolicyName: matchedPolicy.name,
      clientIp,
      idpStatus: idpStatus.status,
      evaluatedSteps: steps,
    };
  }

  if ((authMode === 'idp_unavailable' || provider === 'oidc' || provider === 'saml') && idpStatus.status === 'Unavailable') {
    steps.push({
      stage: 'identity_provider',
      outcome: 'unavailable',
      detail: 'External Identity Provider unavailable; refusing to downgrade to public.',
    });
    return {
      allowed: false,
      decision: 'deny',
      reason: `Policy "${matchedPolicy.name}" requires external Identity Provider authentication which is unavailable; failing closed.`,
      enforcementMode: 'unavailable',
      failClosed: true,
      matchedPolicyId: matchedPolicy.id,
      matchedPolicyName: matchedPolicy.name,
      clientIp,
      idpStatus: idpStatus.status,
      evaluatedSteps: steps,
    };
  }

  const identity = (params.request.userEmail || params.request.authenticatedUser || '').trim().toLowerCase();

  if (authMode === 'authenticated' || action === 'require_auth') {
    if (!identity) {
      steps.push({
        stage: 'authentication',
        outcome: 'deny',
        detail: 'Authenticated session required; no identity presented.',
      });
      return {
        allowed: false,
        decision: 'require_auth',
        reason: `Authentication required by policy "${matchedPolicy.name}".`,
        enforcementMode: 'configured',
        failClosed: true,
        matchedPolicyId: matchedPolicy.id,
        matchedPolicyName: matchedPolicy.name,
        clientIp,
        idpStatus: idpStatus.status,
        evaluatedSteps: steps,
      };
    }
    if (matchedPolicy.requireOrgMembership && !params.request.isOrgMember) {
      steps.push({
        stage: 'org_membership',
        outcome: 'deny',
        detail: 'Identity is not an active member of this organization.',
      });
      return {
        allowed: false,
        decision: 'deny',
        reason: `Organization membership required by policy "${matchedPolicy.name}".`,
        enforcementMode: 'configured',
        failClosed: true,
        matchedPolicyId: matchedPolicy.id,
        matchedPolicyName: matchedPolicy.name,
        clientIp,
        resolvedIdentity: identity,
        idpStatus: idpStatus.status,
        evaluatedSteps: steps,
      };
    }
    if ((matchedPolicy.allowedIdentities || []).length > 0 && !identityMatchesAny(identity, matchedPolicy.allowedIdentities)) {
      steps.push({
        stage: 'allowed_identities',
        outcome: 'deny',
        detail: `Identity "${identity}" does not match policy allowedIdentities.`,
      });
      return {
        allowed: false,
        decision: 'deny',
        reason: `Identity "${identity}" is not permitted by policy "${matchedPolicy.name}".`,
        enforcementMode: 'configured',
        failClosed: true,
        matchedPolicyId: matchedPolicy.id,
        matchedPolicyName: matchedPolicy.name,
        clientIp,
        resolvedIdentity: identity,
        idpStatus: idpStatus.status,
        evaluatedSteps: steps,
      };
    }
    steps.push({
      stage: 'authentication',
      outcome: 'pass',
      detail: `Identity "${identity}" satisfied authenticated policy requirements.`,
    });
    return {
      allowed: true,
      decision: 'allow',
      reason: `Allowed under authenticated policy "${matchedPolicy.name}".`,
      enforcementMode: 'configured',
      failClosed: false,
      matchedPolicyId: matchedPolicy.id,
      matchedPolicyName: matchedPolicy.name,
      clientIp,
      resolvedIdentity: identity,
      idpStatus: idpStatus.status,
      evaluatedSteps: steps,
    };
  }

  if (authMode === 'token') {
    if (!params.request.hasValidToken || !params.request.tokenScopeValid) {
      steps.push({
        stage: 'token_auth',
        outcome: 'deny',
        detail: 'Valid scoped API token required.',
      });
      return {
        allowed: false,
        decision: 'deny',
        reason: `Valid scoped API token required by policy "${matchedPolicy.name}".`,
        enforcementMode: 'configured',
        failClosed: true,
        matchedPolicyId: matchedPolicy.id,
        matchedPolicyName: matchedPolicy.name,
        clientIp,
        idpStatus: idpStatus.status,
        evaluatedSteps: steps,
      };
    }
    steps.push({
      stage: 'token_auth',
      outcome: 'pass',
      detail: 'Valid scoped token verified.',
    });
    return {
      allowed: true,
      decision: 'allow',
      reason: `Allowed by token policy "${matchedPolicy.name}".`,
      enforcementMode: 'configured',
      failClosed: false,
      matchedPolicyId: matchedPolicy.id,
      matchedPolicyName: matchedPolicy.name,
      clientIp,
      idpStatus: idpStatus.status,
      evaluatedSteps: steps,
    };
  }

  if (authMode === 'public' && action === 'allow') {
    steps.push({
      stage: 'public_allow',
      outcome: 'pass',
      detail: 'Policy explicitly permits public access after passing IP checks.',
    });
    return {
      allowed: true,
      decision: 'allow',
      reason: `Allowed by public access policy "${matchedPolicy.name}".`,
      enforcementMode: 'configured',
      failClosed: false,
      matchedPolicyId: matchedPolicy.id,
      matchedPolicyName: matchedPolicy.name,
      clientIp,
      idpStatus: idpStatus.status,
      evaluatedSteps: steps,
    };
  }

  return {
    allowed: false,
    decision: 'deny',
    reason: 'Unhandled policy combination; failing closed.',
    enforcementMode: 'configured',
    failClosed: true,
    clientIp,
    evaluatedSteps: steps,
  };
}

export function normalizeAccessPolicy(raw: Record<string, unknown>): AccessPolicy {
  const authMode = ((raw.authMode as PolicyAuthMode) || 'authenticated') as PolicyAuthMode;
  const action = ((raw.action as AccessPolicy['action']) || 'require_auth') as AccessPolicy['action'];
  return {
    id: String(raw.id || ''),
    organizationId: String(raw.organizationId || ''),
    tunnelId: raw.tunnelId ? String(raw.tunnelId) : undefined,
    tunnelName: raw.tunnelName ? String(raw.tunnelName) : undefined,
    name: String(raw.name || ''),
    description: raw.description ? String(raw.description) : '',
    targetHostname: raw.targetHostname ? String(raw.targetHostname) : '',
    authMode,
    action,
    allowedIdentities: Array.isArray(raw.allowedIdentities) ? raw.allowedIdentities.map(String) : [],
    requireOrgMembership: raw.requireOrgMembership !== false,
    ipAllowCidrs: Array.isArray(raw.ipAllowCidrs) ? raw.ipAllowCidrs.map(String) : [],
    ipDenyCidrs: Array.isArray(raw.ipDenyCidrs) ? raw.ipDenyCidrs.map(String) : [],
    priority: typeof raw.priority === 'number' ? raw.priority : 100,
    enabled: Boolean(raw.enabled),
    createdByUserId: raw.createdByUserId ? String(raw.createdByUserId) : undefined,
    createdByEmail: raw.createdByEmail ? String(raw.createdByEmail) : undefined,
    enforcementStatus:
      (raw.enforcementStatus as AccessPolicy['enforcementStatus']) ||
      (authMode === 'idp_unavailable' ? 'Unavailable' : 'Configured'),
    createdAt: String(raw.createdAt || new Date().toISOString()),
    updatedAt: raw.updatedAt ? String(raw.updatedAt) : undefined,
    identityScope: raw.identityScope ? String(raw.identityScope) : undefined,
  };
}

export function normalizeIpRule(raw: Record<string, unknown>): IpRule {
  const cidr = String(raw.cidr || '');
  const parsed = parseAndNormalizeCIDR(cidr);
  const description = String(raw.description || raw.note || '');
  return {
    id: String(raw.id || ''),
    organizationId: String(raw.organizationId || ''),
    cidr: parsed.normalized || cidr,
    ipVersion: (raw.ipVersion === 6 || parsed.ipVersion === 6 ? 6 : 4) as 4 | 6,
    mode: raw.mode === 'Allowlist' ? 'Allowlist' : 'Blocklist',
    description,
    note: description || 'Manual entry',
    sortOrder: typeof raw.sortOrder === 'number' ? raw.sortOrder : 100,
    enabled: Boolean(raw.enabled),
    createdAt: String(raw.createdAt || new Date().toISOString()),
    updatedAt: raw.updatedAt ? String(raw.updatedAt) : undefined,
  };
}

export function normalizeRateLimitRule(raw: Record<string, unknown>): RateLimitRule {
  return {
    id: String(raw.id || ''),
    organizationId: String(raw.organizationId || ''),
    tunnelId: raw.tunnelId ? String(raw.tunnelId) : undefined,
    tunnelName: raw.tunnelName ? String(raw.tunnelName) : undefined,
    name: String(raw.name || ''),
    scope: raw.scope === 'per_tunnel' ? 'per_tunnel' : 'per_ip',
    pathPattern: String(raw.pathPattern || '/*'),
    requestsPerMinute: Number(raw.requestsPerMinute || 60),
    windowSec: Number(raw.windowSec || 60),
    burst: Number(raw.burst || 20),
    action: (raw.action as RateLimitRule['action']) || 'block_429',
    enabled: Boolean(raw.enabled),
    enforcementStatus: String(raw.enforcementStatus || 'Control API Enforced'),
    createdAt: raw.createdAt ? String(raw.createdAt) : undefined,
    updatedAt: raw.updatedAt ? String(raw.updatedAt) : undefined,
  };
}

export function normalizeSecurityEvent(raw: Record<string, unknown>): SecurityEvent {
  const ts = String(raw.createdAt || raw.timestamp || new Date().toISOString());
  return {
    id: String(raw.id || ''),
    organizationId: raw.organizationId ? String(raw.organizationId) : undefined,
    actorId: raw.actorId ? String(raw.actorId) : undefined,
    actorEmail: raw.actorEmail ? String(raw.actorEmail) : undefined,
    category: String(raw.category || 'auth'),
    severity: (raw.severity as SecurityEvent['severity']) || 'info',
    eventType: String(raw.eventType || ''),
    sourceIp: String(raw.sourceIp || '0.0.0.0'),
    target: String(raw.target || ''),
    outcome: String(raw.outcome || ''),
    enforcementMode: (raw.enforcementMode as SecurityEvent['enforcementMode']) || 'enforced',
    message: String(raw.message || `${String(raw.eventType || '')}: ${String(raw.outcome || '')}`),
    metadata: typeof raw.metadata === 'object' && raw.metadata !== null ? (raw.metadata as Record<string, unknown>) : undefined,
    timestamp: ts,
    createdAt: ts,
  };
}

export function normalizeAuditLog(raw: Record<string, unknown>): AuditLog {
  const ts = String(raw.createdAt || raw.timestamp || new Date().toISOString());
  const actor = String(raw.actorEmail || raw.actor || 'system');
  const role = ((raw.actorRole || raw.role || 'Viewer') as Role);
  return {
    id: String(raw.id || ''),
    organizationId: String(raw.organizationId || ''),
    actorId: raw.actorId ? String(raw.actorId) : undefined,
    actorEmail: actor,
    actorRole: role,
    timestamp: ts.includes('T') ? ts.replace('T', ' ').slice(0, 19) : ts,
    createdAt: ts,
    actor,
    role,
    action: String(raw.action || ''),
    target: String(raw.target || ''),
    correlationId: raw.correlationId ? String(raw.correlationId) : undefined,
    sourceIp: String(raw.sourceIp || ''),
    metadata: typeof raw.metadata === 'object' && raw.metadata !== null ? (raw.metadata as Record<string, unknown>) : undefined,
  };
}

export function normalizeApiToken(raw: Record<string, unknown>): ApiToken {
  const prefix = String(raw.tokenPrefix || raw.prefix || '');
  const revokedAt = raw.revokedAt ? String(raw.revokedAt) : undefined;
  const lastUsedAt = raw.lastUsedAt ? String(raw.lastUsedAt) : undefined;
  const status: ApiToken['status'] =
    raw.status === 'Revoked' || raw.revoked === true || Boolean(revokedAt)
      ? 'Revoked'
      : raw.status === 'Expired'
        ? 'Expired'
        : 'Active';
  return {
    id: String(raw.id || ''),
    organizationId: String(raw.organizationId || ''),
    userId: raw.userId ? String(raw.userId) : undefined,
    name: String(raw.name || ''),
    tokenPrefix: prefix,
    prefix,
    scopes: Array.isArray(raw.scopes) ? raw.scopes.map(String) : [],
    createdByEmail: raw.createdByEmail ? String(raw.createdByEmail) : undefined,
    createdAt: String(raw.createdAt || new Date().toISOString()),
    expiresAt: String(raw.expiresAt || ''),
    lastUsedAt,
    lastUsed: lastUsedAt || (raw.lastUsed ? String(raw.lastUsed) : 'Never'),
    revokedAt,
    status,
    revoked: status === 'Revoked',
  };
}
