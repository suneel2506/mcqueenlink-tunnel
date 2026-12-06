import type {
  CertificateStatus,
  DnsRecord,
  DnsRecordType,
  Domain,
  DomainStatus,
  DomainVerificationChallenge,
  Tunnel,
  TunnelHostnameBinding,
} from '../types';

const FQDN_PATTERN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const MULTI_LABEL_SUB_PATTERN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const DNS_RECORD_NAME_PATTERN = /^(@|\*|[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*)$/;
const IPV4_PATTERN = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

function isValidIPv6Address(raw: string): boolean {
  const s = raw.trim();
  if (!s || !s.includes(':') || s.includes(' ')) return false;
  if (s.split('::').length > 2) return false;
  const groups = s.split(':').filter((part) => part.length > 0);
  if (groups.length === 0 || groups.length > 8) return false;
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

export function validateDomainInput(raw: string): {
  valid: boolean;
  normalized: string;
  error?: string;
} {
  const normalized = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!normalized) {
    return { valid: false, normalized, error: 'Domain name is required.' };
  }
  if (normalized.length < 3 || normalized.length > 253) {
    return { valid: false, normalized, error: 'Domain name must be between 3 and 253 characters.' };
  }
  if (/[*/\\:@?#\s]/.test(normalized)) {
    return {
      valid: false,
      normalized,
      error: 'Enter a plain domain name without schemes, ports, paths, or wildcards.',
    };
  }
  if (IPV4_PATTERN.test(normalized) || isValidIPv6Address(normalized)) {
    return { valid: false, normalized, error: 'Domain name cannot be an IP address literal.' };
  }
  if (
    normalized === 'localhost' ||
    normalized.endsWith('.localhost') ||
    normalized.endsWith('.localdomain')
  ) {
    return { valid: false, normalized, error: 'Reserved loopback domains are not allowed.' };
  }
  if (!FQDN_PATTERN.test(normalized)) {
    return {
      valid: false,
      normalized,
      error: 'Enter a valid domain such as services.yourdomain.org.',
    };
  }
  return { valid: true, normalized };
}

export function validateSubdomainInput(raw: string): {
  valid: boolean;
  normalized: string;
  error?: string;
} {
  const normalized = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!normalized || normalized === '@') {
    return { valid: true, normalized: '@' };
  }
  if (normalized.length > 128) {
    return { valid: false, normalized, error: 'Subdomain cannot exceed 128 characters.' };
  }
  if (!MULTI_LABEL_SUB_PATTERN.test(normalized)) {
    return {
      valid: false,
      normalized,
      error: 'Subdomain must use lowercase letters, numbers, and hyphens (e.g. app or api.staging).',
    };
  }
  return { valid: true, normalized };
}

export function composeDomainHostname(subdomain: string, domainName: string): string {
  const dom = domainName.trim().toLowerCase().replace(/\.$/, '');
  const sub = subdomain.trim().toLowerCase().replace(/\.$/, '');
  if (!dom) return '';
  if (!sub || sub === '@') return dom;
  return `${sub}.${dom}`;
}

export function validatePhase6DnsRecord(input: {
  type: DnsRecordType;
  name: string;
  content: string;
  ttl: number;
  priority?: number;
}): { valid: boolean; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const name = input.name.trim().toLowerCase();
  const content = input.content.trim();

  if (!name) {
    errors.name = 'Record name is required (use @ for root).';
  } else if (name.length > 190 || !DNS_RECORD_NAME_PATTERN.test(name)) {
    errors.name = 'Use @, *, or valid DNS label(s) such as app or _mcqueenlink-verification.';
  }

  if (!content) {
    errors.content = 'Record value or target is required.';
  } else if (content.length > 512) {
    errors.content = 'Record value cannot exceed 512 characters.';
  } else {
    switch (input.type) {
      case 'A':
        if (!IPV4_PATTERN.test(content)) {
          errors.content = 'A records require a valid IPv4 address (e.g. 203.0.113.42).';
        }
        break;
      case 'AAAA':
        if (!isValidIPv6Address(content)) {
          errors.content = 'AAAA records require a valid IPv6 address (e.g. 2001:db8::1).';
        }
        break;
      case 'CNAME': {
        const target = content.toLowerCase().replace(/\.$/, '');
        if (IPV4_PATTERN.test(target) || isValidIPv6Address(target) || !FQDN_PATTERN.test(target)) {
          errors.content = 'CNAME records require a valid target domain hostname.';
        }
        break;
      }
      case 'MX': {
        const target = content.toLowerCase().replace(/\.$/, '');
        if (IPV4_PATTERN.test(target) || isValidIPv6Address(target) || !FQDN_PATTERN.test(target)) {
          errors.content = 'MX records require a valid mail server hostname.';
        }
        if (
          input.priority !== undefined &&
          (!Number.isInteger(input.priority) || input.priority < 0 || input.priority > 65535)
        ) {
          errors.priority = 'MX priority must be between 0 and 65535.';
        }
        break;
      }
      case 'TXT':
      case 'SRV':
        if (/[\r\n\0]/.test(content)) {
          errors.content = 'Record value cannot contain newline or control characters.';
        }
        break;
    }
  }

  if (!Number.isFinite(input.ttl) || input.ttl < 60 || input.ttl > 86400) {
    errors.ttl = 'TTL must be between 60 and 86,400 seconds.';
  }

  return { valid: Object.keys(errors).length === 0, errors };
}

export function isDomainOwnershipVerified(status: DomainStatus | string): boolean {
  return status === 'Verified' || status === 'Active' || status === 'Verified (Demo)';
}

export function checkHostnameConflict(
  candidateHostname: string,
  tunnels: Tunnel[],
  hostnames: TunnelHostnameBinding[] = [],
  ignoreTunnelId?: string,
): { conflict: boolean; reason?: string; ownerTunnelName?: string } {
  const normalized = candidateHostname.trim().toLowerCase();
  if (!normalized) return { conflict: false };

  const tunnelMatch = tunnels.find(
    (t) => t.id !== ignoreTunnelId && t.hostname.trim().toLowerCase() === normalized,
  );
  if (tunnelMatch) {
    return {
      conflict: true,
      ownerTunnelName: tunnelMatch.name,
      reason: `Hostname ${normalized} is already assigned to tunnel "${tunnelMatch.name}".`,
    };
  }

  const bindingMatch = hostnames.find(
    (h) => h.tunnelId !== ignoreTunnelId && h.hostname.trim().toLowerCase() === normalized,
  );
  if (bindingMatch) {
    return {
      conflict: true,
      ownerTunnelName: bindingMatch.tunnelName,
      reason: `Hostname ${normalized} is already reserved by another tunnel binding.`,
    };
  }

  return { conflict: false };
}

export type DomainSortField = 'name' | 'status' | 'createdAt';

export function filterAndSortDomains(
  domains: Domain[],
  options: {
    search: string;
    status: DomainStatus | 'All';
    sortBy: DomainSortField;
    sortDir: 'asc' | 'desc';
  },
): Domain[] {
  const q = options.search.trim().toLowerCase();
  const filtered = domains.filter((d) => {
    if (options.status !== 'All' && d.status !== options.status) {
      return false;
    }
    if (!q) return true;
    return (
      d.domainName.toLowerCase().includes(q) ||
      d.dnsProvider.toLowerCase().includes(q) ||
      d.status.toLowerCase().includes(q) ||
      d.id.toLowerCase().includes(q)
    );
  });

  const dir = options.sortDir === 'asc' ? 1 : -1;
  return [...filtered].sort((a, b) => {
    switch (options.sortBy) {
      case 'name':
        return a.domainName.localeCompare(b.domainName) * dir;
      case 'status':
        return a.status.localeCompare(b.status) * dir;
      case 'createdAt':
      default:
        return a.createdAt.localeCompare(b.createdAt) * dir;
    }
  });
}

export interface CustomerDnsInstruction {
  id: string;
  purpose: 'Ownership Verification' | 'Tunnel Ingress Routing';
  recordType: DnsRecordType;
  hostLabel: string;
  fqdn: string;
  targetValue: string;
  ttl: number;
  note: string;
}

export function buildCustomerDnsInstructions(
  domain: Domain,
  challenge?: DomainVerificationChallenge | null,
  hostnames: TunnelHostnameBinding[] = [],
): CustomerDnsInstruction[] {
  const txtValue = challenge?.challengeValue || domain.verificationToken;
  const verifyHost = challenge?.recordName || `_mcqueenlink-verification.${domain.domainName}`;

  const instructions: CustomerDnsInstruction[] = [
    {
      id: `inst_txt_${domain.id}`,
      purpose: 'Ownership Verification',
      recordType: 'TXT',
      hostLabel: '_mcqueenlink-verification',
      fqdn: verifyHost,
      targetValue: txtValue,
      ttl: 300,
      note: 'Publish this TXT record at your registrar/DNS host, then click Verify Ownership to run a real DNS TXT lookup.',
    },
  ];

  for (const h of hostnames) {
    const label = h.subdomain === '@' || !h.subdomain ? '@' : h.subdomain;
    instructions.push({
      id: `inst_cname_${h.id}`,
      purpose: 'Tunnel Ingress Routing',
      recordType: 'CNAME',
      hostLabel: label,
      fqdn: h.hostname,
      targetValue: `${h.tunnelId.replace(/_/g, '-')}.tunnel.mcqueenlink.net`,
      ttl: 300,
      note: 'Customer DNS instruction for tunnel hostname routing (live edge routing activates once relay infrastructure is linked).',
    });
  }

  return instructions;
}

export function splitDnsRecordsByAuthority(records: DnsRecord[]): {
  providerManaged: DnsRecord[];
  customerInstructions: DnsRecord[];
} {
  const providerManaged: DnsRecord[] = [];
  const customerInstructions: DnsRecord[] = [];
  for (const r of records) {
    if (r.managedBy === 'provider_managed') {
      providerManaged.push(r);
    } else {
      customerInstructions.push(r);
    }
  }
  return { providerManaged, customerInstructions };
}

export function getDomainStatusTone(status: DomainStatus | string): {
  badgeClass: string;
  textClass: string;
} {
  switch (status) {
    case 'Verified':
    case 'Active':
    case 'Verified (Demo)':
      return {
        badgeClass:
          'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
        textClass: 'text-emerald-700 dark:text-emerald-400',
      };
    case 'Pending Verification':
      return {
        badgeClass: 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30',
        textClass: 'text-amber-700 dark:text-amber-400',
      };
    case 'DNS Misconfigured':
    case 'Error':
      return {
        badgeClass: 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/30',
        textClass: 'text-rose-700 dark:text-rose-400',
      };
    case 'Disabled':
    default:
      return {
        badgeClass: 'bg-slate-500/10 text-slate-600 dark:text-slate-300 border-slate-500/30',
        textClass: 'text-slate-600 dark:text-slate-400',
      };
  }
}

export function getCertificateStatusTone(status: CertificateStatus | string): {
  badgeClass: string;
  textClass: string;
} {
  switch (status) {
    case 'Issued':
    case 'Active':
    case 'Issued (Simulated)':
      return {
        badgeClass:
          'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
        textClass: 'text-emerald-700 dark:text-emerald-400',
      };
    case 'Pending':
    case 'Pending DNS':
      return {
        badgeClass: 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border-cyan-500/30',
        textClass: 'text-cyan-700 dark:text-cyan-400',
      };
    case 'Renewal Required':
    case 'Expiring Soon':
      return {
        badgeClass: 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30',
        textClass: 'text-amber-700 dark:text-amber-400',
      };
    case 'Expired':
    case 'Failed':
      return {
        badgeClass: 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/30',
        textClass: 'text-rose-700 dark:text-rose-400',
      };
    case 'Not Configured':
    case 'Not Provisioned':
    default:
      return {
        badgeClass: 'bg-slate-500/10 text-slate-600 dark:text-slate-300 border-slate-500/30',
        textClass: 'text-slate-600 dark:text-slate-400',
      };
  }
}
