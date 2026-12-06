import type {
  Connector,
  ConnectorArch,
  ConnectorInstallExamples,
  ConnectorOS,
  ConnectorPlatform,
  ConnectorStatus,
  CreateTunnelInput,
  DnsReadinessStatus,
  DnsRecordType,
  DomainStatus,
  TunnelDesiredState,
  TunnelObservedState,
  TunnelProtocol,
} from '../types';

export interface ValidationResult {
  valid: boolean;
  errors: Record<string, string>;
}

const HOSTNAME_REGEX = /^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))+$/;
const SINGLE_LABEL_REGEX = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_LITERAL_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const IPV4_CIDR_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/([0-9]|[1-2][0-9]|3[0-2]))?$/;

export function generateTunnelId(): string {
  const bytes = new Uint8Array(6);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `tnl_${hex}`;
}

export function isValidLocalOrigin(origin: string): boolean {
  const trimmed = origin.trim();
  if (!trimmed) return false;
  try {
    const url = new URL(trimmed);
    if (!['http:', 'https:', 'ws:', 'wss:', 'tcp:'].includes(url.protocol)) {
      return false;
    }
    if (!url.hostname) return false;
    if (url.port) {
      const portNum = Number(url.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return false;
      }
    }
    return validateServiceAddress(url.hostname) === null;
  } catch {
    return false;
  }
}

export function isValidHostname(hostname: string): boolean {
  const trimmed = hostname.trim().toLowerCase();
  if (trimmed.length < 3 || trimmed.length > 253) return false;
  if (IPV4_LITERAL_REGEX.test(trimmed)) return false;
  if (trimmed === 'localhost' || trimmed.endsWith('.localhost') || trimmed.endsWith('.localdomain')) {
    return false;
  }
  return HOSTNAME_REGEX.test(trimmed);
}

export function validateTunnelHostname(hostname: string): string | null {
  const trimmed = hostname.trim().toLowerCase();
  if (!trimmed) return 'Public hostname is required.';
  if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes(':') || trimmed.includes('*')) {
    return 'Enter a plain FQDN without schemes, ports, paths, or wildcards.';
  }
  if (IPV4_LITERAL_REGEX.test(trimmed)) {
    return 'Hostname cannot be an IP address literal.';
  }
  if (trimmed === 'localhost' || trimmed.endsWith('.localhost') || trimmed.endsWith('.localdomain')) {
    return 'Hostname cannot use reserved loopback domains.';
  }
  if (!isValidHostname(trimmed)) {
    return 'Enter a valid hostname (e.g. app.mcqueen.example).';
  }
  return null;
}

export function validateServiceAddress(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return 'Local service address is required.';
  if (trimmed.length > 128) return 'Service address cannot exceed 128 characters.';
  if (trimmed.includes('://') || /[\s/\\@?#]/.test(trimmed)) {
    return 'Enter a host or local IP without scheme or path (e.g. 127.0.0.1).';
  }
  const bare = trimmed.replace(/^\[/, '').replace(/\]$/, '');
  if (bare === 'localhost' || bare === '::1' || bare === 'host.docker.internal' || bare === 'gateway.docker.internal') {
    return null;
  }
  const ipv4Match = IPV4_LITERAL_REGEX.exec(bare);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((v) => Number(v));
    if (octets.some((o) => o < 0 || o > 255)) {
      return 'Enter a valid IPv4 address.';
    }
    const [a, b] = octets;
    if (a === 0) return 'Wildcard 0.0.0.0 addresses cannot be used as a tunnel target.';
    if (a === 169 && b === 254) return 'Link-local and cloud metadata addresses (169.254.x.x) are blocked.';
    if (a >= 224) return 'Multicast and reserved IP addresses are not allowed.';
    const isLoopback = a === 127;
    const isPrivate = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
    if (!isLoopback && !isPrivate) {
      return 'Only loopback (127.0.0.1) or private LAN RFC1918 IP addresses are permitted.';
    }
    return null;
  }
  if (SINGLE_LABEL_REGEX.test(bare)) {
    return null;
  }
  if (
    HOSTNAME_REGEX.test(bare) &&
    (bare.endsWith('.local') || bare.endsWith('.internal') || bare.endsWith('.lan') || bare.endsWith('.home'))
  ) {
    return null;
  }
  return 'Use localhost, a loopback/private LAN IP (127.0.0.1, 192.168.x.x, 10.x.x.x), or an internal service name.';
}

export function validateServicePort(port: number | string): string | null {
  const num = typeof port === 'number' ? port : Number(String(port).trim());
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    return 'Port must be a whole number between 1 and 65535.';
  }
  return null;
}

export function validateServicePath(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > 128) return 'Path prefix cannot exceed 128 characters.';
  if (!trimmed.startsWith('/')) return 'Path prefix must start with "/".';
  if (trimmed.includes('..') || /[\s?#\\]/.test(trimmed)) {
    return 'Path prefix cannot contain "..", spaces, or query characters.';
  }
  return null;
}

export function validateTunnelDescription(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length > 280) {
    return 'Description cannot exceed 280 characters.';
  }
  return null;
}

export function composeLocalOrigin(
  protocol: TunnelProtocol,
  address: string,
  port: number,
  path = '/',
): string {
  const scheme =
    protocol === 'HTTPS'
      ? 'https'
      : protocol === 'WebSocket'
        ? 'ws'
        : protocol === 'TCP'
          ? 'tcp'
          : 'http';
  const cleanAddr = address.trim().toLowerCase();
  const formattedHost = cleanAddr.includes(':') && !cleanAddr.startsWith('[') ? `[${cleanAddr}]` : cleanAddr;
  const cleanPath = path.trim() || '/';
  const base = `${scheme}://${formattedHost}:${port}`;
  if (cleanPath !== '/' && scheme !== 'tcp') {
    return `${base}${cleanPath}`;
  }
  return base;
}

export function deriveObservedState(
  desiredState: TunnelDesiredState,
  connectorId?: string,
): TunnelObservedState {
  if (desiredState === 'stopped') {
    return 'Offline';
  }
  if (!connectorId || !connectorId.trim()) {
    return 'Waiting for connector';
  }
  return 'Pending';
}

export function computeDnsReadiness(
  domainStatus: DomainStatus | undefined,
  hostname: string,
): DnsReadinessStatus {
  if (!hostname.trim()) return 'Unconfigured';
  if (domainStatus && domainStatus.toLowerCase().includes('verified')) {
    return 'Domain Verified (Pending Relay)';
  }
  return 'Pending DNS';
}

export interface TunnelWizardDraft {
  name: string;
  description: string;
  serviceAddress: string;
  servicePort: string;
  protocol: 'HTTP' | 'HTTPS' | 'WebSocket';
  servicePath: string;
  domainId: string;
  domainName: string;
  subdomain: string;
  customHostname: string;
  useCustomHostname: boolean;
  connectorId: string;
  desiredState: TunnelDesiredState;
}

export function resolveWizardHostname(draft: Pick<TunnelWizardDraft, 'useCustomHostname' | 'customHostname' | 'subdomain' | 'domainName'>): string {
  if (draft.useCustomHostname) {
    return draft.customHostname.trim().toLowerCase();
  }
  const sub = draft.subdomain.trim().toLowerCase();
  const dom = draft.domainName.trim().toLowerCase();
  if (!dom) return sub;
  if (!sub || sub === '@') return dom;
  return `${sub}.${dom}`;
}

export function validateTunnelWizardStep(step: 1 | 2 | 3 | 4 | 5, draft: TunnelWizardDraft): ValidationResult {
  const errors: Record<string, string> = {};

  const checkStep1 = () => {
    const name = draft.name.trim();
    if (!name) {
      errors.name = 'Tunnel name is required.';
    } else if (name.length < 3) {
      errors.name = 'Tunnel name must be at least 3 characters.';
    } else if (name.length > 64) {
      errors.name = 'Tunnel name cannot exceed 64 characters.';
    } else if (!/^[a-zA-Z0-9][a-zA-Z0-9 _.-]*$/.test(name)) {
      errors.name = 'Use letters, numbers, spaces, hyphens, dots, or underscores.';
    }
    const descErr = validateTunnelDescription(draft.description);
    if (descErr) errors.description = descErr;
  };

  const checkStep2 = () => {
    const addrErr = validateServiceAddress(draft.serviceAddress);
    if (addrErr) errors.serviceAddress = addrErr;
    const portErr = validateServicePort(draft.servicePort);
    if (portErr) errors.servicePort = portErr;
    const pathErr = validateServicePath(draft.servicePath);
    if (pathErr) errors.servicePath = pathErr;
    if (!['HTTP', 'HTTPS', 'WebSocket'].includes(draft.protocol)) {
      errors.protocol = 'Protocol must be HTTP, HTTPS, or WebSocket.';
    }
  };

  const checkStep3 = () => {
    const fullHostname = resolveWizardHostname(draft);
    const hostErr = validateTunnelHostname(fullHostname);
    if (hostErr) {
      errors.hostname = hostErr;
    }
  };

  if (step === 1) {
    checkStep1();
  } else if (step === 2) {
    checkStep2();
  } else if (step === 3) {
    checkStep3();
  } else if (step === 5) {
    checkStep1();
    checkStep2();
    checkStep3();
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function isValidEmail(email: string): boolean {
  return EMAIL_REGEX.test(email.trim());
}

export function isValidIpOrCidr(value: string): boolean {
  return IPV4_CIDR_REGEX.test(value.trim());
}

export function validateCreateTunnel(
  input: CreateTunnelInput,
  options: { requireConnector?: boolean } = { requireConnector: true },
): ValidationResult {
  const errors: Record<string, string> = {};

  const name = input.name.trim();
  if (!name) {
    errors.name = 'Tunnel name is required.';
  } else if (name.length < 3) {
    errors.name = 'Tunnel name must be at least 3 characters.';
  } else if (name.length > 64) {
    errors.name = 'Tunnel name cannot exceed 64 characters.';
  } else if (!/^[a-zA-Z0-9][a-zA-Z0-9 _.-]*$/.test(name)) {
    errors.name = 'Use letters, numbers, spaces, hyphens, dots, or underscores.';
  }

  if (options.requireConnector !== false && !input.connectorId.trim()) {
    errors.connectorId = 'Assign a connector agent to this tunnel.';
  }

  const hostErr = validateTunnelHostname(input.hostname);
  if (hostErr) {
    errors.hostname = hostErr;
  }

  if (input.serviceAddress !== undefined || input.servicePort !== undefined) {
    const addrErr = validateServiceAddress(input.serviceAddress || '');
    if (addrErr) errors.serviceAddress = addrErr;
    const portErr = validateServicePort(input.servicePort ?? 0);
    if (portErr) errors.servicePort = portErr;
    if (input.servicePath) {
      const pathErr = validateServicePath(input.servicePath);
      if (pathErr) errors.servicePath = pathErr;
    }
  } else if (!input.localOrigin.trim()) {
    errors.localOrigin = 'Local origin address is required.';
  } else if (!isValidLocalOrigin(input.localOrigin)) {
    errors.localOrigin = 'Use a valid local URL with scheme (e.g. http://127.0.0.1:8080).';
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function validateDnsRecord(input: {
  type: DnsRecordType;
  name: string;
  content: string;
  ttl: number;
}): ValidationResult {
  const errors: Record<string, string> = {};
  if (!input.name.trim()) {
    errors.name = 'Record name is required (use @ for root).';
  }
  if (!input.content.trim()) {
    errors.content = 'Record target or value is required.';
  } else if (input.type === 'A' && !isValidIpOrCidr(input.content.trim())) {
    errors.content = 'A records require a valid IPv4 address.';
  } else if (input.type === 'CNAME' && !isValidHostname(input.content.trim())) {
    errors.content = 'CNAME records require a valid target hostname.';
  }

  if (!Number.isFinite(input.ttl) || input.ttl < 60 || input.ttl > 86400) {
    errors.ttl = 'TTL must be between 60 and 86,400 seconds.';
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function validateDomainName(domainName: string): ValidationResult {
  const errors: Record<string, string> = {};
  const trimmed = domainName.trim().toLowerCase();
  if (!trimmed) {
    errors.domainName = 'Domain name is required.';
  } else if (!isValidHostname(trimmed)) {
    errors.domainName = 'Enter a valid domain such as services.example.org.';
  }
  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function validatePasswordStrength(password: string): string | null {
  if (password.length < 10) {
    return 'Password must be at least 10 characters.';
  }
  if (password.length > 128) {
    return 'Password cannot exceed 128 characters.';
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/\d/.test(password)) {
    return 'Include uppercase, lowercase, and at least one number.';
  }
  return null;
}

export interface PasswordStrengthEvaluation {
  score: 0 | 1 | 2 | 3 | 4;
  label: 'Empty' | 'Weak' | 'Fair' | 'Good' | 'Strong';
  checks: {
    minLength: boolean;
    hasUpper: boolean;
    hasLower: boolean;
    hasDigit: boolean;
    hasSymbol: boolean;
  };
}

export function evaluatePasswordStrength(password: string): PasswordStrengthEvaluation {
  const checks = {
    minLength: password.length >= 10,
    hasUpper: /[A-Z]/.test(password),
    hasLower: /[a-z]/.test(password),
    hasDigit: /\d/.test(password),
    hasSymbol: /[^A-Za-z0-9]/.test(password),
  };

  if (!password) {
    return { score: 0, label: 'Empty', checks };
  }

  let points = 0;
  if (checks.minLength) points += 1;
  if (checks.hasUpper && checks.hasLower) points += 1;
  if (checks.hasDigit) points += 1;
  if (checks.hasSymbol || password.length >= 14) points += 1;

  if (!checks.minLength && points > 1) {
    points = 1;
  }

  const score = Math.min(4, Math.max(1, points)) as 1 | 2 | 3 | 4;
  const labels: Record<1 | 2 | 3 | 4, 'Weak' | 'Fair' | 'Good' | 'Strong'> = {
    1: 'Weak',
    2: 'Fair',
    3: 'Good',
    4: 'Strong',
  };
  return { score, label: labels[score], checks };
}

export function validateRegistrationInput(input: {
  fullName: string;
  email: string;
  password: string;
  confirmPassword: string;
  workspaceName?: string;
  acceptTerms: boolean;
}): ValidationResult {
  const errors: Record<string, string> = {};
  const trimmedName = input.fullName.trim();
  if (trimmedName.length < 2) {
    errors.fullName = 'Full name must be at least 2 characters.';
  } else if (trimmedName.length > 80) {
    errors.fullName = 'Full name cannot exceed 80 characters.';
  }

  if (!isValidEmail(input.email)) {
    errors.email = 'Enter a valid email address.';
  }

  if (input.workspaceName && input.workspaceName.trim().length > 80) {
    errors.workspaceName = 'Workspace name cannot exceed 80 characters.';
  }

  const pwError = validatePasswordStrength(input.password);
  if (pwError) {
    errors.password = pwError;
  }

  if (input.password !== input.confirmPassword) {
    errors.confirmPassword = 'Passwords do not match.';
  }

  if (!input.acceptTerms) {
    errors.acceptTerms = 'Accept the Fair Use Policy, Terms, and Privacy Policy to continue.';
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function validateResetPasswordInput(input: {
  token: string;
  password: string;
  confirmPassword: string;
}): ValidationResult {
  const errors: Record<string, string> = {};
  if (input.token.trim().length < 16) {
    errors.token = 'Enter the valid reset token from your email link.';
  }
  const pwError = validatePasswordStrength(input.password);
  if (pwError) {
    errors.password = pwError;
  }
  if (input.password !== input.confirmPassword) {
    errors.confirmPassword = 'Passwords do not match.';
  }
  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

// ============================================================================
// Phase 5 Connector Management, Wizard Validation & Heartbeat Health Evaluation
// ============================================================================

export const DEFAULT_CONNECTOR_HEARTBEAT_TIMEOUT_SEC = 90;

export function generateConnectorId(): string {
  const bytes = new Uint8Array(6);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `agt_${hex}`;
}

export function generateSingleUseEnrollmentToken(): { token: string; prefix: string } {
  const bytes = new Uint8Array(24);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const token = `mql_enr_${hex}`;
  return { token, prefix: token.slice(0, 16) };
}

export function generateAgentCredentialToken(): { token: string; prefix: string } {
  const bytes = new Uint8Array(24);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const token = `mql_agt_${hex}`;
  return { token, prefix: token.slice(0, 16) };
}

export function normalizeConnectorOS(connector: Pick<Connector, 'os' | 'platform'>): ConnectorOS {
  if (connector.os === 'Windows' || connector.os === 'Linux') {
    return connector.os;
  }
  if ((connector.platform || '').toLowerCase().startsWith('windows')) {
    return 'Windows';
  }
  return 'Linux';
}

export function normalizeConnectorArch(connector: Pick<Connector, 'arch' | 'platform'>): ConnectorArch {
  if (connector.arch === 'amd64' || connector.arch === 'arm64') {
    return connector.arch;
  }
  if ((connector.platform || '').toLowerCase().includes('arm64')) {
    return 'arm64';
  }
  return 'amd64';
}

export function normalizeConnectorOSAndPlatform(
  osInput?: string,
  platformInput?: string,
): { os: ConnectorOS; platform: ConnectorPlatform } {
  const osClean = (osInput || '').trim().toLowerCase();
  const platClean = (platformInput || '').trim();
  const platLower = platClean.toLowerCase();

  let os: ConnectorOS = 'Linux';
  if (osClean === 'windows' || platLower.startsWith('windows')) {
    os = 'Windows';
  }

  let platform: ConnectorPlatform = 'Linux amd64';
  if (os === 'Windows') {
    platform = 'Windows amd64';
  } else if (platLower.includes('arm64')) {
    platform = 'Linux arm64';
  } else {
    platform = 'Linux amd64';
  }

  return { os, platform };
}

export function resolveConnectorPlatformLabel(os: ConnectorOS, arch: ConnectorArch = 'amd64'): ConnectorPlatform {
  if (os === 'Windows') {
    return 'Windows amd64';
  }
  return arch === 'arm64' ? 'Linux arm64' : 'Linux amd64';
}

export function validateConnectorName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) {
    return 'Connector name is required.';
  }
  if (trimmed.length < 3) {
    return 'Connector name must be at least 3 characters.';
  }
  if (trimmed.length > 64) {
    return 'Connector name cannot exceed 64 characters.';
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9 _.-]*$/.test(trimmed)) {
    return 'Connector name must start with a letter or number and contain only letters, numbers, spaces, dots, hyphens, or underscores.';
  }
  return null;
}

export function validateConnectorDescription(description?: string): string | null {
  const trimmed = (description || '').trim();
  if (trimmed.length > 280) {
    return 'Description cannot exceed 280 characters.';
  }
  return null;
}

export interface ConnectorWizardDraft {
  name: string;
  description?: string;
  os: ConnectorOS;
  arch?: ConnectorArch;
  platform?: ConnectorPlatform;
}

export function validateConnectorWizardStep(
  step: 1 | 2,
  draft: ConnectorWizardDraft,
  existingConnectorNames: string[] = [],
): ValidationResult {
  const errors: Record<string, string> = {};

  if (step === 1) {
    const nameErr = validateConnectorName(draft.name);
    if (nameErr) {
      errors.name = nameErr;
    } else {
      const normalized = draft.name.trim().toLowerCase();
      if (existingConnectorNames.some((n) => n.trim().toLowerCase() === normalized)) {
        errors.name = 'A connector with this name already exists in the current organization.';
      }
    }
    const descErr = validateConnectorDescription(draft.description);
    if (descErr) {
      errors.description = descErr;
    }
  } else if (step === 2) {
    if (draft.os !== 'Windows' && draft.os !== 'Linux') {
      errors.os = 'Operating system must be Windows or Linux.';
    }
    if (draft.arch !== undefined && draft.arch !== 'amd64' && draft.arch !== 'arm64') {
      errors.arch = 'Architecture must be amd64 or arm64.';
    }
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function buildReferenceInstallExamples(
  nameOrId: string,
  osOrName: ConnectorOS | string,
  tokenOrOs: ConnectorOS | string,
  maybeToken?: string,
): ConnectorInstallExamples {
  const isFourArg = maybeToken !== undefined;
  const connectorName = isFourArg ? String(osOrName) : nameOrId;
  const enrollmentToken = isFourArg ? maybeToken : String(tokenOrOs);

  const windowsCommand = `# REFERENCE EXAMPLE ONLY (Phase 7 Agent Binary & Windows Service Installer)\n$env:MQL_ENROLLMENT_TOKEN="${enrollmentToken}"\n.\\mcqueenlink-agent.exe enroll --name "${connectorName}" --control-plane "https://control.mcqueenlink.local"\n.\\mcqueenlink-agent.exe service install --start`;
  const windowsService = `# REFERENCE EXAMPLE ONLY — Windows Service Management (PowerShell Admin)\nsc.exe create MCQueenLinkConnector binPath= "C:\\Program Files\\MCQueenLink\\mcqueenlink-agent.exe --service"\nsc.exe start MCQueenLinkConnector\nsc.exe query MCQueenLinkConnector`;
  const linuxCommand = `# REFERENCE EXAMPLE ONLY (Phase 7 Agent Binary & Linux systemd Service)\nexport MQL_ENROLLMENT_TOKEN="${enrollmentToken}"\nsudo mcqueenlink-agent enroll --name "${connectorName}" --control-plane "https://control.mcqueenlink.local"\nsudo systemctl enable --now mcqueenlink-connector.service`;
  const linuxSystemd = `# REFERENCE EXAMPLE ONLY — Linux systemd Unit (/etc/systemd/system/mcqueenlink-connector.service)\nsudo systemctl daemon-reload\nsudo systemctl enable --now mcqueenlink-connector\nsudo journalctl -u mcqueenlink-connector -f`;

  return {
    notice:
      'These installation and service registration commands are reference examples illustrating the enrollment and service architecture. Actual connector binaries and packaging scripts are implemented in Phase 7.',
    windowsCommand,
    windowsService,
    linuxCommand,
    linuxSystemd,
    windowsPowerShell: windowsCommand,
    windowsServiceCmd: windowsService,
    linuxShell: linuxCommand,
    linuxSystemdUnit: linuxSystemd,
  };
}

export function evaluateConnectorStatus(
  connector: Connector,
  nowMs: number = Date.now(),
  heartbeatTimeoutSec?: number,
): ConnectorStatus {
  if (connector.revokedAt || connector.status === 'Revoked') {
    return 'Revoked';
  }
  const effectiveTimeoutSec =
    heartbeatTimeoutSec ?? connector.heartbeatTimeoutSec ?? DEFAULT_CONNECTOR_HEARTBEAT_TIMEOUT_SEC;
  if (connector.status === 'Online' && connector.lastHeartbeatAt) {
    const hbMs = Date.parse(connector.lastHeartbeatAt);
    if (!Number.isNaN(hbMs)) {
      const timeoutMs = Math.max(1, effectiveTimeoutSec) * 1000;
      if (nowMs - hbMs > timeoutMs) {
        return 'Offline';
      }
    }
  }
  return connector.status;
}

export interface ConnectorFilterOptions {
  search?: string;
  os?: 'All' | ConnectorOS;
  status?: 'All' | ConnectorStatus;
  sortBy?: 'name' | 'createdAt' | 'lastSeenAt' | 'status' | 'assignedTunnels';
  sortDir?: 'asc' | 'desc';
  nowMs?: number;
  heartbeatTimeoutSec?: number;
}

export function filterAndSortConnectors(
  connectors: Connector[],
  options: ConnectorFilterOptions = {},
): Connector[] {
  const query = (options.search || '').trim().toLowerCase();
  const osFilter = options.os || 'All';
  const statusFilter = options.status || 'All';
  const sortBy = options.sortBy || 'createdAt';
  const dir = options.sortDir === 'asc' ? 1 : -1;
  const nowMs = options.nowMs ?? Date.now();
  const timeoutSec = options.heartbeatTimeoutSec ?? DEFAULT_CONNECTOR_HEARTBEAT_TIMEOUT_SEC;

  const evaluated = connectors.map((c) => {
    const status = evaluateConnectorStatus(c, nowMs, timeoutSec);
    const os = normalizeConnectorOS(c);
    const arch = normalizeConnectorArch(c);
    const registeredAt = c.registeredAt || c.createdAt || '';
    return {
      ...c,
      os,
      arch,
      status,
      registeredAt,
    };
  });

  const filtered = evaluated.filter((c) => {
    if (osFilter !== 'All' && c.os !== osFilter) {
      return false;
    }
    if (statusFilter !== 'All' && c.status !== statusFilter) {
      return false;
    }
    if (!query) return true;
    return (
      c.name.toLowerCase().includes(query) ||
      c.id.toLowerCase().includes(query) ||
      c.platform.toLowerCase().includes(query) ||
      (c.hostname || '').toLowerCase().includes(query) ||
      (c.description || '').toLowerCase().includes(query) ||
      c.version.toLowerCase().includes(query)
    );
  });

  return [...filtered].sort((a, b) => {
    switch (sortBy) {
      case 'name':
        return a.name.localeCompare(b.name) * dir;
      case 'status':
        return a.status.localeCompare(b.status) * dir;
      case 'assignedTunnels':
        return (a.assignedTunnels - b.assignedTunnels) * dir;
      case 'lastSeenAt': {
        const ta = a.lastHeartbeatAt || a.lastSeenAt || '';
        const tb = b.lastHeartbeatAt || b.lastSeenAt || '';
        return ta.localeCompare(tb) * dir;
      }
      case 'createdAt':
      default: {
        const ca = a.registeredAt || a.createdAt || a.id;
        const cb = b.registeredAt || b.createdAt || b.id;
        return ca.localeCompare(cb) * dir;
      }
    }
  });
}
