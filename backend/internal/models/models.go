package models

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	tunnelNamePattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._\-\s]{1,62}$`)
	hostnamePattern      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	singleLabelPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tunnelIDPattern      = regexp.MustCompile(`^tnl_[a-zA-Z0-9_-]{4,48}$`)
	ipv4LiteralPattern   = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
)

// Principal represents an authenticated caller attached to request context.
type Principal struct {
	UserID        string
	Email         string
	Role          string
	AuthMethod    string // "jwt-access", "dev-token", or "api-token"
	AllowedOrgIDs []string
	DefaultOrgID  string
	Scopes        []string
	SessionID     string
	FamilyID      string
	APITokenID    string
	APITokenName  string
}

// HealthStatus is returned by GET /api/v1/health.
type HealthStatus struct {
	Status      string `json:"status"`
	Service     string `json:"service"`
	Version     string `json:"version"`
	Environment string `json:"environment"`
	Database    string `json:"database"`
	Redis       string `json:"redis,omitempty"`
	WebSocket   string `json:"websocket,omitempty"`
	Relay       string `json:"relay,omitempty"`
	UptimeSec   int64  `json:"uptimeSec"`
}

// Organization matches the frontend Organization contract (extended in Phase 3).
type Organization struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
	AvatarURL   string `json:"avatarUrl"`
	Plan        string `json:"plan"`
	Region      string `json:"region"`
	Status      string `json:"status"`
	IsPersonal  bool   `json:"isPersonal"`
	OwnerUserID string `json:"ownerUserId"`
	CallerRole  string `json:"role,omitempty"`
	CreatedAt   string `json:"createdAt"`
	MemberCount int    `json:"memberCount"`
}

// TunnelRoute represents an HTTP/TCP routing entry attached to a tunnel.
type TunnelRoute struct {
	ID            string `json:"id"`
	Hostname      string `json:"hostname"`
	PathPrefix    string `json:"pathPrefix"`
	OriginAddress string `json:"originAddress"`
	Enabled       bool   `json:"enabled"`
}

// Tunnel matches the frontend Tunnel contract (extended in Phase 4).
type Tunnel struct {
	ID                 string        `json:"id"`
	OrganizationID     string        `json:"organizationId"`
	Name               string        `json:"name"`
	Description        string        `json:"description"`
	ConnectorID        string        `json:"connectorId"`
	ConnectorName      string        `json:"connectorName"`
	Hostname           string        `json:"hostname"`
	DomainID           string        `json:"domainId,omitempty"`
	Subdomain          string        `json:"subdomain,omitempty"`
	DNSReadinessStatus string        `json:"dnsReadinessStatus"`
	LocalOrigin        string        `json:"localOrigin"`
	ServiceAddress     string        `json:"serviceAddress"`
	ServicePort        int           `json:"servicePort"`
	ServicePath        string        `json:"servicePath"`
	Protocol           string        `json:"protocol"`
	Status             string        `json:"status"`
	DesiredState       string        `json:"desiredState"`
	ObservedState      string        `json:"observedState"`
	Enabled            bool          `json:"enabled"`
	Requests24h        int64         `json:"requests24h"`
	BandwidthGb        float64       `json:"bandwidthGb"`
	ErrorRate          float64       `json:"errorRate"`
	LatencyMs          int           `json:"latencyMs"`
	LastHeartbeat      string        `json:"lastHeartbeat"`
	LastConnectedAt    string        `json:"lastConnectedAt,omitempty"`
	StartedAt          string        `json:"startedAt,omitempty"`
	StoppedAt          string        `json:"stoppedAt,omitempty"`
	RestartedAt        string        `json:"restartedAt,omitempty"`
	CreatedAt          string        `json:"createdAt"`
	UpdatedAt          string        `json:"updatedAt,omitempty"`
	Routes             []TunnelRoute `json:"routes"`
}

// TunnelEvent records an organization-scoped tunnel lifecycle or configuration event.
type TunnelEvent struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organizationId"`
	TunnelID       string         `json:"tunnelId"`
	ActorID        string         `json:"actorId,omitempty"`
	ActorEmail     string         `json:"actorEmail"`
	ActorRole      string         `json:"actorRole"`
	EventType      string         `json:"eventType"`
	DesiredState   string         `json:"desiredState"`
	ObservedState  string         `json:"observedState"`
	Message        string         `json:"message"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CreatedAt      string         `json:"createdAt"`
}

// Connector matches the frontend Connector contract (extended in Phase 5).
type Connector struct {
	ID                  string `json:"id"`
	OrganizationID      string `json:"organizationId"`
	Name                string `json:"name"`
	Description         string `json:"description"`
	OS                  string `json:"os"`
	Arch                string `json:"arch"`
	Platform            string `json:"platform"`
	Hostname            string `json:"hostname"`
	Version             string `json:"version"`
	Transport           string `json:"transport"`
	Status              string `json:"status"`
	IPAddress           string `json:"ipAddress"`
	PublicKeyID         string `json:"publicKeyId"`
	TokenPrefix         string `json:"tokenPrefix,omitempty"`
	CredentialHash      string `json:"-"`
	AssignedTunnels     int    `json:"assignedTunnels"`
	LastSeen            string `json:"lastSeen"`
	LastSeenAt          string `json:"lastSeenAt,omitempty"`
	LastHeartbeatAt     string `json:"lastHeartbeatAt,omitempty"`
	RegisteredAt        string `json:"registeredAt"`
	CredentialIssuedAt  string `json:"credentialIssuedAt,omitempty"`
	CredentialRotatedAt string `json:"credentialRotatedAt,omitempty"`
	RevokedAt           string `json:"revokedAt,omitempty"`
	RevokedReason       string `json:"revokedReason,omitempty"`
	CreatedAt           string `json:"createdAt"`
	UpdatedAt           string `json:"updatedAt,omitempty"`
	CPUPercent          int    `json:"cpuPercent"`
	MemoryMb            int    `json:"memoryMb"`
	Uptime              string `json:"uptime"`
}

// Domain matches the frontend Domain contract (extended in Phase 6).
type Domain struct {
	ID                    string `json:"id"`
	OrganizationID        string `json:"organizationId"`
	DomainName            string `json:"domainName"`
	Status                string `json:"status"`
	VerificationToken     string `json:"verificationToken"`
	CertificateStatus     string `json:"certificateStatus"`
	CertificateExpiry     string `json:"certificateExpiry"`
	RoutedTunnels         int    `json:"routedTunnels"`
	CreatedAt             string `json:"createdAt"`
	DNSProvider           string `json:"dnsProvider"`
	ProviderMode          string `json:"providerMode,omitempty"`
	DNSConfigured         bool   `json:"dnsConfigured"`
	DNSStatusDetail       string `json:"dnsStatusDetail,omitempty"`
	VerifiedAt            string `json:"verifiedAt,omitempty"`
	LastCheckedAt         string `json:"lastCheckedAt,omitempty"`
	LastVerificationError string `json:"lastVerificationError,omitempty"`
	OwnershipLockedAt     string `json:"ownershipLockedAt,omitempty"`
}

// LogEntry matches the frontend LogEntry contract (extended in Phase 8 with category, connector & redacted metadata).
type LogEntry struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organizationId"`
	TunnelID       string         `json:"tunnelId,omitempty"`
	TunnelName     string         `json:"tunnelName,omitempty"`
	ConnectorID    string         `json:"connectorId,omitempty"`
	ConnectorName  string         `json:"connectorName,omitempty"`
	ActorID        string         `json:"actorId,omitempty"`
	ActorEmail     string         `json:"actorEmail,omitempty"`
	SourceIP       string         `json:"sourceIp,omitempty"`
	Category       string         `json:"category,omitempty"`
	Action         string         `json:"action,omitempty"`
	Timestamp      string         `json:"timestamp"`
	Level          string         `json:"level"`
	Component      string         `json:"component"`
	CorrelationID  string         `json:"correlationId"`
	Message        string         `json:"message"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

// AuditEvent persists security-sensitive mutations per organization.
type AuditEvent struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organizationId"`
	ActorID        string         `json:"actorId,omitempty"`
	ActorEmail     string         `json:"actorEmail"`
	ActorRole      string         `json:"actorRole"`
	Action         string         `json:"action"`
	Target         string         `json:"target"`
	CorrelationID  string         `json:"correlationId"`
	SourceIP       string         `json:"sourceIp"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CreatedAt      time.Time      `json:"createdAt"`
}

// APITokenRecord represents a stored hashed token row used during Bearer authentication.
type APITokenRecord struct {
	ID             string
	Name           string
	TokenPrefix    string
	TokenHash      string
	UserID         string
	UserEmail      string
	UserRole       string
	CreatedByEmail string
	OrganizationID string
	Scopes         []string
	ExpiresAt      time.Time
	LastUsedAt     *time.Time
	RevokedAt      *time.Time
	CreatedAt      time.Time
}

// OverviewAnalytics powers GET /api/v1/analytics/overview.
type OverviewAnalytics struct {
	OrganizationID    string  `json:"organizationId"`
	ActiveTunnels     int     `json:"activeTunnels"`
	TotalTunnels      int     `json:"totalTunnels"`
	ConnectedAgents   int     `json:"connectedAgents"`
	TotalAgents       int     `json:"totalAgents"`
	TotalRequests24h  int64   `json:"totalRequests24h"`
	BandwidthGb24h    float64 `json:"bandwidthGb24h"`
	FailedRequests24h int64   `json:"failedRequests24h"`
	AverageErrorRate  float64 `json:"averageErrorRate"`
	AverageLatencyMs  int     `json:"averageLatencyMs"`
	ServerUptimeSec   int64   `json:"serverUptimeSec"`
	GeneratedAt       string  `json:"generatedAt"`
}

// CreateTunnelRequest is the JSON payload for POST /api/v1/tunnels.
type CreateTunnelRequest struct {
	ID             string `json:"id,omitempty"`
	Name           string `json:"name"`
	Description    string `json:"description,omitempty"`
	ConnectorID    string `json:"connectorId,omitempty"`
	Hostname       string `json:"hostname"`
	DomainID       string `json:"domainId,omitempty"`
	Subdomain      string `json:"subdomain,omitempty"`
	LocalOrigin    string `json:"localOrigin,omitempty"`
	ServiceAddress string `json:"serviceAddress,omitempty"`
	ServicePort    int    `json:"servicePort,omitempty"`
	ServicePath    string `json:"servicePath,omitempty"`
	Protocol       string `json:"protocol"`
	DesiredState   string `json:"desiredState,omitempty"`
	Enabled        *bool  `json:"enabled,omitempty"`
}

// UpdateTunnelRequest is the JSON payload for PATCH /api/v1/tunnels/{id}.
type UpdateTunnelRequest struct {
	Name               *string `json:"name,omitempty"`
	Description        *string `json:"description,omitempty"`
	ConnectorID        *string `json:"connectorId,omitempty"`
	Hostname           *string `json:"hostname,omitempty"`
	DomainID           *string `json:"domainId,omitempty"`
	Subdomain          *string `json:"subdomain,omitempty"`
	DNSReadinessStatus *string `json:"dnsReadinessStatus,omitempty"`
	LocalOrigin        *string `json:"localOrigin,omitempty"`
	ServiceAddress     *string `json:"serviceAddress,omitempty"`
	ServicePort        *int    `json:"servicePort,omitempty"`
	ServicePath        *string `json:"servicePath,omitempty"`
	Protocol           *string `json:"protocol,omitempty"`
	DesiredState       *string `json:"desiredState,omitempty"`
	ObservedState      *string `json:"observedState,omitempty"`
	Enabled            *bool   `json:"enabled,omitempty"`
	Status             *string `json:"status,omitempty"`
}

// TunnelListFilter controls filtering, sorting, and pagination on GET /api/v1/tunnels.
type TunnelListFilter struct {
	Search        string
	Status        string
	DesiredState  string
	ObservedState string
	SortBy        string
	SortDir       string
	Page          int
	PageSize      int
}

// LogListFilter controls filtering, date bounds, and pagination on GET /api/v1/logs.
type LogListFilter struct {
	Level       string
	Category    string
	TunnelID    string
	ConnectorID string
	Search      string
	From        *time.Time
	To          *time.Time
	Page        int
	PageSize    int
}

// WSEventType enumerates supported real-time WebSocket channels.
type WSEventType string

const (
	WSEventTunnelStatus        WSEventType = "tunnel.status"
	WSEventConnectorHealth     WSEventType = "connector.health"
	WSEventTrafficUpdate       WSEventType = "traffic.update"
	WSEventNotificationCreated WSEventType = "notification.created"
	WSEventLogEntry            WSEventType = "log.entry"
	WSEventSecurityEvent       WSEventType = "security.event"
	WSEventDashboardRefresh    WSEventType = "dashboard.refresh"
	WSEventConnected           WSEventType = "system.connected"
)

// WSEvent is the versioned message envelope pushed to authenticated organization clients.
type WSEvent struct {
	Version        string      `json:"version"`
	Type           WSEventType `json:"type"`
	OrganizationID string      `json:"organizationId"`
	Timestamp      string      `json:"timestamp"`
	Payload        any         `json:"payload"`
}

// ValidateTunnelName validates a human-readable tunnel identifier.
func ValidateTunnelName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if len(trimmed) < 3 || len(trimmed) > 64 {
		return "", fmt.Errorf("tunnel name must be between 3 and 64 characters")
	}
	if !tunnelNamePattern.MatchString(trimmed) {
		return "", fmt.Errorf("tunnel name must start with an alphanumeric character and only include letters, numbers, spaces, dots, underscores, or hyphens")
	}
	return trimmed, nil
}

// ValidateTunnelID validates an optional caller-provided tunnel ID.
func ValidateTunnelID(id string) (string, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return "", nil
	}
	if !tunnelIDPattern.MatchString(trimmed) {
		return "", fmt.Errorf("tunnel ID must match pattern tnl_<alphanumeric>")
	}
	return trimmed, nil
}

// ValidateTunnelDescription bounds and cleans optional tunnel descriptions.
func ValidateTunnelDescription(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 280 {
		return "", fmt.Errorf("tunnel description cannot exceed 280 characters")
	}
	for _, r := range trimmed {
		if (r < 32 && r != '\n' && r != '\t') || r == 127 {
			return "", fmt.Errorf("tunnel description contains invalid control characters")
		}
	}
	return trimmed, nil
}

// ValidateHostname validates a safe DNS FQDN without schemes, ports, wildcards, IP literals, or reserved hosts.
func ValidateHostname(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if len(host) < 3 || len(host) > 253 {
		return "", fmt.Errorf("hostname must be a valid FQDN between 3 and 253 characters")
	}
	if strings.Contains(host, "*") || strings.Contains(host, "://") || strings.Contains(host, "/") || strings.Contains(host, ":") {
		return "", fmt.Errorf("hostname must be a plain FQDN without schemes, ports, paths, or wildcards")
	}
	if ipv4LiteralPattern.MatchString(host) || net.ParseIP(host) != nil {
		return "", fmt.Errorf("hostname cannot be an IP address literal")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".localdomain") {
		return "", fmt.Errorf("hostname cannot use reserved loopback domains")
	}
	if !hostnamePattern.MatchString(host) {
		return "", fmt.Errorf("hostname must be a valid domain name (e.g. app.home.example.com)")
	}
	return host, nil
}

// ValidateServiceAddress restricts tunnel targets to safe local/private addresses
// and blocks cloud metadata endpoints, unspecified bind addresses, and arbitrary public internet targets.
func ValidateServiceAddress(raw string) (string, error) {
	addr := strings.ToLower(strings.TrimSpace(raw))
	if addr == "" || len(addr) > 128 {
		return "", fmt.Errorf("service address is required and must be under 128 characters")
	}
	if strings.Contains(addr, "://") || strings.ContainsAny(addr, " /\\@?#") {
		return "", fmt.Errorf("service address must be a host or local IP without scheme or path")
	}
	// Strip brackets for IPv6 loopback like [::1]
	bare := strings.TrimPrefix(strings.TrimSuffix(addr, "]"), "[")

	if bare == "localhost" || bare == "host.docker.internal" || bare == "gateway.docker.internal" {
		return bare, nil
	}

	if ip := net.ParseIP(bare); ip != nil {
		if ip.IsUnspecified() {
			return "", fmt.Errorf("service address cannot be an unspecified wildcard address (%s)", bare)
		}
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return "", fmt.Errorf("service address cannot target link-local or metadata endpoints (%s)", bare)
		}
		if ip.IsLoopback() || ip.IsPrivate() {
			return bare, nil
		}
		return "", fmt.Errorf("service address must be loopback (127.0.0.1 / ::1) or a private RFC1918 LAN IP, not a public IP")
	}

	// Allow single-label container/service hostnames (e.g. "web", "grafana") or internal local suffixes.
	if singleLabelPattern.MatchString(bare) {
		return bare, nil
	}
	if hostnamePattern.MatchString(bare) {
		if strings.HasSuffix(bare, ".local") || strings.HasSuffix(bare, ".internal") || strings.HasSuffix(bare, ".lan") || strings.HasSuffix(bare, ".home") {
			return bare, nil
		}
	}
	return "", fmt.Errorf("service address must be localhost, a loopback/private LAN IP, or an internal service hostname")
}

// ValidateServicePort ensures the local service port is in [1, 65535].
func ValidateServicePort(port int) (int, error) {
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("service port must be between 1 and 65535")
	}
	return port, nil
}

// ValidateServicePath validates an optional local HTTP/WebSocket path prefix.
func ValidateServicePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/", nil
	}
	if len(trimmed) > 128 {
		return "", fmt.Errorf("service path cannot exceed 128 characters")
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("service path must start with '/'")
	}
	if strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, " \t\r\n?#\\") {
		return "", fmt.Errorf("service path cannot contain traversal sequences, whitespace, or query characters")
	}
	return trimmed, nil
}

// BuildLocalOrigin constructs a normalized local origin URL from protocol, address, port, and path.
func BuildLocalOrigin(protocol, address string, port int, path string) string {
	scheme := "http"
	switch protocol {
	case "HTTPS":
		scheme = "https"
	case "WebSocket":
		scheme = "ws"
	case "TCP":
		scheme = "tcp"
	}
	host := address
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	base := fmt.Sprintf("%s://%s:%d", scheme, host, port)
	if path != "" && path != "/" && scheme != "tcp" {
		return base + path
	}
	return base
}

// ParseLocalOriginParts extracts (address, port, path) from a validated localOrigin URL.
func ParseLocalOriginParts(origin, protocol string) (string, int, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || parsed.Host == "" {
		return "", 0, "/", fmt.Errorf("localOrigin must include scheme and host (e.g. http://127.0.0.1:8080)")
	}
	host := parsed.Hostname()
	validAddr, err := ValidateServiceAddress(host)
	if err != nil {
		return "", 0, "/", err
	}
	port := 80
	if strings.EqualFold(parsed.Scheme, "https") || strings.EqualFold(parsed.Scheme, "wss") || protocol == "HTTPS" {
		port = 443
	}
	if portStr := parsed.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil {
			return "", 0, "/", fmt.Errorf("localOrigin port must be numeric")
		}
		validPort, pErr := ValidateServicePort(p)
		if pErr != nil {
			return "", 0, "/", pErr
		}
		port = validPort
	}
	path, err := ValidateServicePath(parsed.Path)
	if err != nil {
		return "", 0, "/", err
	}
	return validAddr, port, path, nil
}

// ValidateLocalOrigin ensures the target origin uses a supported scheme and targets a safe local/private host.
func ValidateLocalOrigin(raw string) (string, error) {
	origin := strings.TrimSpace(raw)
	if origin == "" || len(origin) > 255 {
		return "", fmt.Errorf("localOrigin is required and must be under 255 characters")
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("localOrigin must include scheme and host (e.g. http://127.0.0.1:8080)")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "ws", "wss", "tcp":
	default:
		return "", fmt.Errorf("localOrigin scheme must be http, https, ws, wss, or tcp")
	}
	if _, _, _, err := ParseLocalOriginParts(origin, ""); err != nil {
		return "", err
	}
	return origin, nil
}

// ValidateProtocol ensures protocol is HTTP, HTTPS, WebSocket (or backward-compatible HTTP/HTTPS, TCP).
func ValidateProtocol(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "HTTP", nil
	}
	switch p {
	case "HTTP", "HTTPS", "WebSocket", "HTTP/HTTPS", "TCP":
		return p, nil
	default:
		return "", fmt.Errorf("protocol must be HTTP, HTTPS, WebSocket, HTTP/HTTPS, or TCP")
	}
}

// ValidateDesiredState validates desired tunnel lifecycle intent ("running" or "stopped").
func ValidateDesiredState(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "running", "stopped":
		return s, nil
	default:
		return "", fmt.Errorf("desiredState must be running or stopped")
	}
}

// ComputeObservedState honestly derives actual connection state from desired state and connector presence.
// Never reports Connected/Active until real connector/relay integration exists in Phase 5+.
func ComputeObservedState(desiredState, connectorID string) string {
	if desiredState == "stopped" {
		return "Offline"
	}
	if strings.TrimSpace(connectorID) == "" {
		return "Waiting for connector"
	}
	return "Pending"
}

// ComputeDNSReadiness honestly reports DNS readiness without fabricating live DNS propagation.
func ComputeDNSReadiness(domain *Domain, hostname string) string {
	if strings.TrimSpace(hostname) == "" {
		return "Unconfigured"
	}
	if domain != nil && (domain.Status == "Verified" || domain.Status == "Active" || strings.Contains(strings.ToLower(domain.Status), "verified")) {
		return "Domain Verified (Pending Relay)"
	}
	return "Pending DNS"
}

// ValidateTunnelStatus validates explicit legacy tunnel states.
func ValidateTunnelStatus(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case "Connected", "Disconnected", "Connecting", "Error", "Disabled", "Configured", "Waiting for connector", "Pending", "Offline":
		return strings.TrimSpace(raw), nil
	default:
		return "", fmt.Errorf("status must be a supported tunnel state")
	}
}

// ============================================================================
// Phase 2 Customer Authentication & Session Models
// ============================================================================

var (
	emailPattern = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	slugStripper = regexp.MustCompile(`[^a-z0-9]+`)
)

// UserRecord represents a persisted user row in PostgreSQL.
type UserRecord struct {
	ID              string
	Name            string
	Email           string
	PasswordHash    string
	Status          string
	MFAEnabled      bool
	EmailVerifiedAt *time.Time
	TermsAcceptedAt *time.Time
	LastActiveAt    *time.Time
	CreatedAt       time.Time
}

// PublicUser is the safe, non-secret user representation returned to clients.
type PublicUser struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Email           string `json:"email"`
	Role            string `json:"role"`
	Status          string `json:"status"`
	EmailVerified   bool   `json:"emailVerified"`
	EmailVerifiedAt string `json:"emailVerifiedAt,omitempty"`
	MFAEnabled      bool   `json:"mfaEnabled"`
	OrganizationID  string `json:"organizationId"`
	LastActive      string `json:"lastActive"`
	CreatedAt       string `json:"createdAt"`
}

// MembershipSummary lists a caller's server-verified organization access.
type MembershipSummary struct {
	OrganizationID   string `json:"organizationId"`
	OrganizationName string `json:"organizationName"`
	Slug             string `json:"slug"`
	Role             string `json:"role"`
	Plan             string `json:"plan"`
}

// RefreshSession represents a hashed refresh token record in a rotation family.
type RefreshSession struct {
	ID         string
	UserID     string
	FamilyID   string
	TokenHash  string
	UserAgent  string
	IPAddress  string
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	RotatedAt  *time.Time
	RevokedAt  *time.Time
	CreatedAt  time.Time
}

// OneTimeToken represents a single-use hashed email verification or password reset token.
type OneTimeToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

// RegisterRequest is the payload for POST /api/v1/auth/register.
// Note: client-supplied role or organizationId fields are intentionally unsupported and ignored.
type RegisterRequest struct {
	FullName        string `json:"fullName"`
	Email           string `json:"email"`
	Password        string `json:"password"`
	ConfirmPassword string `json:"confirmPassword"`
	WorkspaceName   string `json:"workspaceName,omitempty"`
	AcceptTerms     bool   `json:"acceptTerms"`
}

// RegisterResponse is returned by POST /api/v1/auth/register.
type RegisterResponse struct {
	User                      PublicUser   `json:"user"`
	Organization              Organization `json:"organization"`
	EmailVerificationRequired bool         `json:"emailVerificationRequired"`
	Message                   string       `json:"message"`
	// DevVerificationToken is populated ONLY when APP_ENV is development or test
	// to support automated tests and local inspection prior to SMTP delivery wiring.
	DevVerificationToken string `json:"devVerificationToken,omitempty"`
}

// LoginRequest is the payload for POST /api/v1/auth/login.
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// AuthSessionResponse is returned by login and refresh endpoints.
// The refresh token itself is delivered strictly via an HttpOnly cookie.
type AuthSessionResponse struct {
	AccessToken      string         `json:"accessToken"`
	TokenType        string         `json:"tokenType"`
	ExpiresInSeconds int64          `json:"expiresInSeconds"`
	User             PublicUser     `json:"user"`
	Organizations    []Organization `json:"organizations"`
}

// MeResponse is returned by GET /api/v1/auth/me.
type MeResponse struct {
	User          PublicUser          `json:"user"`
	Organizations []Organization      `json:"organizations"`
	Memberships   []MembershipSummary `json:"memberships"`
	AuthMethod    string              `json:"authMethod"`
}

// VerifyEmailRequest is the payload for POST /api/v1/auth/verify-email.
type VerifyEmailRequest struct {
	Token string `json:"token"`
}

// VerifyEmailResponse is returned by POST /api/v1/auth/verify-email.
type VerifyEmailResponse struct {
	Verified bool   `json:"verified"`
	Email    string `json:"email"`
	Message  string `json:"message"`
}

// ForgotPasswordRequest is the payload for POST /api/v1/auth/forgot-password.
type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

// ForgotPasswordResponse is returned by POST /api/v1/auth/forgot-password.
type ForgotPasswordResponse struct {
	Submitted bool   `json:"submitted"`
	Message   string `json:"message"`
	// DevResetToken is populated ONLY in development/test environments.
	DevResetToken string `json:"devResetToken,omitempty"`
}

// ResetPasswordRequest is the payload for POST /api/v1/auth/reset-password.
type ResetPasswordRequest struct {
	Token           string `json:"token"`
	Password        string `json:"password"`
	ConfirmPassword string `json:"confirmPassword"`
}

// ResetPasswordResponse is returned by POST /api/v1/auth/reset-password.
type ResetPasswordResponse struct {
	Reset   bool   `json:"reset"`
	Message string `json:"message"`
}

// NormalizeEmail trims whitespace and lowercases an email address for unique indexing.
func NormalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// ValidateEmail checks email syntax and bounds.
func ValidateEmail(raw string) (string, error) {
	norm := NormalizeEmail(raw)
	if norm == "" || len(norm) > 254 {
		return "", fmt.Errorf("enter a valid email address")
	}
	if !emailPattern.MatchString(norm) {
		return "", fmt.Errorf("enter a valid email address")
	}
	return norm, nil
}

// ValidateFullName ensures the caller provided a clean human name.
func ValidateFullName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || len(trimmed) > 80 {
		return "", fmt.Errorf("full name must be between 2 and 80 characters")
	}
	for _, r := range trimmed {
		if r < 32 || r == 127 {
			return "", fmt.Errorf("full name contains invalid control characters")
		}
	}
	return trimmed, nil
}

// ValidateWorkspaceName validates an optional personal workspace name or generates a clean default.
func ValidateWorkspaceName(raw, fullName string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		first := strings.Fields(fullName)
		if len(first) > 0 && len(first[0]) > 0 {
			trimmed = first[0] + "'s Workspace"
		} else {
			trimmed = "Personal Workspace"
		}
	}
	if len(trimmed) < 2 || len(trimmed) > 80 {
		return "", fmt.Errorf("workspace name must be between 2 and 80 characters")
	}
	return trimmed, nil
}

// SlugifyWorkspace produces a clean lowercase slug prefix for an organization.
func SlugifyWorkspace(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	slug := strings.Trim(slugStripper.ReplaceAllString(lower, "-"), "-")
	if slug == "" {
		return "workspace"
	}
	if len(slug) > 40 {
		slug = strings.TrimRight(slug[:40], "-")
	}
	return slug
}

// ValidatePasswordStrength enforces strong password complexity for Argon2id credentials.
func ValidatePasswordStrength(password string) error {
	if len(password) < 10 {
		return fmt.Errorf("password must be at least 10 characters")
	}
	if len(password) > 128 {
		return fmt.Errorf("password cannot exceed 128 characters")
	}
	var hasUpper, hasLower, hasDigit bool
	for _, r := range password {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return fmt.Errorf("password must include uppercase, lowercase, and at least one number")
	}
	return nil
}

// ============================================================================
// Phase 3 Organization, Team Members, Ownership & Invitations Models
// ============================================================================

// OrganizationMember represents a user's membership inside a specific organization.
type OrganizationMember struct {
	ID             string `json:"id"`
	UserID         string `json:"userId"`
	OrganizationID string `json:"organizationId"`
	Name           string `json:"name"`
	Email          string `json:"email"`
	Role           string `json:"role"`
	Status         string `json:"status"`
	IsOwner        bool   `json:"isOwner"`
	MFAEnabled     bool   `json:"mfaEnabled"`
	JoinedAt       string `json:"joinedAt"`
	LastActive     string `json:"lastActive"`
}

// OrganizationDetail extends Organization with resource counts for the overview page.
type OrganizationDetail struct {
	Organization
	OwnerName          string `json:"ownerName,omitempty"`
	OwnerEmail         string `json:"ownerEmail,omitempty"`
	TunnelCount        int    `json:"tunnelCount"`
	ConnectorCount     int    `json:"connectorCount"`
	DomainCount        int    `json:"domainCount"`
	PendingInvites     int    `json:"pendingInvites"`
	RecentAuditEvents  []AuditEvent `json:"recentAuditEvents,omitempty"`
}

// InvitationRecord is the persisted database row for a hashed single-use invitation.
type InvitationRecord struct {
	ID               string
	OrganizationID   string
	OrganizationName string
	Email            string
	Role             string
	Status           string // Pending, Accepted, Rejected, Revoked, Expired
	TokenHash        string
	InvitedByUserID  string
	InvitedByEmail   string
	ExpiresAt        time.Time
	AcceptedByUserID string
	RespondedAt      *time.Time
	RevokedAt        *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// OrganizationInvitation is the safe public JSON representation of an invitation (never exposes TokenHash).
type OrganizationInvitation struct {
	ID               string `json:"id"`
	OrganizationID   string `json:"organizationId"`
	OrganizationName string `json:"organizationName,omitempty"`
	Email            string `json:"email"`
	Role             string `json:"role"`
	Status           string `json:"status"`
	InvitedByEmail   string `json:"invitedByEmail"`
	ExpiresAt        string `json:"expiresAt"`
	RespondedAt      string `json:"respondedAt,omitempty"`
	CreatedAt        string `json:"createdAt"`
	// DevInviteToken is populated ONLY in development/test environments right after creation/resend.
	DevInviteToken string `json:"devInviteToken,omitempty"`
}

// CreateOrganizationRequest is the payload for POST /api/v1/organizations.
type CreateOrganizationRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	AvatarURL   string `json:"avatarUrl,omitempty"`
	Region      string `json:"region,omitempty"`
}

// UpdateOrganizationRequest is the payload for PATCH /api/v1/organizations/{id}.
type UpdateOrganizationRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	AvatarURL   *string `json:"avatarUrl,omitempty"`
	Region      *string `json:"region,omitempty"`
}

// DeleteOrganizationRequest is the optional confirmation payload for DELETE /api/v1/organizations/{id}.
type DeleteOrganizationRequest struct {
	ConfirmName string `json:"confirmName,omitempty"`
	ConfirmSlug string `json:"confirmSlug,omitempty"`
}

// TransferOwnershipRequest is the payload for POST /api/v1/organizations/{id}/transfer-ownership.
type TransferOwnershipRequest struct {
	TargetUserID string `json:"targetUserId"`
}

// UpdateMemberRoleRequest is the payload for PATCH /api/v1/organizations/{id}/members/{userId}.
type UpdateMemberRoleRequest struct {
	Role string `json:"role"`
}

// CreateInvitationRequest is the payload for POST /api/v1/organizations/{id}/invitations.
type CreateInvitationRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
}

// InvitationDecisionResponse is returned by accept/reject invitation endpoints.
type InvitationDecisionResponse struct {
	Invitation   OrganizationInvitation `json:"invitation"`
	Organization *Organization          `json:"organization,omitempty"`
	Message      string                 `json:"message"`
}

// ValidateOrganizationName enforces safe, human-readable organization names.
func ValidateOrganizationName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || len(trimmed) > 80 {
		return "", fmt.Errorf("organization name must be between 2 and 80 characters")
	}
	for _, r := range trimmed {
		if r < 32 || r == 127 {
			return "", fmt.Errorf("organization name contains invalid control characters")
		}
	}
	return trimmed, nil
}

// ValidateOrganizationDescription bounds and cleans optional organization descriptions.
func ValidateOrganizationDescription(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 280 {
		return "", fmt.Errorf("organization description cannot exceed 280 characters")
	}
	for _, r := range trimmed {
		if (r < 32 && r != '\n' && r != '\t') || r == 127 {
			return "", fmt.Errorf("organization description contains invalid control characters")
		}
	}
	return trimmed, nil
}

// ValidateAvatarURL permits an empty string or a safe http/https URL (strictly blocks javascript:/data:).
func ValidateAvatarURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 512 {
		return "", fmt.Errorf("avatar URL cannot exceed 512 characters")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("avatar URL must be a valid https:// image URL")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https", "http":
	default:
		return "", fmt.Errorf("avatar URL must use https:// or http:// scheme")
	}
	return trimmed, nil
}

// ValidateOrgRegion ensures a clean deployment region label.
func ValidateOrgRegion(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "Public Relay / Debian Linux"
	}
	if len(trimmed) > 80 {
		return trimmed[:80]
	}
	return trimmed
}

// ValidateTeamRole strictly allows Organization Admin, Developer, or Viewer.
// Super Admin is platform-level and can never be assigned via organization membership or invitation APIs.
func ValidateTeamRole(raw string) (string, error) {
	role := strings.TrimSpace(raw)
	switch role {
	case "Organization Admin", "Developer", "Viewer":
		return role, nil
	case "Super Admin":
		return "", fmt.Errorf("Super Admin is a platform-level role and cannot be assigned via organization endpoints")
	default:
		return "", fmt.Errorf("role must be Organization Admin, Developer, or Viewer")
	}
}

// ============================================================================
// Phase 5 Connector Management, Enrollment, Rotation & Agent Heartbeat Models
// ============================================================================

var (
	connectorNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._\-\s]{1,62}$`)
	agentVersionPattern  = regexp.MustCompile(`^[a-zA-Z0-9._\-+]{1,48}$`)
)

// ConnectorEnrollmentRecord represents a single-use, expiring, revocable connector enrollment token stored as a SHA-256 hash.
type ConnectorEnrollmentRecord struct {
	ID              string
	OrganizationID  string
	ConnectorID     string
	TokenPrefix     string
	TokenHash       string
	ExpiresAt       time.Time
	UsedAt          *time.Time
	RevokedAt       *time.Time
	CreatedByUserID string
	CreatedByEmail  string
	CreatedAt       time.Time
}

// ConnectorEvent records an organization-scoped connector registration, enrollment, heartbeat, rotation, or revocation event.
type ConnectorEvent struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organizationId"`
	ConnectorID    string         `json:"connectorId"`
	ActorID        string         `json:"actorId,omitempty"`
	ActorEmail     string         `json:"actorEmail"`
	ActorRole      string         `json:"actorRole"`
	EventType      string         `json:"eventType"`
	Status         string         `json:"status"`
	Message        string         `json:"message"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CreatedAt      string         `json:"createdAt"`
}

// ConnectorListFilter controls filtering, sorting, and pagination on GET /api/v1/connectors.
type ConnectorListFilter struct {
	Search   string
	Status   string
	OS       string
	Platform string
	SortBy   string
	SortDir  string
	Page     int
	PageSize int
}

// CreateConnectorEnrollmentRequest is the JSON payload for POST /api/v1/connectors/enrollments.
type CreateConnectorEnrollmentRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	OS          string `json:"os,omitempty"`
	Arch        string `json:"arch,omitempty"`
	Platform    string `json:"platform,omitempty"`
}

// ConnectorInstallExamples provides reference installation and enrollment commands clearly marked as examples.
type ConnectorInstallExamples struct {
	Notice            string `json:"notice"`
	WindowsPowerShell string `json:"windowsPowerShell"`
	WindowsServiceCmd string `json:"windowsServiceCmd"`
	LinuxShell        string `json:"linuxShell"`
	LinuxSystemdUnit  string `json:"linuxSystemdUnit"`
}

// ConnectorEnrollmentResponse is returned once by POST /api/v1/connectors/enrollments.
// The plaintext EnrollmentToken is shown only at issuance; only its SHA-256 hash is stored.
type ConnectorEnrollmentResponse struct {
	Connector       Connector                `json:"connector"`
	EnrollmentID    string                   `json:"enrollmentId"`
	EnrollmentToken string                   `json:"enrollmentToken"`
	TokenPrefix     string                   `json:"tokenPrefix"`
	ExpiresAt       string                   `json:"expiresAt"`
	InstallExamples ConnectorInstallExamples `json:"installExamples"`
}

// UpdateConnectorRequest is the JSON payload for PATCH /api/v1/connectors/{id}.
type UpdateConnectorRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
}

// RevokeConnectorRequest is the optional JSON payload for POST /api/v1/connectors/{id}/revoke.
type RevokeConnectorRequest struct {
	Reason string `json:"reason,omitempty"`
}

// ConnectorRotateTokenResponse is returned once by POST /api/v1/connectors/{id}/rotate-token.
type ConnectorRotateTokenResponse struct {
	Connector   Connector `json:"connector"`
	AgentToken  string    `json:"agentToken"`
	TokenPrefix string    `json:"tokenPrefix"`
	RotatedAt   string    `json:"rotatedAt"`
	Message     string    `json:"message"`
}

// AgentEnrollRequest is the JSON payload for POST /api/v1/agent/enroll.
// Any client-supplied OrganizationID is strictly verified against (or ignored in favor of) the server-side enrollment record.
type AgentEnrollRequest struct {
	EnrollmentToken string `json:"enrollmentToken,omitempty"`
	OrganizationID  string `json:"organizationId,omitempty"`
	ConnectorID     string `json:"connectorId,omitempty"`
	OS              string `json:"os,omitempty"`
	Arch            string `json:"arch,omitempty"`
	Platform        string `json:"platform,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	Version         string `json:"version,omitempty"`
	PublicKeyID     string `json:"publicKeyId,omitempty"`
}

// AgentEnrollResponse is returned once by POST /api/v1/agent/enroll.
type AgentEnrollResponse struct {
	Connector            Connector `json:"connector"`
	AgentToken           string    `json:"agentToken"`
	TokenPrefix          string    `json:"tokenPrefix"`
	HeartbeatIntervalSec int       `json:"heartbeatIntervalSec"`
	HeartbeatTimeoutSec  int       `json:"heartbeatTimeoutSec"`
	Message              string    `json:"message"`
}

// AgentHeartbeatRequest is the JSON payload for POST /api/v1/agent/heartbeat.
// Organization and connector identity are resolved strictly from the hashed Bearer agent credential.
type AgentHeartbeatRequest struct {
	OrganizationID string `json:"organizationId,omitempty"`
	ConnectorID    string `json:"connectorId,omitempty"`
	OS             string `json:"os,omitempty"`
	Arch           string `json:"arch,omitempty"`
	Platform       string `json:"platform,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	Version        string `json:"version,omitempty"`
	Status         string `json:"status,omitempty"`
}

// AgentHeartbeatResponse is returned by POST /api/v1/agent/heartbeat.
type AgentHeartbeatResponse struct {
	Connector           Connector `json:"connector"`
	ServerTimestamp     string    `json:"serverTimestamp"`
	HeartbeatTimeoutSec int       `json:"heartbeatTimeoutSec"`
	NextHeartbeatInSec  int       `json:"nextHeartbeatInSec"`
}

// ValidateConnectorName validates a human-readable connector identifier (3..64 chars).
func ValidateConnectorName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 3 || len(trimmed) > 64 {
		return "", fmt.Errorf("connector name must be between 3 and 64 characters")
	}
	if !connectorNamePattern.MatchString(trimmed) {
		return "", fmt.Errorf("connector name must start with an alphanumeric character and only include letters, numbers, spaces, dots, underscores, or hyphens")
	}
	return trimmed, nil
}

// ValidateConnectorDescription bounds and cleans optional connector descriptions.
func ValidateConnectorDescription(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 280 {
		return "", fmt.Errorf("connector description cannot exceed 280 characters")
	}
	for _, r := range trimmed {
		if (r < 32 && r != '\n' && r != '\t') || r == 127 {
			return "", fmt.Errorf("connector description contains invalid control characters")
		}
	}
	return trimmed, nil
}

// NormalizeConnectorOSAndPlatform normalizes OS ("Windows" or "Linux"), Arch ("amd64" or "arm64"),
// and Platform display string ("Windows (amd64)", "Debian Linux (amd64)", or "Debian Linux (arm64)").
func NormalizeConnectorOSAndPlatform(rawOS, rawArch, rawPlatform string) (string, string, string, error) {
	osTrim := strings.TrimSpace(rawOS)
	archTrim := strings.ToLower(strings.TrimSpace(rawArch))
	platTrim := strings.TrimSpace(rawPlatform)

	if archTrim == "" {
		if strings.Contains(strings.ToLower(platTrim), "arm64") {
			archTrim = "arm64"
		} else {
			archTrim = "amd64"
		}
	}
	if archTrim != "amd64" && archTrim != "arm64" {
		return "", "", "", fmt.Errorf("architecture must be amd64 or arm64")
	}

	// Determine OS from rawOS or rawPlatform
	lowerOS := strings.ToLower(osTrim)
	lowerPlat := strings.ToLower(platTrim)

	var osLabel string
	switch {
	case lowerOS == "windows" || (lowerOS == "" && (lowerPlat == "windows" || lowerPlat == "windows (amd64)")):
		osLabel = "Windows"
	case lowerOS == "linux" || (lowerOS == "" && (lowerPlat == "linux" || lowerPlat == "debian linux (amd64)" || lowerPlat == "debian linux (arm64)" || lowerPlat == "linux (amd64)" || lowerPlat == "linux (arm64)")):
		osLabel = "Linux"
	case lowerOS == "" && lowerPlat == "":
		return "", "", "", fmt.Errorf("operating system is required (Windows or Linux)")
	default:
		return "", "", "", fmt.Errorf("operating system must be Windows or Linux")
	}

	if osLabel == "Windows" {
		archTrim = "amd64"
		return "Windows", "amd64", "Windows (amd64)", nil
	}
	if archTrim == "arm64" {
		return "Linux", "arm64", "Debian Linux (arm64)", nil
	}
	return "Linux", "amd64", "Debian Linux (amd64)", nil
}

// ValidateAgentVersion validates a reported agent version string.
func ValidateAgentVersion(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "0.5.0-agent", nil
	}
	if len(trimmed) > 48 || !agentVersionPattern.MatchString(trimmed) {
		return "", fmt.Errorf("invalid agent version string")
	}
	return trimmed, nil
}

// ValidateAgentHostname validates an optional agent host label.
func ValidateAgentHostname(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 128 {
		return "", fmt.Errorf("hostname cannot exceed 128 characters")
	}
	for _, r := range trimmed {
		if r <= 32 || r == 127 || strings.ContainsRune(`"'<>\`, r) {
			return "", fmt.Errorf("hostname contains invalid characters")
		}
	}
	return trimmed, nil
}

// BuildConnectorInstallExamples returns clearly labeled example Windows & Linux enrollment commands
// without fabricating download links for not-yet-built Phase 7 agent binaries.
func BuildConnectorInstallExamples(connectorID, connectorName, osLabel, enrollmentToken string) ConnectorInstallExamples {
	return ConnectorInstallExamples{
		Notice: "EXAMPLE / REFERENCE COMMANDS ONLY — Actual Windows Service and Debian Linux systemd agent binaries and packaging scripts are implemented in Phase 7. Do not run untrusted remote install scripts.",
		WindowsPowerShell: fmt.Sprintf(
			"# [EXAMPLE — Phase 7 Windows Connector CLI]\n$env:MQL_ENROLLMENT_TOKEN = %q\nmcqueenlink-connector.exe enroll --connector-id %q --name %q --os windows",
			enrollmentToken, connectorID, connectorName,
		),
		WindowsServiceCmd: fmt.Sprintf(
			"# [EXAMPLE — Phase 7 Windows Service Registration]\nsc.exe create MCQueenLinkConnector binPath= \"C:\\Program Files\\MCQueenLink\\mcqueenlink-connector.exe service --connector-id %s\" start= auto\nsc.exe start MCQueenLinkConnector",
			connectorID,
		),
		LinuxShell: fmt.Sprintf(
			"# [EXAMPLE — Phase 7 Debian Linux Connector CLI]\nexport MQL_ENROLLMENT_TOKEN=%q\nsudo mcqueenlink-connector enroll --connector-id %q --name %q --os linux",
			enrollmentToken, connectorID, connectorName,
		),
		LinuxSystemdUnit: fmt.Sprintf(
			"# [EXAMPLE — Phase 7 systemd Service Activation]\nsudo systemctl enable --now mcqueenlink-connector@%s.service\nsudo journalctl -u mcqueenlink-connector@%s.service -f",
			connectorID, connectorID,
		),
	}
}

// EvaluateConnectorHealth normalizes OS/Arch fields and transitions an Online connector to Offline
// if its LastHeartbeatAt timestamp is older than timeout. Revoked or Pending connectors are never altered.
func EvaluateConnectorHealth(c Connector, now time.Time, timeout time.Duration) Connector {
	if c.OS == "" {
		if strings.HasPrefix(strings.ToLower(c.Platform), "windows") {
			c.OS = "Windows"
		} else {
			c.OS = "Linux"
		}
	}
	if c.Arch == "" {
		if strings.Contains(strings.ToLower(c.Platform), "arm64") {
			c.Arch = "arm64"
		} else {
			c.Arch = "amd64"
		}
	}
	if c.RegisteredAt == "" {
		c.RegisteredAt = c.CreatedAt
	}
	if c.RevokedAt != "" || c.Status == "Revoked" {
		c.Status = "Revoked"
		return c
	}
	if c.Status == "Online" && strings.TrimSpace(c.LastHeartbeatAt) != "" {
		if hbTime, err := time.Parse(time.RFC3339, c.LastHeartbeatAt); err == nil {
			if timeout <= 0 {
				timeout = 90 * time.Second
			}
			if now.UTC().Sub(hbTime.UTC()) > timeout {
				c.Status = "Offline"
				c.Uptime = "Heartbeat expired"
			}
		}
	}
	return c
}

