package models

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// ValidAPITokenScopes lists all supported organization-scoped API token permissions.
var ValidAPITokenScopes = []string{
	"tunnels:read",
	"tunnels:write",
	"connectors:read",
	"connectors:write",
	"connectors:register",
	"dns:read",
	"dns:write",
	"domains:read",
	"domains:write",
	"security:read",
	"security:write",
	"tokens:read",
	"tokens:write",
	"logs:read",
	"analytics:read",
	"org:read",
	"org:write",
}

// AccessPolicy defines organization- or tunnel-scoped ingress & identity access controls.
type AccessPolicy struct {
	ID                   string   `json:"id"`
	OrganizationID       string   `json:"organizationId"`
	TunnelID             string   `json:"tunnelId,omitempty"`
	TunnelName           string   `json:"tunnelName,omitempty"`
	Name                 string   `json:"name"`
	Description          string   `json:"description"`
	TargetHostname       string   `json:"targetHostname,omitempty"`
	AuthMode             string   `json:"authMode"` // "public", "authenticated", "token", "idp_unavailable"
	Action               string   `json:"action"`   // "allow", "deny", "require_auth"
	AllowedIdentities    []string `json:"allowedIdentities"`
	RequireOrgMembership bool     `json:"requireOrgMembership"`
	IPAllowCIDRs         []string `json:"ipAllowCidrs"`
	IPDenyCIDRs          []string `json:"ipDenyCidrs"`
	Priority             int      `json:"priority"`
	Enabled              bool     `json:"enabled"`
	CreatedByUserID      string   `json:"createdByUserId,omitempty"`
	CreatedByEmail       string   `json:"createdByEmail,omitempty"`
	EnforcementStatus    string   `json:"enforcementStatus"` // "Configured" | "Enforced" | "Unavailable"
	CreatedAt            string   `json:"createdAt"`
	UpdatedAt            string   `json:"updatedAt"`
}

// AccessPolicyEvent captures creation, modification, toggle, and policy evaluation history.
type AccessPolicyEvent struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organizationId"`
	PolicyID       string         `json:"policyId"`
	ActorID        string         `json:"actorId,omitempty"`
	ActorEmail     string         `json:"actorEmail"`
	EventType      string         `json:"eventType"`
	Message        string         `json:"message"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CreatedAt      string         `json:"createdAt"`
}

// CreateAccessPolicyRequest is the payload for POST /api/v1/security/policies.
type CreateAccessPolicyRequest struct {
	TunnelID             string   `json:"tunnelId,omitempty"`
	Name                 string   `json:"name"`
	Description          string   `json:"description,omitempty"`
	TargetHostname       string   `json:"targetHostname,omitempty"`
	AuthMode             string   `json:"authMode"`
	Action               string   `json:"action"`
	AllowedIdentities    []string `json:"allowedIdentities,omitempty"`
	RequireOrgMembership *bool    `json:"requireOrgMembership,omitempty"`
	IPAllowCIDRs         []string `json:"ipAllowCidrs,omitempty"`
	IPDenyCIDRs          []string `json:"ipDenyCidrs,omitempty"`
	Priority             *int     `json:"priority,omitempty"`
	Enabled              *bool    `json:"enabled,omitempty"`
}

// UpdateAccessPolicyRequest is the partial update payload for PATCH /api/v1/security/policies/{id}.
type UpdateAccessPolicyRequest struct {
	TunnelID             *string   `json:"tunnelId,omitempty"`
	Name                 *string   `json:"name,omitempty"`
	Description          *string   `json:"description,omitempty"`
	TargetHostname       *string   `json:"targetHostname,omitempty"`
	AuthMode             *string   `json:"authMode,omitempty"`
	Action               *string   `json:"action,omitempty"`
	AllowedIdentities    *[]string `json:"allowedIdentities,omitempty"`
	RequireOrgMembership *bool     `json:"requireOrgMembership,omitempty"`
	IPAllowCIDRs         *[]string `json:"ipAllowCidrs,omitempty"`
	IPDenyCIDRs          *[]string `json:"ipDenyCidrs,omitempty"`
	Priority             *int      `json:"priority,omitempty"`
	Enabled              *bool     `json:"enabled,omitempty"`
}

// PolicyEvaluationRequest evaluates effective policy decisions deterministically (fail-closed).
type PolicyEvaluationRequest struct {
	TunnelID          string `json:"tunnelId,omitempty"`
	Hostname          string `json:"hostname,omitempty"`
	SourceIP          string `json:"sourceIp"`
	AuthenticatedUser string `json:"authenticatedUser,omitempty"`
	UserEmail         string `json:"userEmail,omitempty"`
	IsOrgMember       bool   `json:"isOrgMember"`
	HasValidToken     bool   `json:"hasValidToken"`
	TokenScopeValid   bool   `json:"tokenScopeValid"`
	AuthProvider      string `json:"authProvider,omitempty"` // "", "mcqueenlink", "token", "oidc", "saml"
	Path              string `json:"path,omitempty"`
}

// PolicyEvaluationStep records each deterministic precedence evaluation stage.
type PolicyEvaluationStep struct {
	Stage   string `json:"stage"`
	Outcome string `json:"outcome"` // "pass", "deny", "skip", "match", "unavailable"
	Detail  string `json:"detail"`
}

// PolicyEvaluationResult returns the fail-closed deterministic outcome of a policy check.
type PolicyEvaluationResult struct {
	Allowed           bool                   `json:"allowed"`
	Decision          string                 `json:"decision"` // "allow" | "deny" | "require_auth"
	Reason            string                 `json:"reason"`
	EnforcementMode   string                 `json:"enforcementMode"` // "enforced" | "configured" | "unavailable"
	FailClosed        bool                   `json:"failClosed"`
	MatchedPolicyID   string                 `json:"matchedPolicyId,omitempty"`
	MatchedPolicyName string                 `json:"matchedPolicyName,omitempty"`
	MatchedRule       string                 `json:"matchedRule,omitempty"`
	ClientIP          string                 `json:"clientIp"`
	ResolvedIdentity  string                 `json:"resolvedIdentity,omitempty"`
	IdPStatus         string                 `json:"idpStatus,omitempty"`
	EvaluatedSteps    []PolicyEvaluationStep `json:"evaluatedSteps"`
}

// IPRule represents an IPv4 or IPv6 CIDR allowlist or blocklist rule.
type IPRule struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	CIDR           string `json:"cidr"`
	IPVersion      int    `json:"ipVersion"` // 4 or 6
	Mode           string `json:"mode"`      // "Allowlist" | "Blocklist"
	Description    string `json:"description"`
	SortOrder      int    `json:"sortOrder"`
	Enabled        bool   `json:"enabled"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
}

// CreateIPRuleRequest is the payload for POST /api/v1/security/ip-rules.
type CreateIPRuleRequest struct {
	CIDR        string `json:"cidr"`
	Mode        string `json:"mode"`
	Description string `json:"description,omitempty"`
	SortOrder   *int   `json:"sortOrder,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
}

// UpdateIPRuleRequest is the payload for PATCH /api/v1/security/ip-rules/{id}.
type UpdateIPRuleRequest struct {
	CIDR        *string `json:"cidr,omitempty"`
	Mode        *string `json:"mode,omitempty"`
	Description *string `json:"description,omitempty"`
	SortOrder   *int    `json:"sortOrder,omitempty"`
	Enabled     *bool   `json:"enabled,omitempty"`
}

// RateLimitRule defines request rate thresholds and enforcement actions.
type RateLimitRule struct {
	ID                string `json:"id"`
	OrganizationID    string `json:"organizationId"`
	TunnelID          string `json:"tunnelId,omitempty"`
	TunnelName        string `json:"tunnelName,omitempty"`
	Name              string `json:"name"`
	Scope             string `json:"scope"` // "per_ip" | "per_tunnel"
	PathPattern       string `json:"pathPattern"`
	RequestsPerMinute int    `json:"requestsPerMinute"`
	WindowSec         int    `json:"windowSec"`
	Burst             int    `json:"burst"`
	Action            string `json:"action"` // "block_429" | "log_only"
	Enabled           bool   `json:"enabled"`
	EnforcementStatus string `json:"enforcementStatus"` // "Control API Enforced" | "Edge Data Plane Pending"
	CreatedAt         string `json:"createdAt"`
	UpdatedAt         string `json:"updatedAt"`
}

// CreateRateLimitRuleRequest is the payload for POST /api/v1/security/rate-limits.
type CreateRateLimitRuleRequest struct {
	TunnelID          string `json:"tunnelId,omitempty"`
	Name              string `json:"name"`
	Scope             string `json:"scope"`
	PathPattern       string `json:"pathPattern,omitempty"`
	RequestsPerMinute int    `json:"requestsPerMinute"`
	WindowSec         *int   `json:"windowSec,omitempty"`
	Burst             *int   `json:"burst,omitempty"`
	Action            string `json:"action"`
	Enabled           *bool  `json:"enabled,omitempty"`
}

// UpdateRateLimitRuleRequest is the payload for PATCH /api/v1/security/rate-limits/{id}.
type UpdateRateLimitRuleRequest struct {
	TunnelID          *string `json:"tunnelId,omitempty"`
	Name              *string `json:"name,omitempty"`
	Scope             *string `json:"scope,omitempty"`
	PathPattern       *string `json:"pathPattern,omitempty"`
	RequestsPerMinute *int    `json:"requestsPerMinute,omitempty"`
	WindowSec         *int    `json:"windowSec,omitempty"`
	Burst             *int    `json:"burst,omitempty"`
	Action            *string `json:"action,omitempty"`
	Enabled           *bool   `json:"enabled,omitempty"`
}

// SecurityEvent captures authentication alerts, blocks, rate limits, token, and session events.
type SecurityEvent struct {
	ID              string         `json:"id"`
	OrganizationID  string         `json:"organizationId,omitempty"`
	ActorID         string         `json:"actorId,omitempty"`
	ActorEmail      string         `json:"actorEmail,omitempty"`
	Category        string         `json:"category"`        // "auth" | "policy" | "ip_rule" | "rate_limit" | "api_token" | "session" | "idp"
	Severity        string         `json:"severity"`        // "info" | "warning" | "critical"
	EventType       string         `json:"eventType"`
	SourceIP        string         `json:"sourceIp"`
	Target          string         `json:"target"`
	Outcome         string         `json:"outcome"`
	EnforcementMode string         `json:"enforcementMode"` // "enforced" | "configured" | "simulated" | "unavailable"
	Message         string         `json:"message"`
	Metadata        map[string]any `json:"metadata,omitempty"`
	CreatedAt       string         `json:"createdAt"`
}

// SecurityEventFilter filters GET /api/v1/security/events.
type SecurityEventFilter struct {
	Category string
	Severity string
	Search   string
	Page     int
	PageSize int
}

// AuditLogFilter filters GET /api/v1/security/audit-logs.
type AuditLogFilter struct {
	Action   string
	Search   string
	Page     int
	PageSize int
}

// APITokenSummary exposes non-secret metadata for API tokens; raw secrets & hashes are never serialized.
type APITokenSummary struct {
	ID             string   `json:"id"`
	OrganizationID string   `json:"organizationId"`
	UserID         string   `json:"userId"`
	Name           string   `json:"name"`
	TokenPrefix    string   `json:"tokenPrefix"`
	Scopes         []string `json:"scopes"`
	CreatedByEmail string   `json:"createdByEmail,omitempty"`
	ExpiresAt      string   `json:"expiresAt"`
	LastUsedAt     string   `json:"lastUsedAt,omitempty"`
	RevokedAt      string   `json:"revokedAt,omitempty"`
	Status         string   `json:"status"` // "Active" | "Revoked" | "Expired"
	CreatedAt      string   `json:"createdAt"`
}

// CreateAPITokenRequest is the payload for POST /api/v1/api-tokens.
type CreateAPITokenRequest struct {
	Name        string   `json:"name"`
	Scopes      []string `json:"scopes"`
	ExpiresDays int      `json:"expiresDays"`
}

// CreateAPITokenResponse returns the newly minted token once; subsequent fetches only return metadata.
type CreateAPITokenResponse struct {
	Token          APITokenSummary `json:"token"`
	PlaintextToken string          `json:"plaintextToken"`
	Notice         string          `json:"notice"`
}

// ActiveSessionInfo exposes safe metadata for an authenticated user's session.
type ActiveSessionInfo struct {
	ID         string `json:"id"`
	FamilyID   string `json:"familyId"`
	IPAddress  string `json:"ipAddress"`
	UserAgent  string `json:"userAgent"`
	IsCurrent  bool   `json:"isCurrent"`
	Status     string `json:"status"` // "Active"
	CreatedAt  string `json:"createdAt"`
	LastUsedAt string `json:"lastUsedAt,omitempty"`
	ExpiresAt  string `json:"expiresAt"`
}

// ProtectionStatusItem communicates what the Control Plane vs future data plane actually enforces.
type ProtectionStatusItem struct {
	Key              string `json:"key"`
	Label            string `json:"label"`
	Category         string `json:"category"`
	Status           string `json:"status"` // "Enforced" | "Configured" | "Simulated" | "Unavailable"
	EnforcementScope string `json:"enforcementScope"`
	Summary          string `json:"summary"`
}

// IdentityProviderStatus reports external IdP integration availability without faking logins.
type IdentityProviderStatus struct {
	Mode               string   `json:"mode"`
	Issuer             string   `json:"issuer,omitempty"`
	Status             string   `json:"status"` // "Unavailable" | "Configured"
	SupportedAuthModes []string `json:"supportedAuthModes"`
	Message            string   `json:"message"`
}

// SecuritySummaryCounts aggregates counts for the Security Overview dashboard.
type SecuritySummaryCounts struct {
	ActivePolicies     int `json:"activePolicies"`
	TotalPolicies      int `json:"totalPolicies"`
	EnabledIPRules     int `json:"enabledIpRules"`
	EnabledRateLimits  int `json:"enabledRateLimits"`
	ActiveAPITokens    int `json:"activeApiTokens"`
	ActiveSessions     int `json:"activeSessions"`
	SuspiciousAlerts7d int `json:"suspiciousAlerts7d"`
}

// SecurityOverviewResponse powers GET /api/v1/security/overview.
type SecurityOverviewResponse struct {
	OrganizationID       string                 `json:"organizationId"`
	Summary              SecuritySummaryCounts  `json:"summary"`
	ProtectionMatrix     []ProtectionStatusItem `json:"protectionMatrix"`
	IdentityProvider     IdentityProviderStatus `json:"identityProvider"`
	RecentSecurityEvents []SecurityEvent        `json:"recentSecurityEvents"`
	RecentLogins         []SecurityEvent        `json:"recentLogins"`
	SuspiciousAlerts     []SecurityEvent        `json:"suspiciousAlerts"`
	ActiveSessions       []ActiveSessionInfo    `json:"activeSessions"`
	RecentAuditEvents    []AuditEvent           `json:"recentAuditEvents"`
}

// ValidateCIDR strictly parses IPv4 and IPv6 CIDR blocks using Go standard library networking primitives.
func ValidateCIDR(raw string) (normalized string, ipVersion int, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, fmt.Errorf("CIDR block is required")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", 0, fmt.Errorf("CIDR block cannot contain whitespace")
	}
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil {
		return "", 0, fmt.Errorf("invalid IPv4 or IPv6 CIDR %q (expected format like 203.0.113.0/24 or 2001:db8::/32)", trimmed)
	}
	canonical := prefix.Masked().String()
	_, ipNet, netErr := net.ParseCIDR(canonical)
	if netErr != nil {
		return "", 0, fmt.Errorf("invalid CIDR %q", trimmed)
	}
	if ipNet.IP.To4() != nil {
		return canonical, 4, nil
	}
	return canonical, 6, nil
}

// ValidateCIDRList validates an array of IPv4/IPv6 CIDR strings and deduplicates them.
func ValidateCIDRList(raw []string) ([]string, error) {
	if len(raw) > 100 {
		return nil, fmt.Errorf("cannot specify more than 100 CIDR entries per policy")
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		norm, _, err := ValidateCIDR(trimmed)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out, nil
}

// IPMatchesCIDRs checks whether a client IP address belongs to any CIDR in cidrs.
func IPMatchesCIDRs(rawIP string, cidrs []string) (bool, string, error) {
	ipStr := strings.TrimSpace(rawIP)
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false, "", fmt.Errorf("invalid client IP address %q", rawIP)
	}
	for _, rawCIDR := range cidrs {
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(rawCIDR))
		if err != nil {
			return false, "", fmt.Errorf("invalid CIDR %q in security policy", rawCIDR)
		}
		if ipNet.Contains(ip) {
			return true, ipNet.String(), nil
		}
	}
	return false, "", nil
}

// ParseTrustedProxyCIDRs compiles server-side trusted proxy CIDRs for client IP extraction.
func ParseTrustedProxyCIDRs(raw []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", item, err)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

// NormalizeAPITokenScopes validates requested API token scopes against known scopes.
func NormalizeAPITokenScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("select at least one API token scope")
	}
	allowed := make(map[string]struct{}, len(ValidAPITokenScopes))
	for _, s := range ValidAPITokenScopes {
		allowed[s] = struct{}{}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm == "" {
			continue
		}
		if _, ok := allowed[norm]; !ok {
			return nil, fmt.Errorf("unsupported API token scope %q", s)
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("select at least one valid API token scope")
	}
	sort.Strings(out)
	return out, nil
}

// ValidatePolicyName validates an access policy or rate-limit rule name.
func ValidatePolicyName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 3 || len(trimmed) > 80 {
		return "", fmt.Errorf("name must be between 3 and 80 characters")
	}
	for _, r := range trimmed {
		if r < 32 || r == 127 {
			return "", fmt.Errorf("name contains invalid control characters")
		}
	}
	return trimmed, nil
}

// ValidatePolicyAuthMode checks supported access policy authentication modes.
func ValidatePolicyAuthMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "public", "authenticated", "token", "idp_unavailable":
		return mode, nil
	default:
		return "", fmt.Errorf("authMode must be public, authenticated, token, or idp_unavailable")
	}
}

// ValidatePolicyAction checks supported access policy actions.
func ValidatePolicyAction(raw string) (string, error) {
	action := strings.ToLower(strings.TrimSpace(raw))
	switch action {
	case "allow", "deny", "require_auth":
		return action, nil
	default:
		return "", fmt.Errorf("action must be allow, deny, or require_auth")
	}
}

// NormalizeAllowedIdentities cleans allowed email/domain identity patterns.
func NormalizeAllowedIdentities(raw []string) ([]string, error) {
	if len(raw) > 100 {
		return nil, fmt.Errorf("cannot specify more than 100 allowed identities")
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		norm := strings.ToLower(strings.TrimSpace(item))
		if norm == "" {
			continue
		}
		if len(norm) > 160 || strings.ContainsAny(norm, " \t\r\n") {
			return nil, fmt.Errorf("invalid identity pattern %q", item)
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out, nil
}

// ValidateRateLimitRuleInput validates scope, window, burst, and action fields.
func ValidateRateLimitRuleInput(scope, pathPattern string, rpm, windowSec, burst int, action string) (string, string, string, error) {
	normScope := strings.ToLower(strings.TrimSpace(scope))
	if normScope != "per_ip" && normScope != "per_tunnel" {
		return "", "", "", fmt.Errorf("scope must be per_ip or per_tunnel")
	}
	normPath := strings.TrimSpace(pathPattern)
	if normPath == "" {
		normPath = "/*"
	}
	if !strings.HasPrefix(normPath, "/") || len(normPath) > 128 {
		return "", "", "", fmt.Errorf("pathPattern must start with '/' and be 128 characters or fewer")
	}
	if rpm < 1 || rpm > 100000 {
		return "", "", "", fmt.Errorf("requestsPerMinute must be between 1 and 100000")
	}
	if windowSec < 1 || windowSec > 86400 {
		return "", "", "", fmt.Errorf("windowSec must be between 1 and 86400")
	}
	if burst < 1 || burst > 100000 {
		return "", "", "", fmt.Errorf("burst must be between 1 and 100000")
	}
	normAction := strings.ToLower(strings.TrimSpace(action))
	if normAction != "block_429" && normAction != "log_only" {
		return "", "", "", fmt.Errorf("action must be block_429 or log_only")
	}
	return normScope, normPath, normAction, nil
}
