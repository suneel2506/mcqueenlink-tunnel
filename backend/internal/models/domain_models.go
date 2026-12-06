package models

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	multiLabelSubPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	domainFQDNPattern    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)
	dnsRecordNamePattern = regexp.MustCompile(`^(@|\*|[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*)$`)
)

// DomainVerificationChallenge models a cryptographically random DNS TXT challenge for ownership verification.
type DomainVerificationChallenge struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	DomainID       string `json:"domainId"`
	RecordName     string `json:"recordName"`
	RecordType     string `json:"recordType"`
	ChallengeValue string `json:"challengeValue"`
	ChallengeHash  string `json:"-"`
	ExpiresAt      string `json:"expiresAt"`
	AttemptCount   int    `json:"attemptCount"`
	MaxAttempts    int    `json:"maxAttempts"`
	LastAttemptAt  string `json:"lastAttemptAt,omitempty"`
	LastError      string `json:"lastError,omitempty"`
	VerifiedAt     string `json:"verifiedAt,omitempty"`
	RevokedAt      string `json:"revokedAt,omitempty"`
	CreatedAt      string `json:"createdAt"`
}

// DNSRecord represents an organization-scoped DNS configuration record attached to a domain.
// Customer instruction records are explicitly separated from provider-managed records via ManagedBy.
type DNSRecord struct {
	ID               string `json:"id"`
	OrganizationID   string `json:"organizationId"`
	DomainID         string `json:"domainId"`
	DomainName       string `json:"domainName"`
	Type             string `json:"type"`
	Name             string `json:"name"`
	Content          string `json:"content"`
	TTL              int    `json:"ttl"`
	Priority         *int   `json:"priority,omitempty"`
	Proxied          bool   `json:"proxied"`
	ManagedBy        string `json:"managedBy"`
	ValidationStatus string `json:"validationStatus"`
	ValidationDetail string `json:"validationDetail,omitempty"`
	LastCheckedAt    string `json:"lastCheckedAt,omitempty"`
	CreatedAt        string `json:"createdAt"`
	UpdatedAt        string `json:"updatedAt"`
}

// TunnelHostname maps a public hostname under an organization domain to a tunnel.
type TunnelHostname struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	TunnelID       string `json:"tunnelId"`
	TunnelName     string `json:"tunnelName,omitempty"`
	DomainID       string `json:"domainId"`
	DomainName     string `json:"domainName,omitempty"`
	Subdomain      string `json:"subdomain"`
	Hostname       string `json:"hostname"`
	Status         string `json:"status"`
	IsPrimary      bool   `json:"isPrimary"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
}

// CertificateMetadata stores public TLS certificate metadata only.
// Private keys are strictly excluded from metadata tables and never serialized to clients.
type CertificateMetadata struct {
	ID                string   `json:"id"`
	OrganizationID    string   `json:"organizationId"`
	DomainID          string   `json:"domainId"`
	Hostname          string   `json:"hostname"`
	Status            string   `json:"status"`
	Provider          string   `json:"provider"`
	Issuer            string   `json:"issuer"`
	SubjectCommonName string   `json:"subjectCommonName,omitempty"`
	SANDomains        []string `json:"sanDomains,omitempty"`
	SerialNumber      string   `json:"serialNumber,omitempty"`
	RenewalStatus     string   `json:"renewalStatus"`
	LastError         string   `json:"lastError,omitempty"`
	IssuedAt          string   `json:"issuedAt,omitempty"`
	ExpiresAt         string   `json:"expiresAt,omitempty"`
	LastCheckedAt     string   `json:"lastCheckedAt,omitempty"`
	CreatedAt         string   `json:"createdAt"`
	UpdatedAt         string   `json:"updatedAt"`
	PrivateKeyStored  bool     `json:"privateKeyStored"`
}

// DomainEvent captures domain lifecycle, verification, DNS, hostname, and TLS audit activity.
type DomainEvent struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organizationId"`
	DomainID       string         `json:"domainId"`
	ActorID        string         `json:"actorId,omitempty"`
	ActorEmail     string         `json:"actorEmail"`
	ActorRole      string         `json:"actorRole"`
	EventType      string         `json:"eventType"`
	Status         string         `json:"status"`
	Message        string         `json:"message"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CreatedAt      string         `json:"createdAt"`
}

// DomainProviderDiagnostics reports server-side DNS/TLS integration readiness without exposing secrets.
type DomainProviderDiagnostics struct {
	DNSProviderMode       string `json:"dnsProviderMode"`
	DNSProviderConfigured bool   `json:"dnsProviderConfigured"`
	ACMEProviderConfigured bool  `json:"acmeProviderConfigured"`
	ACMEProviderName      string `json:"acmeProviderName"`
	Notice                string `json:"notice"`
}

// DomainDetailResponse aggregates full domain state for GET /api/v1/domains/{id}.
type DomainDetailResponse struct {
	Domain              Domain                       `json:"domain"`
	ActiveChallenge     *DomainVerificationChallenge `json:"activeChallenge,omitempty"`
	DNSRecords          []DNSRecord                  `json:"dnsRecords"`
	Hostnames           []TunnelHostname             `json:"hostnames"`
	Certificates        []CertificateMetadata        `json:"certificates"`
	Events              []DomainEvent                `json:"events"`
	ProviderDiagnostics DomainProviderDiagnostics    `json:"providerDiagnostics"`
}

// DomainVerifyResponse is returned by POST /api/v1/domains/{id}/verify.
type DomainVerifyResponse struct {
	Domain          Domain                       `json:"domain"`
	Challenge       *DomainVerificationChallenge `json:"challenge,omitempty"`
	Verified        bool                         `json:"verified"`
	RecordsObserved []string                     `json:"recordsObserved"`
	Message         string                       `json:"message"`
	CheckedAt       string                       `json:"checkedAt"`
}

// DomainListFilter controls filtering, sorting, and pagination on GET /api/v1/domains.
type DomainListFilter struct {
	Search   string
	Status   string
	SortBy   string
	SortDir  string
	Page     int
	PageSize int
}

// CreateDomainRequest is the payload for POST /api/v1/domains.
type CreateDomainRequest struct {
	DomainName  string `json:"domainName"`
	DNSProvider string `json:"dnsProvider,omitempty"`
}

// CreateDNSRecordRequest is the payload for POST /api/v1/domains/{id}/dns-records.
type CreateDNSRecordRequest struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority *int   `json:"priority,omitempty"`
	Proxied  bool   `json:"proxied"`
}

// UpdateDNSRecordRequest is the payload for PATCH /api/v1/domains/{id}/dns-records/{recordId}.
type UpdateDNSRecordRequest struct {
	Type     *string `json:"type,omitempty"`
	Name     *string `json:"name,omitempty"`
	Content  *string `json:"content,omitempty"`
	TTL      *int    `json:"ttl,omitempty"`
	Priority *int    `json:"priority,omitempty"`
	Proxied  *bool   `json:"proxied,omitempty"`
}

// AssignTunnelHostnameRequest is the payload for POST /api/v1/tunnels/{id}/hostnames.
type AssignTunnelHostnameRequest struct {
	DomainID  string `json:"domainId"`
	Subdomain string `json:"subdomain"`
	IsPrimary *bool  `json:"isPrimary,omitempty"`
}

// RequestCertificateRequest is the optional payload for POST /api/v1/domains/{id}/certificates.
type RequestCertificateRequest struct {
	Hostname string `json:"hostname,omitempty"`
}

// ValidateDomainName validates a customer-owned domain name (no wildcards, IPs, schemes, paths, or loopback hosts).
func ValidateDomainName(raw string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(raw))
	domain = strings.TrimSuffix(domain, ".")
	if len(domain) < 3 || len(domain) > 253 {
		return "", fmt.Errorf("domain name must be between 3 and 253 characters")
	}
	if strings.ContainsAny(domain, "*/\\:@?# \t\r\n") {
		return "", fmt.Errorf("domain name must be a plain FQDN without protocols, ports, paths, or wildcards")
	}
	if net.ParseIP(domain) != nil {
		return "", fmt.Errorf("domain name cannot be an IP address literal")
	}
	if domain == "localhost" || strings.HasSuffix(domain, ".localhost") || strings.HasSuffix(domain, ".localdomain") {
		return "", fmt.Errorf("domain name cannot use reserved loopback domains")
	}
	if !domainFQDNPattern.MatchString(domain) {
		return "", fmt.Errorf("domain name must be a valid FQDN (e.g. app.example.com)")
	}
	return domain, nil
}

// ValidateDNSProviderLabel normalizes optional registrar/DNS provider labels.
func ValidateDNSProviderLabel(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "Manual Customer DNS"
	}
	if len(trimmed) > 80 {
		trimmed = trimmed[:80]
	}
	return trimmed
}

// ValidateSubdomainInput validates "@" (root) or a valid DNS subdomain label sequence (e.g. "app" or "api.staging").
func ValidateSubdomainInput(raw string) (string, error) {
	sub := strings.ToLower(strings.TrimSpace(raw))
	sub = strings.TrimSuffix(sub, ".")
	if sub == "" || sub == "@" {
		return "@", nil
	}
	if len(sub) > 128 {
		return "", fmt.Errorf("subdomain cannot exceed 128 characters")
	}
	if strings.ContainsAny(sub, "*/\\:@?# \t\r\n") {
		return "", fmt.Errorf("subdomain contains invalid characters")
	}
	if !multiLabelSubPattern.MatchString(sub) {
		return "", fmt.Errorf("subdomain labels must start and end with alphanumeric characters")
	}
	return sub, nil
}

// ComposeHostname builds a canonical FQDN from subdomain ("@" or label) and base domain.
func ComposeHostname(subdomain, domainName string) (string, error) {
	sub, err := ValidateSubdomainInput(subdomain)
	if err != nil {
		return "", err
	}
	dom, err := ValidateDomainName(domainName)
	if err != nil {
		return "", err
	}
	if sub == "@" {
		return dom, nil
	}
	fqdn := sub + "." + dom
	if len(fqdn) > 253 {
		return "", fmt.Errorf("combined hostname exceeds 253 characters")
	}
	return fqdn, nil
}

// ValidateDNSRecordInput validates DNS record type (A, AAAA, CNAME, TXT, MX, SRV), name, content, TTL, and optional priority.
func ValidateDNSRecordInput(recType, name, content string, ttl int, priority *int) (string, string, string, int, *int, error) {
	normType := strings.ToUpper(strings.TrimSpace(recType))
	switch normType {
	case "A", "AAAA", "CNAME", "TXT", "MX", "SRV":
	default:
		return "", "", "", 0, nil, fmt.Errorf("DNS record type must be A, AAAA, CNAME, TXT, MX, or SRV")
	}

	normName := strings.ToLower(strings.TrimSpace(name))
	if normName == "" {
		return "", "", "", 0, nil, fmt.Errorf("record name is required (use @ for apex/root)")
	}
	if len(normName) > 190 || !dnsRecordNamePattern.MatchString(normName) {
		return "", "", "", 0, nil, fmt.Errorf("record name must be @, *, or valid DNS label(s)")
	}

	normContent := strings.TrimSpace(content)
	if normContent == "" {
		return "", "", "", 0, nil, fmt.Errorf("record content/value is required")
	}
	if len(normContent) > 512 {
		return "", "", "", 0, nil, fmt.Errorf("record content cannot exceed 512 characters")
	}
	for _, r := range normContent {
		if r < 32 || r == 127 {
			return "", "", "", 0, nil, fmt.Errorf("record content contains invalid control characters")
		}
	}

	if ttl == 0 {
		ttl = 300
	}
	if ttl < 60 || ttl > 86400 {
		return "", "", "", 0, nil, fmt.Errorf("TTL must be between 60 and 86400 seconds")
	}

	var normPriority *int
	switch normType {
	case "A":
		ip := net.ParseIP(normContent)
		if ip == nil || ip.To4() == nil {
			return "", "", "", 0, nil, fmt.Errorf("A records require a valid IPv4 address")
		}
		normContent = ip.To4().String()
	case "AAAA":
		ip := net.ParseIP(normContent)
		if ip == nil || ip.To4() != nil {
			return "", "", "", 0, nil, fmt.Errorf("AAAA records require a valid IPv6 address")
		}
		normContent = ip.String()
	case "CNAME":
		target := strings.TrimSuffix(strings.ToLower(normContent), ".")
		if net.ParseIP(target) != nil || !domainFQDNPattern.MatchString(target) {
			return "", "", "", 0, nil, fmt.Errorf("CNAME records require a valid target domain hostname")
		}
		normContent = target
	case "MX":
		target := strings.TrimSuffix(strings.ToLower(normContent), ".")
		if net.ParseIP(target) != nil || !domainFQDNPattern.MatchString(target) {
			return "", "", "", 0, nil, fmt.Errorf("MX records require a valid mail server hostname")
		}
		normContent = target
		p := 10
		if priority != nil {
			p = *priority
		}
		if p < 0 || p > 65535 {
			return "", "", "", 0, nil, fmt.Errorf("MX priority must be between 0 and 65535")
		}
		normPriority = &p
	case "SRV":
		if priority != nil {
			if *priority < 0 || *priority > 65535 {
				return "", "", "", 0, nil, fmt.Errorf("SRV priority must be between 0 and 65535")
			}
			p := *priority
			normPriority = &p
		}
	case "TXT":
		// Already bounded & stripped of control chars above.
	}

	return normType, normName, normContent, ttl, normPriority, nil
}

// VerificationRecordName returns the canonical DNS TXT challenge record name for a domain.
func VerificationRecordName(domainName string) string {
	return "_mcqueenlink-verification." + strings.ToLower(strings.TrimSpace(domainName))
}
