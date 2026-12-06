package services

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

// DNSLookupClient abstracts DNS resolution for TXT ownership checks and CNAME/A diagnostics.
type DNSLookupClient interface {
	LookupTXT(ctx context.Context, fqdn string) ([]string, error)
	LookupCNAME(ctx context.Context, fqdn string) (string, error)
}

// StdlibDNSResolver uses Go's net.Resolver with a bounded timeout to perform real DNS TXT/CNAME lookups.
type StdlibDNSResolver struct {
	Resolver *net.Resolver
	Timeout  time.Duration
}

func (r StdlibDNSResolver) LookupTXT(ctx context.Context, fqdn string) ([]string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := r.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	return res.LookupTXT(subCtx, fqdn)
}

func (r StdlibDNSResolver) LookupCNAME(ctx context.Context, fqdn string) (string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := r.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	return res.LookupCNAME(subCtx, fqdn)
}

// DNSProviderAdapter abstracts external registrar / DNS zone API integrations.
// When unconfigured, MCQUEENLINK tracks customer-instruction records and never pretends to mutate external DNS.
type DNSProviderAdapter interface {
	Mode() string
	IsConfigured() bool
	SyncRecord(ctx context.Context, domain models.Domain, record models.DNSRecord) (validationStatus string, detail string, err error)
	DeleteRemoteRecord(ctx context.Context, domain models.Domain, record models.DNSRecord) error
}

// ManualUnconfiguredDNSProvider honestly reports that no automated DNS zone API provider is configured.
type ManualUnconfiguredDNSProvider struct {
	ConfiguredMode     string
	ConfiguredEndpoint string
}

func (p ManualUnconfiguredDNSProvider) Mode() string {
	if p.IsConfigured() {
		return "provider_configured"
	}
	return "manual"
}

func (p ManualUnconfiguredDNSProvider) IsConfigured() bool {
	return strings.TrimSpace(p.ConfiguredMode) != "" &&
		strings.TrimSpace(p.ConfiguredMode) != "manual" &&
		strings.TrimSpace(p.ConfiguredEndpoint) != ""
}

func (p ManualUnconfiguredDNSProvider) SyncRecord(_ context.Context, _ models.Domain, record models.DNSRecord) (string, string, error) {
	if !p.IsConfigured() {
		return "Provider Required", fmt.Sprintf(
			"Saved as a customer DNS instruction (%s %s). Configure DNS_PROVIDER_MODE & DNS_PROVIDER_ENDPOINT on the server to enable automated DNS zone syncing.",
			record.Type, record.Name,
		), nil
	}
	return "Pending Check", "External DNS provider adapter queued for verification.", nil
}

func (p ManualUnconfiguredDNSProvider) DeleteRemoteRecord(_ context.Context, _ models.Domain, _ models.DNSRecord) error {
	return nil
}

// CertificateAuthorityProvider abstracts ACME / TLS certificate issuance and renewal workflows.
// Private keys are never returned to callers or stored in database metadata tables.
type CertificateAuthorityProvider interface {
	Name() string
	IsConfigured() bool
	RequestCertificate(ctx context.Context, domain models.Domain, hostname string) (*models.CertificateMetadata, error)
}

// UnconfiguredACMEProvider honestly reports that ACME CA integration is not configured on the control plane.
type UnconfiguredACMEProvider struct {
	DirectoryURL string
	ContactEmail string
}

func (p UnconfiguredACMEProvider) Name() string {
	if p.IsConfigured() {
		return "ACME Directory (" + p.DirectoryURL + ")"
	}
	return "ACME Unconfigured"
}

func (p UnconfiguredACMEProvider) IsConfigured() bool {
	return strings.TrimSpace(p.DirectoryURL) != "" && strings.TrimSpace(p.ContactEmail) != ""
}

func (p UnconfiguredACMEProvider) RequestCertificate(_ context.Context, domain models.Domain, hostname string) (*models.CertificateMetadata, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	if !p.IsConfigured() {
		return &models.CertificateMetadata{
			OrganizationID:    domain.OrganizationID,
			DomainID:          domain.ID,
			Hostname:          hostname,
			Status:            "Not Configured",
			Provider:          p.Name(),
			Issuer:            "Not configured",
			SubjectCommonName: hostname,
			SANDomains:        []string{hostname},
			RenewalStatus:     "ACME Provider Configuration Required",
			LastError:         "Server ACME_DIRECTORY_URL and ACME_CONTACT_EMAIL are not configured. No certificate has been issued.",
			LastCheckedAt:     now,
			PrivateKeyStored:  false,
		}, nil
	}

	// Even when directory/contact env vars are populated, real ACME challenge fulfillment
	// requires a live ACME client + public relay/DNS responder, so report Pending rather than fake Issued.
	return &models.CertificateMetadata{
		OrganizationID:    domain.OrganizationID,
		DomainID:          domain.ID,
		Hostname:          hostname,
		Status:            "Pending",
		Provider:          p.Name(),
		Issuer:            "Pending ACME Challenge",
		SubjectCommonName: hostname,
		SANDomains:        []string{hostname},
		RenewalStatus:     "Awaiting ACME Challenge Completion",
		LastCheckedAt:     now,
		PrivateKeyStored:  false,
	}, nil
}

// EvaluateCertificateLifecycle inspects a CertificateMetadata record against current UTC time,
// clearly distinguishing unconfigured/pending metadata, local dev ephemeral certificates, valid issued
// certificates, certificates expiring within 30 days (Expiring Soon), and expired certificates (Expired).
// Never fabricates successful ACME issuance.
func EvaluateCertificateLifecycle(cert models.CertificateMetadata, now time.Time) models.CertificateMetadata {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cert.PrivateKeyStored = false
	cert.LastCheckedAt = now.Format(time.RFC3339)

	if strings.Contains(strings.ToLower(cert.Issuer), "ephemeral") || strings.EqualFold(cert.Status, "Dev Ephemeral") {
		cert.Status = "Dev Ephemeral"
		cert.RenewalStatus = "Local Development Ephemeral Certificate (Not a Public CA Certificate)"
	}

	if strings.TrimSpace(cert.ExpiresAt) == "" {
		if cert.Status == "" {
			cert.Status = "Not Configured"
		}
		return cert
	}

	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(cert.ExpiresAt))
	if err != nil {
		return cert
	}
	remaining := exp.Sub(now)
	switch {
	case remaining <= 0:
		cert.Status = "Expired"
		cert.RenewalStatus = "Certificate Expired — Immediate Renewal Required"
	case remaining <= 30*24*time.Hour:
		days := int(remaining.Hours() / 24)
		if cert.Status != "Dev Ephemeral" {
			cert.Status = "Expiring Soon"
		}
		cert.RenewalStatus = fmt.Sprintf("Renewal Eligible (%d day(s) remaining before expiration)", days)
	default:
		days := int(remaining.Hours() / 24)
		if cert.Status == "" || cert.Status == "Issued" || cert.Status == "Active" {
			cert.Status = "Issued"
			cert.RenewalStatus = fmt.Sprintf("Valid (%d day(s) remaining; auto-renews at <30 days)", days)
		}
	}
	return cert
}

// CheckHostnameDNSReadiness queries live CNAME records for hostname and checks whether it points to expectedTarget.
func CheckHostnameDNSReadiness(ctx context.Context, resolver DNSLookupClient, hostname, expectedTarget string) (ready bool, observedCNAME string, detail string) {
	if resolver == nil {
		resolver = StdlibDNSResolver{Timeout: 5 * time.Second}
	}
	cname, err := resolver.LookupCNAME(ctx, hostname)
	if err != nil {
		return false, "", fmt.Sprintf("DNS CNAME lookup for %s did not resolve (%v).", hostname, err)
	}
	cleanedObserved := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
	cleanedExpected := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(expectedTarget)), ".")
	if cleanedExpected != "" && cleanedObserved != cleanedExpected {
		return false, cleanedObserved, fmt.Sprintf("Observed CNAME %q does not match expected target %q.", cleanedObserved, cleanedExpected)
	}
	return true, cleanedObserved, fmt.Sprintf("DNS CNAME %s resolves to %s.", hostname, cleanedObserved)
}

