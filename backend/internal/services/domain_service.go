package services

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

// ConfigurePhase6Providers wires server-side DNS & ACME TLS provider config from Config.
func (s *ControlService) ConfigurePhase6Providers(cfg config.Config) {
	if cfg.DomainVerifyChallengeTTL > 0 {
		s.domainVerifyTTL = cfg.DomainVerifyChallengeTTL
	}
	if cfg.DomainVerifyRateLimitPerMin > 0 {
		s.domainVerifyRateMax = cfg.DomainVerifyRateLimitPerMin
	}
	s.dnsProvider = ManualUnconfiguredDNSProvider{
		ConfiguredMode:     cfg.DNSProviderMode,
		ConfiguredEndpoint: cfg.DNSProviderEndpoint,
	}
	s.tlsProvider = UnconfiguredACMEProvider{
		DirectoryURL: cfg.ACMEDirectoryURL,
		ContactEmail: cfg.ACMEContactEmail,
	}
}

// SetDNSLookupClient overrides the DNS resolver (used in automated verification tests).
func (s *ControlService) SetDNSLookupClient(client DNSLookupClient) {
	if client != nil {
		s.dnsLookup = client
	}
}

// SetDNSProviderAdapter overrides the DNS provider adapter (used in tests or future integrations).
func (s *ControlService) SetDNSProviderAdapter(adapter DNSProviderAdapter) {
	if adapter != nil {
		s.dnsProvider = adapter
	}
}

// SetCertificateAuthorityProvider overrides the ACME/TLS provider (used in tests or future integrations).
func (s *ControlService) SetCertificateAuthorityProvider(provider CertificateAuthorityProvider) {
	if provider != nil {
		s.tlsProvider = provider
	}
}

// SetDomainVerifyRateLimit sets per-domain verification checks per minute.
func (s *ControlService) SetDomainVerifyRateLimit(maxPerMin int) {
	if maxPerMin > 0 {
		s.domainVerifyRateMax = maxPerMin
	}
}

func (s *ControlService) getDNSLookupClient() DNSLookupClient {
	if s.dnsLookup == nil {
		return StdlibDNSResolver{Timeout: 5 * time.Second}
	}
	return s.dnsLookup
}

func (s *ControlService) getDNSProvider() DNSProviderAdapter {
	if s.dnsProvider == nil {
		return ManualUnconfiguredDNSProvider{}
	}
	return s.dnsProvider
}

func (s *ControlService) getTLSProvider() CertificateAuthorityProvider {
	if s.tlsProvider == nil {
		return UnconfiguredACMEProvider{}
	}
	return s.tlsProvider
}

// DomainProviderDiagnostics returns honest server-side DNS & ACME provider configuration status.
func (s *ControlService) DomainProviderDiagnostics() models.DomainProviderDiagnostics {
	dnsProv := s.getDNSProvider()
	tlsProv := s.getTLSProvider()
	notice := "DNS ownership verification uses live DNS TXT lookups. Automated DNS zone updates and ACME TLS issuance require server-side provider configuration."
	if !dnsProv.IsConfigured() && !tlsProv.IsConfigured() {
		notice = "Manual Customer DNS mode active. Domain TXT verification performs real DNS lookups; automated DNS record syncing and ACME TLS certificate issuance remain inactive until server-side DNS/ACME providers are configured."
	}
	return models.DomainProviderDiagnostics{
		DNSProviderMode:        dnsProv.Mode(),
		DNSProviderConfigured:  dnsProv.IsConfigured(),
		ACMEProviderConfigured: tlsProv.IsConfigured(),
		ACMEProviderName:       tlsProv.Name(),
		Notice:                 notice,
	}
}

func (s *ControlService) allowDomainVerifyAttempt(orgID, domainID string, now time.Time) bool {
	s.verifyAttemptMu.Lock()
	defer s.verifyAttemptMu.Unlock()

	if s.verifyAttemptsWindow == nil {
		s.verifyAttemptsWindow = make(map[string][]time.Time)
	}
	limit := s.domainVerifyRateMax
	if limit <= 0 {
		limit = 10
	}
	key := orgID + ":" + domainID
	cutoff := now.Add(-1 * time.Minute)
	recent := make([]time.Time, 0, len(s.verifyAttemptsWindow[key])+1)
	for _, ts := range s.verifyAttemptsWindow[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= limit {
		s.verifyAttemptsWindow[key] = recent
		return false
	}
	recent = append(recent, now)
	s.verifyAttemptsWindow[key] = recent
	return true
}

func (s *ControlService) newDomainChallenge(orgID, domainID, domainName string, now time.Time) models.DomainVerificationChallenge {
	ttl := s.domainVerifyTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	val := "mcqueenlink-verify=" + randomHex(16)
	return models.DomainVerificationChallenge{
		ID:             "dch_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       domainID,
		RecordName:     models.VerificationRecordName(domainName),
		RecordType:     "TXT",
		ChallengeValue: val,
		ChallengeHash:  sha256TokenHex(val),
		ExpiresAt:      now.Add(ttl).UTC().Format(time.RFC3339),
		AttemptCount:   0,
		MaxAttempts:    25,
		CreatedAt:      now.UTC().Format(time.RFC3339),
	}
}

// ListDomainsFiltered returns filtered, sorted, paginated domains belonging to orgID.
func (s *ControlService) ListDomainsFiltered(ctx context.Context, orgID string, filter models.DomainListFilter) ([]models.Domain, apperrors.Pagination, error) {
	filter.Page, filter.PageSize = normalizePagination(filter.Page, filter.PageSize)
	items, total, err := s.store.ListDomainsFiltered(ctx, orgID, filter)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to list domains.", err)
	}
	return items, makePagination(filter.Page, filter.PageSize, total), nil
}

// CreateDomain registers a domain in Pending Verification state and generates a cryptographically random TXT challenge.
// Prevents cross-organization claiming if another org already owns/verified the domain.
func (s *ControlService) CreateDomain(
	ctx context.Context,
	principal models.Principal,
	orgID, requestID, sourceIP string,
	req models.CreateDomainRequest,
) (*models.DomainDetailResponse, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot add domains.")
	}

	domainName, err := models.ValidateDomainName(req.DomainName)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "domainName")
	}
	providerLabel := models.ValidateDNSProviderLabel(req.DNSProvider)

	claimed, err := s.store.IsDomainClaimedByOtherOrg(ctx, orgID, domainName)
	if err != nil {
		return nil, apperrors.Internal("Failed to check domain ownership.", err)
	}
	if claimed {
		return nil, apperrors.Conflict("This domain is already verified by another organization and cannot be claimed.", "domainName")
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)
	domainID := "dom_" + randomHex(6)
	challenge := s.newDomainChallenge(orgID, domainID, domainName, now)
	dnsProv := s.getDNSProvider()
	tlsProv := s.getTLSProvider()

	domain := models.Domain{
		ID:                domainID,
		OrganizationID:    orgID,
		DomainName:        domainName,
		Status:            "Pending Verification",
		VerificationToken: challenge.ChallengeValue,
		CertificateStatus: "Not Configured",
		CertificateExpiry: "Not issued",
		RoutedTunnels:     0,
		CreatedAt:         now.Format("2006-01-02"),
		DNSProvider:       providerLabel,
		ProviderMode:      dnsProv.Mode(),
		DNSConfigured:     false,
		DNSStatusDetail:   fmt.Sprintf("Add TXT record %s -> %s at your DNS provider, then run ownership verification.", challenge.RecordName, challenge.ChallengeValue),
	}

	initialCert := models.CertificateMetadata{
		ID:                "cert_" + randomHex(6),
		OrganizationID:    orgID,
		DomainID:          domainID,
		Hostname:          domainName,
		Status:            "Not Configured",
		Provider:          tlsProv.Name(),
		Issuer:            "Not configured",
		SubjectCommonName: domainName,
		SANDomains:        []string{domainName},
		RenewalStatus:     "ACME Provider Configuration Required",
		LastError:         "Domain ownership must be verified and an ACME provider configured before certificate issuance.",
		CreatedAt:         nowISO,
		UpdatedAt:         nowISO,
		PrivateKeyStored:  false,
	}

	created, err := s.store.CreateDomainWithChallenge(ctx, domain, challenge, initialCert)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("Domain is already registered in this organization.", "domainName")
		}
		if errors.Is(err, repositories.ErrDomainAlreadyClaimed) {
			return nil, apperrors.Conflict("This domain is already verified by another organization.", "domainName")
		}
		return nil, apperrors.Internal("Failed to create domain.", err)
	}

	_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
		ID:             "dev_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       created.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "domain.created",
		Status:         created.Status,
		Message:        fmt.Sprintf("Domain %s added in Pending Verification status with TXT challenge %s.", created.DomainName, challenge.RecordName),
		Metadata: map[string]any{
			"recordName":  challenge.RecordName,
			"expiresAt":   challenge.ExpiresAt,
			"dnsProvider": created.DNSProvider,
		},
		CreatedAt: nowISO,
	})
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "domain.created",
		Target:         created.DomainName,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata:       map[string]any{"domainId": created.ID, "status": created.Status},
		CreatedAt:      now,
	})
	_ = s.store.CreateLogEntry(ctx, models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryDomainDNS,
		Action:         "domain.created",
		Timestamp:      nowISO,
		Level:          "INFO",
		Component:      "domain-service",
		CorrelationID:  requestID,
		Message:        fmt.Sprintf("Domain %s registered in Pending Verification status.", created.DomainName),
		Metadata:       map[string]any{"domainId": created.ID, "status": created.Status},
	}))

	return s.GetDomainDetails(ctx, orgID, created.ID)
}

// GetDomainDetails returns full domain details, active TXT challenge, DNS records, tunnel hostnames, TLS metadata, and events.
func (s *ControlService) GetDomainDetails(ctx context.Context, orgID, domainID string) (*models.DomainDetailResponse, error) {
	if strings.TrimSpace(domainID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Domain ID is required.", "id")
	}
	dom, err := s.store.GetDomain(ctx, orgID, domainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load domain.", err)
	}

	challenge, chErr := s.store.GetLatestDomainChallenge(ctx, orgID, domainID)
	if chErr != nil && !errors.Is(chErr, repositories.ErrNotFound) {
		return nil, apperrors.Internal("Failed to load domain verification challenge.", chErr)
	}
	if challenge == nil && dom.VerificationToken != "" {
		challenge = &models.DomainVerificationChallenge{
			ID:             "dch_legacy_" + dom.ID,
			OrganizationID: orgID,
			DomainID:       dom.ID,
			RecordName:     models.VerificationRecordName(dom.DomainName),
			RecordType:     "TXT",
			ChallengeValue: dom.VerificationToken,
			ChallengeHash:  sha256TokenHex(dom.VerificationToken),
			ExpiresAt:      s.now().Add(24 * time.Hour).Format(time.RFC3339),
			MaxAttempts:    25,
			CreatedAt:      dom.CreatedAt,
		}
	}

	records, err := s.store.ListDNSRecords(ctx, orgID, domainID)
	if err != nil {
		return nil, apperrors.Internal("Failed to load DNS records.", err)
	}
	hostnames, err := s.store.ListTunnelHostnamesByDomain(ctx, orgID, domainID)
	if err != nil {
		return nil, apperrors.Internal("Failed to load tunnel hostnames.", err)
	}
	certs, err := s.store.ListDomainCertificates(ctx, orgID, domainID)
	if err != nil {
		return nil, apperrors.Internal("Failed to load certificate metadata.", err)
	}
	events, _, err := s.store.ListDomainEvents(ctx, orgID, domainID, 1, 50)
	if err != nil {
		return nil, apperrors.Internal("Failed to load domain activity history.", err)
	}

	return &models.DomainDetailResponse{
		Domain:              *dom,
		ActiveChallenge:     challenge,
		DNSRecords:          records,
		Hostnames:           hostnames,
		Certificates:        certs,
		Events:              events,
		ProviderDiagnostics: s.DomainProviderDiagnostics(),
	}, nil
}

// VerifyDomain performs real DNS TXT lookup verification against _mcqueenlink-verification.<domain>,
// checks challenge expiration & rate limits, and prevents domain takeover by another organization.
func (s *ControlService) VerifyDomain(
	ctx context.Context,
	principal models.Principal,
	orgID, domainID, requestID, sourceIP string,
	regenerate bool,
) (*models.DomainVerifyResponse, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot verify domains.")
	}
	if strings.TrimSpace(domainID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Domain ID is required.", "id")
	}

	dom, err := s.store.GetDomain(ctx, orgID, domainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load domain.", err)
	}

	claimed, err := s.store.IsDomainClaimedByOtherOrg(ctx, orgID, dom.DomainName)
	if err != nil {
		return nil, apperrors.Internal("Failed to check domain ownership.", err)
	}
	if claimed {
		return nil, apperrors.Conflict("This domain is already verified by another organization.", "domainName")
	}

	now := s.now()
	if !s.allowDomainVerifyAttempt(orgID, domainID, now) {
		return nil, apperrors.TooManyRequests("Too many domain verification checks. Please wait before retrying DNS lookup.")
	}

	challenge, chErr := s.store.GetLatestDomainChallenge(ctx, orgID, domainID)
	if chErr != nil && !errors.Is(chErr, repositories.ErrNotFound) {
		return nil, apperrors.Internal("Failed to load verification challenge.", chErr)
	}

	challengeExpired := false
	if challenge != nil {
		if expTime, pErr := time.Parse(time.RFC3339, challenge.ExpiresAt); pErr == nil && now.After(expTime) {
			challengeExpired = true
		}
	}

	if regenerate || challenge == nil || challengeExpired {
		fresh := s.newDomainChallenge(orgID, domainID, dom.DomainName, now)
		createdCh, cErr := s.store.CreateDomainChallenge(ctx, fresh)
		if cErr != nil {
			return nil, apperrors.Internal("Failed to generate new verification challenge.", cErr)
		}
		challenge = createdCh
		if regenerate {
			_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
				ID:             "dev_" + randomHex(6),
				OrganizationID: orgID,
				DomainID:       domainID,
				ActorID:        principal.UserID,
				ActorEmail:     principal.Email,
				ActorRole:      principal.Role,
				EventType:      "domain.challenge_rotated",
				Status:         dom.Status,
				Message:        fmt.Sprintf("Generated a new TXT verification challenge for %s.", challenge.RecordName),
				CreatedAt:      now.Format(time.RFC3339),
			})
			return &models.DomainVerifyResponse{
				Domain:          *dom,
				Challenge:       challenge,
				Verified:        false,
				RecordsObserved: []string{},
				Message:         fmt.Sprintf("New TXT challenge issued. Publish %s = %s and run verification.", challenge.RecordName, challenge.ChallengeValue),
				CheckedAt:       now.Format(time.RFC3339),
			}, nil
		}
	}

	if challenge.AttemptCount >= challenge.MaxAttempts {
		return nil, apperrors.TooManyRequests("Maximum attempts reached for this TXT verification challenge. Rotate the challenge token to continue.")
	}

	observed, lookupErr := s.getDNSLookupClient().LookupTXT(ctx, challenge.RecordName)
	matched := false
	cleanedObserved := make([]string, 0, len(observed))
	expectedHash := challenge.ChallengeHash
	if expectedHash == "" && challenge.ChallengeValue != "" {
		expectedHash = sha256TokenHex(challenge.ChallengeValue)
	}

	for _, txt := range observed {
		trimmed := strings.TrimSpace(txt)
		if trimmed == "" {
			continue
		}
		cleanedObserved = append(cleanedObserved, trimmed)
		obsHash := sha256TokenHex(trimmed)
		if subtle.ConstantTimeCompare([]byte(obsHash), []byte(expectedHash)) == 1 {
			matched = true
		}
	}

	nowISO := now.Format(time.RFC3339)
	if matched {
		nextStatus := "Verified"
		dnsDetail := "DNS TXT ownership verified. Configure tunnel hostname CNAME instructions at your DNS provider; edge TLS/relay routing activates once a provider/relay is connected."
		updatedDom, updatedCh, recErr := s.store.RecordDomainVerificationResult(
			ctx, orgID, domainID, challenge.ID, nextStatus, dnsDetail, "", true, now,
		)
		if recErr != nil {
			if errors.Is(recErr, repositories.ErrDomainAlreadyClaimed) {
				return nil, apperrors.Conflict("This domain was already verified by another organization.", "domainName")
			}
			return nil, apperrors.Internal("Failed to record domain verification.", recErr)
		}

		_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
			ID:             "dev_" + randomHex(6),
			OrganizationID: orgID,
			DomainID:       domainID,
			ActorID:        principal.UserID,
			ActorEmail:     principal.Email,
			ActorRole:      principal.Role,
			EventType:      "domain.verified",
			Status:         updatedDom.Status,
			Message:        fmt.Sprintf("Verified DNS TXT ownership at %s.", challenge.RecordName),
			Metadata:       map[string]any{"recordName": challenge.RecordName, "recordsObserved": len(cleanedObserved)},
			CreatedAt:      nowISO,
		})
		_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
			ID:             "aud_" + randomHex(6),
			OrganizationID: orgID,
			ActorID:        principal.UserID,
			ActorEmail:     principal.Email,
			ActorRole:      principal.Role,
			Action:         "domain.verified",
			Target:         updatedDom.DomainName,
			CorrelationID:  requestID,
			SourceIP:       sourceIP,
			Metadata:       map[string]any{"domainId": domainID, "recordName": challenge.RecordName},
			CreatedAt:      now,
		})

		return &models.DomainVerifyResponse{
			Domain:          *updatedDom,
			Challenge:       updatedCh,
			Verified:        true,
			RecordsObserved: cleanedObserved,
			Message:         fmt.Sprintf("Ownership verified via TXT record %s.", challenge.RecordName),
			CheckedAt:       nowISO,
		}, nil
	}

	errDetail := fmt.Sprintf("Expected TXT challenge value not found at %s.", challenge.RecordName)
	if lookupErr != nil {
		errDetail = fmt.Sprintf("DNS TXT lookup for %s did not return the challenge record (%v).", challenge.RecordName, lookupErr)
	}
	nextStatus := dom.Status
	if nextStatus == "Verified" || nextStatus == "Active" {
		nextStatus = "DNS Misconfigured"
	} else if nextStatus == "" {
		nextStatus = "Pending Verification"
	}

	updatedDom, updatedCh, recErr := s.store.RecordDomainVerificationResult(
		ctx, orgID, domainID, challenge.ID, nextStatus,
		"TXT verification check failed. Confirm the verification TXT record has propagated publicly and retry.",
		errDetail, false, now,
	)
	if recErr != nil {
		return nil, apperrors.Internal("Failed to record verification check failure.", recErr)
	}

	_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
		ID:             "dev_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       domainID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "domain.verification_failed",
		Status:         updatedDom.Status,
		Message:        errDetail,
		CreatedAt:      nowISO,
	})

	return &models.DomainVerifyResponse{
		Domain:          *updatedDom,
		Challenge:       updatedCh,
		Verified:        false,
		RecordsObserved: cleanedObserved,
		Message:         errDetail,
		CheckedAt:       nowISO,
	}, nil
}

// DeleteDomain safely deletes a domain strictly within orgID when no active tunnel hostnames reference it.
// Only Organization Admin and Super Admin roles may delete domains.
func (s *ControlService) DeleteDomain(ctx context.Context, principal models.Principal, orgID, domainID, requestID, sourceIP string) error {
	if principal.Role != "Organization Admin" && principal.Role != "Super Admin" {
		return apperrors.Forbidden("Only Organization Admins can remove domains.")
	}
	dom, err := s.store.GetDomain(ctx, orgID, domainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Domain not found in this organization.")
		}
		return apperrors.Internal("Failed to load domain.", err)
	}

	if err := s.store.DeleteDomain(ctx, orgID, domainID); err != nil {
		if errors.Is(err, repositories.ErrDomainInUse) {
			return apperrors.Conflict("Domain still has assigned tunnel hostnames. Remove tunnel hostname associations before deleting this domain.", "domainId")
		}
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Domain not found in this organization.")
		}
		return apperrors.Internal("Failed to delete domain.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "domain.deleted",
		Target:         dom.DomainName,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata:       map[string]any{"domainId": domainID},
		CreatedAt:      s.now(),
	})
	return nil
}

// ListDNSRecords returns DNS configuration records for a domain strictly inside orgID.
func (s *ControlService) ListDNSRecords(ctx context.Context, orgID, domainID string) ([]models.DNSRecord, error) {
	if _, err := s.store.GetDomain(ctx, orgID, domainID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to verify domain.", err)
	}
	records, err := s.store.ListDNSRecords(ctx, orgID, domainID)
	if err != nil {
		return nil, apperrors.Internal("Failed to list DNS records.", err)
	}
	return records, nil
}

// CreateDNSRecord validates and stores a DNS record configuration for a domain.
// Customer instruction records are explicitly separated from provider-managed records unless a real DNS provider is configured.
func (s *ControlService) CreateDNSRecord(
	ctx context.Context,
	principal models.Principal,
	orgID, domainID, requestID, sourceIP string,
	req models.CreateDNSRecordRequest,
) (*models.DNSRecord, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot create DNS records.")
	}
	dom, err := s.store.GetDomain(ctx, orgID, domainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to verify domain.", err)
	}

	recType, recName, recContent, ttl, priority, err := models.ValidateDNSRecordInput(req.Type, req.Name, req.Content, req.TTL, req.Priority)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "dnsRecord")
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)
	dnsProv := s.getDNSProvider()
	managedBy := "customer_instruction"
	if dnsProv.IsConfigured() {
		managedBy = "provider_managed"
	}

	rec := models.DNSRecord{
		ID:             "dns_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       domainID,
		DomainName:     dom.DomainName,
		Type:           recType,
		Name:           recName,
		Content:        recContent,
		TTL:            ttl,
		Priority:       priority,
		Proxied:        req.Proxied && dnsProv.IsConfigured(),
		ManagedBy:      managedBy,
		CreatedAt:      nowISO,
		UpdatedAt:      nowISO,
	}

	valStatus, valDetail, syncErr := dnsProv.SyncRecord(ctx, *dom, rec)
	if syncErr != nil {
		return nil, apperrors.ServiceUnavailable("External DNS provider failed to sync record.", syncErr)
	}
	rec.ValidationStatus = valStatus
	rec.ValidationDetail = valDetail
	rec.LastCheckedAt = nowISO

	created, err := s.store.CreateDNSRecord(ctx, rec)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("An identical DNS record already exists for this domain.", "name")
		}
		return nil, apperrors.Internal("Failed to save DNS record.", err)
	}

	_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
		ID:             "dev_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       domainID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "dns_record.created",
		Status:         dom.Status,
		Message:        fmt.Sprintf("%s %s.%s -> %s (%s).", created.Type, created.Name, dom.DomainName, created.Content, created.ManagedBy),
		CreatedAt:      nowISO,
	})
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "dns_record.created",
		Target:         fmt.Sprintf("%s %s.%s", created.Type, created.Name, dom.DomainName),
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		CreatedAt:      now,
	})

	return created, nil
}

// UpdateDNSRecord validates and updates a DNS record configuration strictly within orgID and domainID.
func (s *ControlService) UpdateDNSRecord(
	ctx context.Context,
	principal models.Principal,
	orgID, domainID, recordID, requestID, sourceIP string,
	req models.UpdateDNSRecordRequest,
) (*models.DNSRecord, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot modify DNS records.")
	}
	dom, err := s.store.GetDomain(ctx, orgID, domainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to verify domain.", err)
	}
	existing, err := s.store.GetDNSRecord(ctx, orgID, domainID, recordID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("DNS record not found for this domain.")
		}
		return nil, apperrors.Internal("Failed to load DNS record.", err)
	}

	nextType := existing.Type
	if req.Type != nil {
		nextType = *req.Type
	}
	nextName := existing.Name
	if req.Name != nil {
		nextName = *req.Name
	}
	nextContent := existing.Content
	if req.Content != nil {
		nextContent = *req.Content
	}
	nextTTL := existing.TTL
	if req.TTL != nil {
		nextTTL = *req.TTL
	}
	nextPriority := existing.Priority
	if req.Priority != nil {
		nextPriority = req.Priority
	}

	vType, vName, vContent, vTTL, vPriority, vErr := models.ValidateDNSRecordInput(nextType, nextName, nextContent, nextTTL, nextPriority)
	if vErr != nil {
		return nil, apperrors.Validation(vErr.Error(), "dnsRecord")
	}

	cleanReq := models.UpdateDNSRecordRequest{
		Type:     &vType,
		Name:     &vName,
		Content:  &vContent,
		TTL:      &vTTL,
		Priority: vPriority,
	}
	if req.Proxied != nil {
		p := *req.Proxied && s.getDNSProvider().IsConfigured()
		cleanReq.Proxied = &p
	}

	updated, err := s.store.UpdateDNSRecord(ctx, orgID, domainID, recordID, cleanReq)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("An identical DNS record already exists for this domain.", "name")
		}
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("DNS record not found for this domain.")
		}
		return nil, apperrors.Internal("Failed to update DNS record.", err)
	}

	now := s.now()
	_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
		ID:             "dev_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       domainID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "dns_record.updated",
		Status:         dom.Status,
		Message:        fmt.Sprintf("Updated DNS record %s %s.%s -> %s.", updated.Type, updated.Name, dom.DomainName, updated.Content),
		CreatedAt:      now.Format(time.RFC3339),
	})
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "dns_record.updated",
		Target:         recordID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		CreatedAt:      now,
	})

	return updated, nil
}

// DeleteDNSRecord deletes a DNS record strictly within orgID and domainID.
func (s *ControlService) DeleteDNSRecord(
	ctx context.Context,
	principal models.Principal,
	orgID, domainID, recordID, requestID, sourceIP string,
) error {
	if principal.Role == "Viewer" {
		return apperrors.Forbidden("Viewer role cannot delete DNS records.")
	}
	dom, err := s.store.GetDomain(ctx, orgID, domainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Domain not found in this organization.")
		}
		return apperrors.Internal("Failed to verify domain.", err)
	}
	rec, err := s.store.GetDNSRecord(ctx, orgID, domainID, recordID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("DNS record not found.")
		}
		return apperrors.Internal("Failed to load DNS record.", err)
	}
	if err := s.getDNSProvider().DeleteRemoteRecord(ctx, *dom, *rec); err != nil {
		return apperrors.ServiceUnavailable("Failed to remove remote DNS record.", err)
	}
	if err := s.store.DeleteDNSRecord(ctx, orgID, domainID, recordID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("DNS record not found.")
		}
		return apperrors.Internal("Failed to delete DNS record.", err)
	}

	now := s.now()
	_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
		ID:             "dev_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       domainID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "dns_record.deleted",
		Status:         dom.Status,
		Message:        fmt.Sprintf("Removed %s %s.%s instruction.", rec.Type, rec.Name, dom.DomainName),
		CreatedAt:      now.Format(time.RFC3339),
	})
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "dns_record.deleted",
		Target:         recordID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		CreatedAt:      now,
	})
	return nil
}

// AssignTunnelHostname binds a subdomain of a verified organization domain to a tunnel,
// enforcing hostname uniqueness and organization authorization on the backend.
func (s *ControlService) AssignTunnelHostname(
	ctx context.Context,
	principal models.Principal,
	orgID, tunnelID, requestID, sourceIP string,
	req models.AssignTunnelHostnameRequest,
) (*models.TunnelHostname, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot assign tunnel hostnames.")
	}
	if strings.TrimSpace(tunnelID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Tunnel ID is required.", "id")
	}
	if strings.TrimSpace(req.DomainID) == "" {
		return nil, apperrors.Validation("Verified domain ID is required.", "domainId")
	}

	tun, err := s.store.GetTunnel(ctx, orgID, tunnelID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Tunnel not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load tunnel.", err)
	}
	dom, err := s.store.GetDomain(ctx, orgID, req.DomainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load domain.", err)
	}

	if dom.Status != "Verified" && dom.Status != "Active" && dom.Status != "Verified (Demo)" {
		return nil, apperrors.Validation("Domain ownership must be verified before assigning tunnel hostnames.", "domainId")
	}

	sub, err := models.ValidateSubdomainInput(req.Subdomain)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "subdomain")
	}
	fqdn, err := models.ComposeHostname(sub, dom.DomainName)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "subdomain")
	}

	isPrimary := true
	if req.IsPrimary != nil {
		isPrimary = *req.IsPrimary
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)
	binding := models.TunnelHostname{
		ID:             "thn_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       tun.ID,
		TunnelName:     tun.Name,
		DomainID:       dom.ID,
		DomainName:     dom.DomainName,
		Subdomain:      sub,
		Hostname:       fqdn,
		Status:         "Pending DNS",
		IsPrimary:      isPrimary,
		CreatedAt:      nowISO,
		UpdatedAt:      nowISO,
	}

	created, err := s.store.AssignTunnelHostname(ctx, binding)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict(fmt.Sprintf("Hostname %s is already assigned to another tunnel.", fqdn), "subdomain")
		}
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Tunnel or domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to assign tunnel hostname.", err)
	}

	_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
		ID:             "dev_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       dom.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "domain.hostname_assigned",
		Status:         dom.Status,
		Message:        fmt.Sprintf("Assigned hostname %s to tunnel %s (%s).", created.Hostname, tun.Name, tun.ID),
		Metadata:       map[string]any{"tunnelId": tun.ID, "hostname": created.Hostname},
		CreatedAt:      nowISO,
	})
	_ = s.store.CreateTunnelEvent(ctx, models.TunnelEvent{
		ID:             "tev_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       tun.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "tunnel.hostname_updated",
		DesiredState:   tun.DesiredState,
		ObservedState:  tun.ObservedState,
		Message:        fmt.Sprintf("Assigned verified domain hostname %s (Pending DNS customer CNAME setup).", created.Hostname),
		CreatedAt:      nowISO,
	})
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "tunnel.hostname_assigned",
		Target:         created.Hostname,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata:       map[string]any{"tunnelId": tun.ID, "domainId": dom.ID},
		CreatedAt:      now,
	})

	return created, nil
}

// DeleteTunnelHostname removes a tunnel hostname binding strictly within orgID.
func (s *ControlService) DeleteTunnelHostname(
	ctx context.Context,
	principal models.Principal,
	orgID, tunnelID, hostnameID, requestID, sourceIP string,
) error {
	if principal.Role == "Viewer" {
		return apperrors.Forbidden("Viewer role cannot remove tunnel hostnames.")
	}
	if _, err := s.store.GetTunnel(ctx, orgID, tunnelID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Tunnel not found in this organization.")
		}
		return apperrors.Internal("Failed to verify tunnel.", err)
	}
	if err := s.store.DeleteTunnelHostname(ctx, orgID, tunnelID, hostnameID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Hostname association not found for this tunnel.")
		}
		return apperrors.Internal("Failed to remove tunnel hostname.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "tunnel.hostname_removed",
		Target:         hostnameID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata:       map[string]any{"tunnelId": tunnelID},
		CreatedAt:      s.now(),
	})
	return nil
}

// ListDomainCertificates returns TLS certificate metadata (without private keys) for a domain in orgID.
func (s *ControlService) ListDomainCertificates(ctx context.Context, orgID, domainID string) ([]models.CertificateMetadata, models.DomainProviderDiagnostics, error) {
	if _, err := s.store.GetDomain(ctx, orgID, domainID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, models.DomainProviderDiagnostics{}, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, models.DomainProviderDiagnostics{}, apperrors.Internal("Failed to verify domain.", err)
	}
	certs, err := s.store.ListDomainCertificates(ctx, orgID, domainID)
	if err != nil {
		return nil, models.DomainProviderDiagnostics{}, apperrors.Internal("Failed to load certificate metadata.", err)
	}
	return certs, s.DomainProviderDiagnostics(), nil
}

// RequestDomainCertificate delegates certificate issuance/renewal status checks to the configured CA provider.
// Never claims Issued or stores private keys unless a real CA/ACME provider confirms issuance.
func (s *ControlService) RequestDomainCertificate(
	ctx context.Context,
	principal models.Principal,
	orgID, domainID, requestID, sourceIP string,
	req models.RequestCertificateRequest,
) (*models.CertificateMetadata, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot request TLS certificates.")
	}
	dom, err := s.store.GetDomain(ctx, orgID, domainID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Domain not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to verify domain.", err)
	}
	if dom.Status != "Verified" && dom.Status != "Active" && dom.Status != "Verified (Demo)" {
		return nil, apperrors.Validation("Verify domain ownership via DNS TXT before requesting TLS certificate provisioning.", "domainId")
	}

	targetHostname := strings.ToLower(strings.TrimSpace(req.Hostname))
	if targetHostname == "" {
		targetHostname = dom.DomainName
	} else if targetHostname != dom.DomainName && !strings.HasSuffix(targetHostname, "."+dom.DomainName) {
		return nil, apperrors.Validation("Requested certificate hostname must belong to this domain.", "hostname")
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)
	cert, err := s.getTLSProvider().RequestCertificate(ctx, *dom, targetHostname)
	if err != nil {
		return nil, apperrors.ServiceUnavailable("Certificate authority provider error.", err)
	}
	cert.ID = "cert_" + randomHex(6)
	cert.OrganizationID = orgID
	cert.DomainID = domainID
	cert.CreatedAt = nowISO
	cert.UpdatedAt = nowISO
	cert.PrivateKeyStored = false

	saved, err := s.store.UpsertCertificateMetadata(ctx, *cert)
	if err != nil {
		return nil, apperrors.Internal("Failed to persist certificate metadata.", err)
	}

	_ = s.store.CreateDomainEvent(ctx, models.DomainEvent{
		ID:             "dev_" + randomHex(6),
		OrganizationID: orgID,
		DomainID:       domainID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "certificate.checked",
		Status:         saved.Status,
		Message:        fmt.Sprintf("Certificate request for %s status: %s (%s).", saved.Hostname, saved.Status, saved.RenewalStatus),
		CreatedAt:      nowISO,
	})
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "certificate.requested",
		Target:         saved.Hostname,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata:       map[string]any{"status": saved.Status, "provider": saved.Provider},
		CreatedAt:      now,
	})

	return saved, nil
}
