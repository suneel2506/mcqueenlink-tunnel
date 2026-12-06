package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

type mockDNSLookup struct {
	txtByFQDN map[string][]string
	errByFQDN map[string]error
}

func (m *mockDNSLookup) LookupTXT(_ context.Context, fqdn string) ([]string, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if err, ok := m.errByFQDN[key]; ok {
		return nil, err
	}
	return m.txtByFQDN[key], nil
}

func (m *mockDNSLookup) LookupCNAME(_ context.Context, fqdn string) (string, error) {
	return "", nil
}

func TestPhase6DomainRegistrationChallengeAndTXTVerification(t *testing.T) {
	ts, srv, _, tokens := newTestServer(t)
	defer ts.Close()

	mockResolver := &mockDNSLookup{
		txtByFQDN: make(map[string][]string),
		errByFQDN: make(map[string]error),
	}
	srv.Service.SetDNSLookupClient(mockResolver)

	// 1. Register a new domain -> Pending Verification + random TXT challenge
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains", tokens["alpha"], "org_alpha", map[string]any{
		"domainName":  "Services.AlphaTeam.org",
		"dnsProvider": "Namecheap",
	})
	if code != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 creating domain, got %d (%+v)", code, env.Error)
	}

	var detail models.DomainDetailResponse
	if err := json.Unmarshal(env.Data, &detail); err != nil {
		t.Fatalf("unmarshal DomainDetailResponse: %v", err)
	}
	if detail.Domain.DomainName != "services.alphateam.org" {
		t.Fatalf("expected normalized domain name, got %q", detail.Domain.DomainName)
	}
	if detail.Domain.Status != "Pending Verification" {
		t.Fatalf("expected initial domain status Pending Verification, got %q", detail.Domain.Status)
	}
	if detail.ActiveChallenge == nil || !strings.HasPrefix(detail.ActiveChallenge.ChallengeValue, "mcqueenlink-verify=") {
		t.Fatalf("expected TXT verification challenge token, got %+v", detail.ActiveChallenge)
	}
	if detail.ActiveChallenge.RecordName != "_mcqueenlink-verification.services.alphateam.org" {
		t.Fatalf("unexpected challenge record name %q", detail.ActiveChallenge.RecordName)
	}

	// 2. Verify before DNS TXT record is published -> Verified=false, stays Pending Verification
	mockResolver.errByFQDN[detail.ActiveChallenge.RecordName] = errors.New("lookup _mcqueenlink-verification.services.alphateam.org: no such host")
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+detail.Domain.ID+"/verify", tokens["alpha"], "org_alpha", map[string]any{})
	if code != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 verification check response, got %d (%+v)", code, env.Error)
	}
	var verifyFail models.DomainVerifyResponse
	_ = json.Unmarshal(env.Data, &verifyFail)
	if verifyFail.Verified {
		t.Fatalf("expected Verified=false when DNS lookup fails")
	}
	if verifyFail.Domain.Status != "Pending Verification" {
		t.Fatalf("expected domain to stay Pending Verification on failed lookup, got %q", verifyFail.Domain.Status)
	}

	// 3. Publish matching TXT value in mock resolver and verify -> transitions to Verified
	delete(mockResolver.errByFQDN, detail.ActiveChallenge.RecordName)
	mockResolver.txtByFQDN[detail.ActiveChallenge.RecordName] = []string{detail.ActiveChallenge.ChallengeValue}

	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+detail.Domain.ID+"/verify", tokens["alpha"], "org_alpha", map[string]any{})
	if code != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 on verification check, got %d (%+v)", code, env.Error)
	}
	var verifyOK models.DomainVerifyResponse
	_ = json.Unmarshal(env.Data, &verifyOK)
	if !verifyOK.Verified || verifyOK.Domain.Status != "Verified" {
		t.Fatalf("expected Verified=true and status='Verified', got verified=%v status=%q", verifyOK.Verified, verifyOK.Domain.Status)
	}

	// 4. Cross-organization domain takeover prevention: org_beta cannot claim already-verified domain
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains", tokens["beta"], "org_beta", map[string]any{
		"domainName": "services.alphateam.org",
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when org_beta tries to claim verified domain, got %d (%+v)", code, env.Error)
	}
}

func TestPhase6VerificationRateLimitAndExpiredChallengeRotation(t *testing.T) {
	ts, srv, store, tokens := newTestServer(t)
	defer ts.Close()

	srv.Service.SetDomainVerifyRateLimit(2)
	mockResolver := &mockDNSLookup{txtByFQDN: map[string][]string{}}
	srv.Service.SetDNSLookupClient(mockResolver)

	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains", tokens["alpha"], "org_alpha", map[string]any{
		"domainName": "ratelimit.example.org",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating domain, got %d", code)
	}
	var detail models.DomainDetailResponse
	_ = json.Unmarshal(env.Data, &detail)
	firstChallenge := detail.ActiveChallenge.ChallengeValue

	// Expire the active challenge directly in store to confirm verify auto-rotates expired challenges safely
	chList := store.DomainChallenges[detail.Domain.ID]
	chList[len(chList)-1].ExpiresAt = time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	store.DomainChallenges[detail.Domain.ID] = chList

	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+detail.Domain.ID+"/verify", tokens["alpha"], "org_alpha", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("expected 200 first verify attempt, got %d", code)
	}
	var res1 models.DomainVerifyResponse
	_ = json.Unmarshal(env.Data, &res1)
	if res1.Challenge == nil || res1.Challenge.ChallengeValue == firstChallenge {
		t.Fatalf("expected expired challenge to rotate to a new challenge value")
	}

	// Second attempt within window allowed
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+detail.Domain.ID+"/verify", tokens["alpha"], "org_alpha", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("expected 200 second verify attempt, got %d", code)
	}

	// Third attempt within 1 minute hits 429 rate limit
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+detail.Domain.ID+"/verify", tokens["alpha"], "org_alpha", map[string]any{})
	if code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests on verification spam, got %d", code)
	}
}

func TestPhase6DNSRecordsHostnamesSafeDeletionRBACAndTLSNoPrivateKeys(t *testing.T) {
	ts, srv, store, tokens := newTestServer(t)
	defer ts.Close()

	devTok := addDeveloperToken(tokens, store.APITokens, store.AddMembership)

	mockResolver := &mockDNSLookup{txtByFQDN: make(map[string][]string)}
	srv.Service.SetDNSLookupClient(mockResolver)

	// 1. Create an unverified domain in org_alpha
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains", tokens["alpha"], "org_alpha", map[string]any{
		"domainName": "ops.alpha-p6.org",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating domain, got %d", code)
	}
	var detail models.DomainDetailResponse
	_ = json.Unmarshal(env.Data, &detail)
	domID := detail.Domain.ID

	// 2. Assigning tunnel hostname to an UNVERIFIED domain must fail with 422
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/tnl_alpha_1/hostnames", tokens["alpha"], "org_alpha", map[string]any{
		"domainId":  domID,
		"subdomain": "portal",
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 assigning hostname on unverified domain, got %d", code)
	}

	// 3. Verify TXT ownership
	mockResolver.txtByFQDN[detail.ActiveChallenge.RecordName] = []string{detail.ActiveChallenge.ChallengeValue}
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+domID+"/verify", tokens["alpha"], "org_alpha", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("expected 200 verifying domain, got %d", code)
	}

	// 4. Create DNS records (CNAME and MX with priority) -> marked customer_instruction when DNS provider unconfigured
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+domID+"/dns-records", devTok, "org_alpha", map[string]any{
		"type":    "CNAME",
		"name":    "portal",
		"content": "tnl-alpha-1.tunnel.mcqueenlink.net",
		"ttl":     300,
		"proxied": true,
	})
	if code != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 creating DNS record, got %d (%+v)", code, env.Error)
	}
	var rec models.DNSRecord
	_ = json.Unmarshal(env.Data, &rec)
	if rec.ManagedBy != "customer_instruction" {
		t.Fatalf("expected managedBy='customer_instruction' without configured DNS provider, got %q", rec.ManagedBy)
	}
	if rec.Proxied {
		t.Fatalf("expected proxied=false when DNS provider is unconfigured")
	}

	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+domID+"/dns-records", tokens["alpha"], "org_alpha", map[string]any{
		"type":     "MX",
		"name":     "@",
		"content":  "mail.alpha-p6.org",
		"ttl":      600,
		"priority": 10,
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating MX record, got %d", code)
	}

	// 5. Assign tunnel hostname on verified domain
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/tnl_alpha_1/hostnames", devTok, "org_alpha", map[string]any{
		"domainId":  domID,
		"subdomain": "portal",
		"isPrimary": true,
	})
	if code != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 assigning hostname on verified domain, got %d (%+v)", code, env.Error)
	}
	var binding models.TunnelHostname
	_ = json.Unmarshal(env.Data, &binding)
	if binding.Hostname != "portal.ops.alpha-p6.org" {
		t.Fatalf("unexpected bound hostname %q", binding.Hostname)
	}

	// Duplicate hostname binding must fail with 409 Conflict
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/tnl_alpha_1/hostnames", tokens["alpha"], "org_alpha", map[string]any{
		"domainId":  domID,
		"subdomain": "portal",
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate hostname binding, got %d", code)
	}

	// 6. TLS certificate request without ACME env configured returns honest Not Configured and privateKeyStored=false with zero key fields
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/domains/"+domID+"/certificates", tokens["alpha"], "org_alpha", map[string]any{
		"hostname": "portal.ops.alpha-p6.org",
	})
	if code != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 on certificate status check, got %d (%+v)", code, env.Error)
	}
	var cert models.CertificateMetadata
	_ = json.Unmarshal(env.Data, &cert)
	if cert.Status != "Not Configured" {
		t.Fatalf("expected honest Status='Not Configured' when ACME CA unconfigured, got %q", cert.Status)
	}
	if cert.PrivateKeyStored {
		t.Fatalf("expected PrivateKeyStored=false")
	}
	rawJSON := string(env.Data)
	if strings.Contains(rawJSON, "privateKeyPem") || strings.Contains(rawJSON, "BEGIN PRIVATE KEY") {
		t.Fatalf("TLS certificate API response must NEVER contain private keys: %s", rawJSON)
	}

	// 7. Tenant isolation: org_beta gets 404 on org_alpha domain routes
	for _, tc := range []struct {
		method string
		path   string
		body   map[string]any
	}{
		{http.MethodGet, "/api/v1/domains/" + domID, nil},
		{http.MethodPost, "/api/v1/domains/" + domID + "/verify", map[string]any{}},
		{http.MethodGet, "/api/v1/domains/" + domID + "/dns-records", nil},
		{http.MethodPost, "/api/v1/domains/" + domID + "/certificates", map[string]any{}},
		{http.MethodDelete, "/api/v1/domains/" + domID, nil},
	} {
		c, _ := doJSONRequest(t, ts, tc.method, tc.path, tokens["beta"], "org_beta", tc.body)
		if c != http.StatusNotFound {
			t.Fatalf("tenant isolation breach: expected 404 for org_beta on %s %s, got %d", tc.method, tc.path, c)
		}
	}

	// 8. Safe domain deletion & RBAC: Viewer and Developer cannot delete domain (403);
	// Organization Admin is blocked while tunnel hostname binding exists (409), then succeeds after removing binding.
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/domains/"+domID, tokens["viewer"], "org_alpha", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Viewer deleting domain, got %d", code)
	}
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/domains/"+domID, devTok, "org_alpha", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Developer deleting domain, got %d", code)
	}
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/domains/"+domID, tokens["alpha"], "org_alpha", nil)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict deleting domain still referenced by tunnel hostname, got %d", code)
	}

	// Remove hostname binding, then delete domain cleanly
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/tunnels/tnl_alpha_1/hostnames/"+binding.ID, tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 removing tunnel hostname binding, got %d", code)
	}
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/domains/"+domID, tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 deleting unreferenced domain as Organization Admin, got %d", code)
	}
}
