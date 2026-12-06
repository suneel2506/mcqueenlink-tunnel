package tests

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/server"
)

func registerVerifyAndLogin(t *testing.T, ts *httptest.Server, email, password, userAgent string) (models.LoginResponse, []*http.Cookie) {
	t.Helper()

	regResp, regEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", models.RegisterRequest{
		FullName:        "Security Tester",
		Email:           email,
		Password:        password,
		ConfirmPassword: password,
		AcceptTerms:     true,
	}, nil, nil)
	if regResp.StatusCode != http.StatusCreated || !regEnv.OK {
		t.Fatalf("register %s failed: status=%d err=%+v", email, regResp.StatusCode, regEnv.Error)
	}
	var reg models.RegisterResponse
	if err := json.Unmarshal(regEnv.Data, &reg); err != nil {
		t.Fatalf("unmarshal register response: %v", err)
	}

	verResp, verEnv := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", models.VerifyEmailRequest{
		Token: reg.DevVerificationToken,
	}, nil, nil)
	if verResp.StatusCode != http.StatusOK || !verEnv.OK {
		t.Fatalf("verify-email failed: status=%d err=%+v", verResp.StatusCode, verEnv.Error)
	}

	return loginSecurityUser(t, ts, email, password, userAgent)
}

func loginSecurityUser(t *testing.T, ts *httptest.Server, email, password, userAgent string) (models.LoginResponse, []*http.Cookie) {
	t.Helper()
	headers := map[string]string{}
	if userAgent != "" {
		headers["User-Agent"] = userAgent
	}
	resp, env := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    email,
		Password: password,
	}, headers, nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("login %s failed: status=%d err=%+v", email, resp.StatusCode, env.Error)
	}
	var loginRes models.LoginResponse
	if err := json.Unmarshal(env.Data, &loginRes); err != nil {
		t.Fatalf("unmarshal login response: %v", err)
	}
	return loginRes, resp.Cookies()
}

func TestSecurity_TenantIsolationAndRBAC(t *testing.T) {
	ts, _, store, tokens := newTestServer(t)

	// Upgrade alpha/beta admin test tokens with "*" scopes for security control tests
	// and seed a Developer + scoped read token in org_alpha.
	alphaRec := store.APITokens[middleware.HashToken(tokens["alpha"])]
	alphaRec.Scopes = []string{"*"}
	store.APITokens[middleware.HashToken(tokens["alpha"])] = alphaRec

	betaRec := store.APITokens[middleware.HashToken(tokens["beta"])]
	betaRec.Scopes = []string{"*"}
	store.APITokens[middleware.HashToken(tokens["beta"])] = betaRec

	viewerRec := store.APITokens[middleware.HashToken(tokens["viewer"])]
	viewerRec.Scopes = []string{"*"}
	store.APITokens[middleware.HashToken(tokens["viewer"])] = viewerRec

	devToken := "mql_live_developer_alpha_004"
	store.AddMembership("usr_dev", "org_alpha", "Developer")
	store.APITokens[middleware.HashToken(devToken)] = models.APITokenRecord{
		ID:             "tok_dev",
		UserID:         "usr_dev",
		UserEmail:      "dev@example.local",
		UserRole:       "Developer",
		OrganizationID: "org_alpha",
		Scopes:         []string{"*"},
		ExpiresAt:      time.Now().UTC().Add(24 * time.Hour),
	}

	// 1. Viewer & Developer cannot mutate policies, IP rules, or rate limits (403)
	for _, tok := range []string{tokens["viewer"], devToken} {
		resp, env := doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/policies", tok, "org_alpha", models.CreateAccessPolicyRequest{
			Name:     "Blocked Write Attempt",
			AuthMode: "authenticated",
			Action:   "require_auth",
		})
		if resp.StatusCode != http.StatusForbidden || env.Error == nil {
			t.Fatalf("expected 403 on policy create for non-admin, got status=%d", resp.StatusCode)
		}

		resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/ip-rules", tok, "org_alpha", models.CreateIPRuleRequest{
			CIDR: "203.0.113.0/24",
			Mode: "Allowlist",
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on ip-rule create for non-admin, got %d", resp.StatusCode)
		}

		resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/rate-limits", tok, "org_alpha", models.CreateRateLimitRuleRequest{
			Name:              "Non-Admin Limit",
			Scope:             "per_ip",
			PathPattern:       "/api/v1/*",
			RequestsPerMinute: 30,
			Action:            "block_429",
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on rate-limit create for non-admin, got %d", resp.StatusCode)
		}
	}

	// 2. Developer CAN mint an API token, whereas Viewer receives 403 Forbidden
	resp, env := doJSON(t, http.MethodPost, ts.URL+"/api/v1/api-tokens", tokens["viewer"], "org_alpha", models.CreateAPITokenRequest{
		Name:        "Viewer Mint Attempt",
		Scopes:      []string{"tunnels:read"},
		ExpiresDays: 30,
	})
	if resp.StatusCode != http.StatusForbidden || env.Error == nil {
		t.Fatalf("expected 403 on Viewer API token creation, got status=%d", resp.StatusCode)
	}

	resp, env = doJSON(t, http.MethodPost, ts.URL+"/api/v1/api-tokens", devToken, "org_alpha", models.CreateAPITokenRequest{
		Name:        "Developer CI Token",
		Scopes:      []string{"tunnels:read"},
		ExpiresDays: 30,
	})
	if resp.StatusCode != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 for Developer API token creation, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// 3. Organization Admin creates policy in org_alpha
	resp, env = doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/policies", tokens["alpha"], "org_alpha", models.CreateAccessPolicyRequest{
		Name:     "Alpha Admin Policy",
		AuthMode: "authenticated",
		Action:   "require_auth",
	})
	if resp.StatusCode != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 policy create for org admin, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	var createdPol models.AccessPolicy
	_ = json.Unmarshal(env.Data, &createdPol)

	// 4. Tenant isolation: org_beta admin cannot read org_alpha security overview or mutate alpha policy
	for _, endpoint := range []string{
		"/api/v1/security/overview",
		"/api/v1/security/policies",
		"/api/v1/security/ip-rules",
		"/api/v1/security/rate-limits",
		"/api/v1/security/events",
		"/api/v1/security/audit-logs",
		"/api/v1/api-tokens",
	} {
		r, _ := doJSON(t, http.MethodGet, ts.URL+endpoint, tokens["beta"], "org_alpha", nil)
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 cross-tenant GET %s, got %d", endpoint, r.StatusCode)
		}
	}

	// Cross-tenant ID targeting inside org_beta context returns 404 NotFound (never leaks alpha policy)
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/security/policies/"+createdPol.ID, tokens["beta"], "org_beta", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 deleting alpha policy from beta org context, got %d", resp.StatusCode)
	}
}

func TestSecurity_APITokenLifecycleAndScopeEnforcement(t *testing.T) {
	// Register and verify user via Auth endpoints to exercise real JWT + API tokens together
	tsAuth, _, _ := newAuthTestServer(t, 100)
	loginRes, _ := registerVerifyAndLogin(t, tsAuth, "tokens@example.org", "StrongPass123!", "CLI-Test/1.0")
	orgID := loginRes.Organizations[0].ID

	// 1. Mint read-only API token
	resp, env := doJSON(t, http.MethodPost, tsAuth.URL+"/api/v1/api-tokens", loginRes.AccessToken, orgID, models.CreateAPITokenRequest{
		Name:        "Read-Only Tunnel Runner",
		Scopes:      []string{"tunnels:read"},
		ExpiresDays: 30,
	})
	if resp.StatusCode != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 create token, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Errorf("expected Cache-Control: no-store on token creation, got %q", resp.Header.Get("Cache-Control"))
	}

	var minted models.CreateAPITokenResponse
	if err := json.Unmarshal(env.Data, &minted); err != nil {
		t.Fatalf("unmarshal token response: %v", err)
	}
	if !strings.HasPrefix(minted.PlaintextToken, "mql_tok_") || len(minted.PlaintextToken) < 24 {
		t.Fatalf("unexpected plaintextToken format: %q", minted.PlaintextToken)
	}

	// 2. Listing API tokens omits plaintext secret
	listResp, listEnv := doJSON(t, http.MethodGet, tsAuth.URL+"/api/v1/api-tokens", loginRes.AccessToken, orgID, nil)
	if listResp.StatusCode != http.StatusOK || !listEnv.OK {
		t.Fatalf("list api tokens failed: %d", listResp.StatusCode)
	}
	if strings.Contains(string(listEnv.Data), minted.PlaintextToken) {
		t.Fatalf("plaintext token must never be returned on subsequent list calls")
	}

	// 3. Scoped read-only token succeeds on GET /api/v1/tunnels and updates lastUsedAt
	readResp, _ := doJSON(t, http.MethodGet, tsAuth.URL+"/api/v1/tunnels", minted.PlaintextToken, orgID, nil)
	if readResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on tunnels GET with tunnels:read token, got %d", readResp.StatusCode)
	}

	listResp2, listEnv2 := doJSON(t, http.MethodGet, tsAuth.URL+"/api/v1/api-tokens", loginRes.AccessToken, orgID, nil)
	if listResp2.StatusCode != http.StatusOK {
		t.Fatalf("list tokens failed: %d", listResp2.StatusCode)
	}
	var summaries []models.APITokenSummary
	_ = json.Unmarshal(listEnv2.Data, &summaries)
	if len(summaries) != 1 || summaries[0].LastUsedAt == "" || summaries[0].Status != "Active" {
		t.Fatalf("expected updated lastUsedAt & Active status, got %+v", summaries)
	}

	// 4. RequireScope rejects tunnels:read token on POST /api/v1/tunnels (requires tunnels:write)
	writeResp, writeEnv := doJSON(t, http.MethodPost, tsAuth.URL+"/api/v1/tunnels", minted.PlaintextToken, orgID, map[string]any{
		"name":        "scoped-block-test",
		"connectorId": "agt_missing",
		"hostname":    "blocked.example.org",
		"localOrigin": "http://127.0.0.1:8081",
	})
	if writeResp.StatusCode != http.StatusForbidden || writeEnv.Error == nil {
		t.Fatalf("expected 403 insufficient scope for tunnels:read token on tunnel POST, got %d (%+v)", writeResp.StatusCode, writeEnv.Error)
	}

	// 5. Revoke token -> immediate 401 on subsequent Bearer auth
	revResp, revEnv := doJSON(t, http.MethodDelete, tsAuth.URL+"/api/v1/api-tokens/"+minted.Token.ID, loginRes.AccessToken, orgID, nil)
	if revResp.StatusCode != http.StatusOK || !revEnv.OK {
		t.Fatalf("revoke token failed: status=%d err=%+v", revResp.StatusCode, revEnv.Error)
	}
	afterRevResp, _ := doJSON(t, http.MethodGet, tsAuth.URL+"/api/v1/tunnels", minted.PlaintextToken, orgID, nil)
	if afterRevResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after API token revocation, got %d", afterRevResp.StatusCode)
	}
}

func TestSecurity_ActiveSessionsAndImmediateRevocation(t *testing.T) {
	ts, _, _ := newAuthTestServer(t, 100)

	login1, _ := registerVerifyAndLogin(t, ts, "sessions@example.org", "StrongPass123!", "Firefox/130.0")
	login2, _ := loginSecurityUser(t, ts, "sessions@example.org", "StrongPass123!", "Chrome/131.0")
	orgID := login2.Organizations[0].ID

	// 1. Session 2 sees both active sessions, with isCurrent=true on its own session only
	resp, env := doJSON(t, http.MethodGet, ts.URL+"/api/v1/security/sessions", login2.AccessToken, orgID, nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("list sessions failed: status=%d err=%+v", resp.StatusCode, env.Error)
	}
	var sessions []models.ActiveSessionInfo
	if err := json.Unmarshal(env.Data, &sessions); err != nil {
		t.Fatalf("unmarshal sessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(sessions))
	}

	var otherSessionID string
	currentCount := 0
	for _, s := range sessions {
		if s.IsCurrent {
			currentCount++
		} else {
			otherSessionID = s.ID
		}
	}
	if currentCount != 1 || otherSessionID == "" {
		t.Fatalf("expected exactly 1 current session and 1 other session, got %+v", sessions)
	}

	// Verify session1 JWT works prior to revocation
	preCheck, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels", login1.AccessToken, orgID, nil)
	if preCheck.StatusCode != http.StatusOK {
		t.Fatalf("expected session1 JWT to succeed before revocation, got %d", preCheck.StatusCode)
	}

	// 2. Revoke session1 from session2 -> session1 JWT immediately gets 401 Unauthorized
	delResp, delEnv := doJSON(t, http.MethodDelete, ts.URL+"/api/v1/security/sessions/"+otherSessionID, login2.AccessToken, orgID, nil)
	if delResp.StatusCode != http.StatusOK || !delEnv.OK {
		t.Fatalf("revoke session failed: status=%d err=%+v", delResp.StatusCode, delEnv.Error)
	}

	postCheck, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels", login1.AccessToken, orgID, nil)
	if postCheck.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately after session revocation, got %d", postCheck.StatusCode)
	}

	// 3. Login a 3rd session, verify revoke-others signs out all except session2
	login3, _ := loginSecurityUser(t, ts, "sessions@example.org", "StrongPass123!", "Safari/18.0")
	revOthersResp, revOthersEnv := doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/sessions/revoke-others", login2.AccessToken, orgID, map[string]any{})
	if revOthersResp.StatusCode != http.StatusOK || !revOthersEnv.OK {
		t.Fatalf("revoke-others failed: status=%d err=%+v", revOthersResp.StatusCode, revOthersEnv.Error)
	}
	check3, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels", login3.AccessToken, orgID, nil)
	if check3.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for session3 after revoke-others, got %d", check3.StatusCode)
	}
	check2, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels", login2.AccessToken, orgID, nil)
	if check2.StatusCode != http.StatusOK {
		t.Fatalf("expected session2 to remain active after revoke-others, got %d", check2.StatusCode)
	}
}

func TestSecurity_DualStackCIDRValidationAndTrustedProxyIP(t *testing.T) {
	ts, _, _ := newAuthTestServer(t, 100)
	loginRes, _ := registerVerifyAndLogin(t, ts, "cidr@example.org", "StrongPass123!", "Go-Test/1.0")
	orgID := loginRes.Organizations[0].ID

	// 1. IPv6 CIDR normalized cleanly and marked ipVersion=6
	resp, env := doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/ip-rules", loginRes.AccessToken, orgID, models.CreateIPRuleRequest{
		CIDR:        "2001:0db8:0000:0001::5/32",
		Mode:        "Allowlist",
		Description: "IPv6 corporate net",
	})
	if resp.StatusCode != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 for valid IPv6 CIDR, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	var ipRule models.IPRule
	_ = json.Unmarshal(env.Data, &ipRule)
	if ipRule.CIDR != "2001:db8::/32" || ipRule.IPVersion != 6 {
		t.Fatalf("expected canonical 2001:db8::/32 v6, got %+v", ipRule)
	}

	// 2. Malformed CIDR rejected with 422 Validation error
	badResp, badEnv := doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/ip-rules", loginRes.AccessToken, orgID, models.CreateIPRuleRequest{
		CIDR: "999.999.1.1/24",
		Mode: "Blocklist",
	})
	if badResp.StatusCode != http.StatusUnprocessableEntity || badEnv.Error == nil {
		t.Fatalf("expected 422 on malformed CIDR, got status=%d", badResp.StatusCode)
	}

	// 3. Trusted Proxy CIDR verification on ClientIP extraction
	trustedNets, err := models.ParseTrustedProxyCIDRs([]string{"10.10.0.0/24"})
	if err != nil {
		t.Fatalf("parse trusted proxy cidrs: %v", err)
	}

	untrustedReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	untrustedReq.RemoteAddr = "198.51.100.44:51234"
	untrustedReq.Header.Set("X-Forwarded-For", "127.0.0.1")
	if got := middleware.ExtractTrustedClientIP(untrustedReq, trustedNets); got != "198.51.100.44" {
		t.Errorf("untrusted peer spoofed X-Forwarded-For: expected 198.51.100.44, got %q", got)
	}

	proxiedReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	proxiedReq.RemoteAddr = "10.10.0.12:443"
	proxiedReq.Header.Set("X-Forwarded-For", "2001:db8::99, 10.10.0.5")
	if got := middleware.ExtractTrustedClientIP(proxiedReq, trustedNets); got != "2001:db8::99" {
		t.Errorf("trusted proxy hop failed rightmost untrusted extraction: expected 2001:db8::99, got %q", got)
	}
}

func TestSecurity_DeterministicFailClosedPolicyEvaluation(t *testing.T) {
	ts, _, _ := newAuthTestServer(t, 100)
	loginRes, _ := registerVerifyAndLogin(t, ts, "policyeval@example.org", "StrongPass123!", "Go-Test/1.0")
	orgID := loginRes.Organizations[0].ID

	// Create org IP allowlist and blocklist
	_, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/ip-rules", loginRes.AccessToken, orgID, models.CreateIPRuleRequest{
		CIDR:        "192.0.2.0/24",
		Mode:        "Allowlist",
		Description: "Allowed IPv4 net",
	})
	_, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/ip-rules", loginRes.AccessToken, orgID, models.CreateIPRuleRequest{
		CIDR:        "192.0.2.50/32",
		Mode:        "Blocklist",
		Description: "Quarantined host inside allowlist",
	})

	// Create lower-priority restrictive policy (priority 10) vs higher-number permissive policy (priority 50)
	p10 := 10
	p50 := 50
	_, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/policies", loginRes.AccessToken, orgID, models.CreateAccessPolicyRequest{
		Name:              "SSO Policy (IdP Unavailable)",
		TargetHostname:    "sso.example.org",
		AuthMode:          "idp_unavailable",
		Action:            "require_auth",
		AllowedIdentities: []string{"*@example.org"},
		Priority:          &p10,
	})
	_, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/policies", loginRes.AccessToken, orgID, models.CreateAccessPolicyRequest{
		Name:           "Fallback Public Policy",
		TargetHostname: "sso.example.org",
		AuthMode:       "public",
		Action:         "allow",
		Priority:       &p50,
	})

	// 1. Blocklist overrides Allowlist
	rBlock, envBlock := doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/policies/evaluate", loginRes.AccessToken, orgID, models.PolicyEvaluationRequest{
		Hostname: "app.example.org",
		SourceIP: "192.0.2.50",
	})
	if rBlock.StatusCode != http.StatusOK || !envBlock.OK {
		t.Fatalf("evaluate blocklist failed: %d", rBlock.StatusCode)
	}
	var resBlock models.PolicyEvaluationResult
	_ = json.Unmarshal(envBlock.Data, &resBlock)
	if resBlock.Allowed || resBlock.Decision != "deny" || !resBlock.FailClosed {
		t.Fatalf("expected fail-closed blocklist deny, got %+v", resBlock)
	}

	// 2. Unconfigured IdP policy fails closed and NEVER falls back to priority-50 public policy
	rIdP, envIdP := doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/policies/evaluate", loginRes.AccessToken, orgID, models.PolicyEvaluationRequest{
		Hostname:          "sso.example.org",
		SourceIP:          "192.0.2.10",
		AuthenticatedUser: "alice@example.org",
		IsOrgMember:       true,
		AuthProvider:      "oidc",
	})
	if rIdP.StatusCode != http.StatusOK || !envIdP.OK {
		t.Fatalf("evaluate idp failed: %d", rIdP.StatusCode)
	}
	var resIdP models.PolicyEvaluationResult
	_ = json.Unmarshal(envIdP.Data, &resIdP)
	if resIdP.Allowed || !resIdP.FailClosed || resIdP.EnforcementMode != "unavailable" || resIdP.MatchedPolicyName != "SSO Policy (IdP Unavailable)" {
		t.Fatalf("expected fail-closed unavailable decision on OIDC policy, got %+v", resIdP)
	}
}

func TestSecurity_ControlAPIRateLimit429AndImmutableAuditLogs(t *testing.T) {
	store := repositories.NewMemoryStore()
	cfg := config.Config{
		AppEnv:                            "test",
		HTTPAddr:                          ":0",
		AllowedOrigins:                    []string{"http://localhost:3000"},
		ReadTimeout:                       5 * time.Second,
		WriteTimeout:                      5 * time.Second,
		IdleTimeout:                       15 * time.Second,
		MaxBodyBytes:                      1 << 20,
		AuthJWTSecret:                     "test_jwt_secret_at_least_32_characters_long_012345",
		AuthAccessTTL:                     15 * time.Minute,
		AuthRefreshTTL:                    14 * 24 * time.Hour,
		AuthEmailVerifyTTL:                1 * time.Hour,
		AuthPasswordResetTTL:              30 * time.Minute,
		AuthCookieName:                    "mql_refresh_token",
		AuthCookieSameSite:                "lax",
		AuthRequireEmailVerification:      true,
		AuthRateLimitPerMin:               100,
		SecurityControlAPIRateLimitPerMin: 200,
		TrustedProxyCIDRs:                 []string{"127.0.0.1/32"},
	}
	srv := server.New(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts := httptest.NewServer(srv.Handler)
	t.Cleanup(func() {
		srv.Hub.Close()
		ts.Close()
	})

	loginRes, _ := registerVerifyAndLogin(t, ts, "ratelimit@example.org", "StrongPass123!", "Go-Test/1.0")
	orgID := loginRes.Organizations[0].ID

	// Create strict org per_ip rate limit rule: 2 requests per 60s window on /api/v1/tunnels
	win := 60
	burst := 1
	resp, env := doJSON(t, http.MethodPost, ts.URL+"/api/v1/security/rate-limits", loginRes.AccessToken, orgID, models.CreateRateLimitRuleRequest{
		Name:              "Strict Tunnel Read Throttle",
		Scope:             "per_ip",
		PathPattern:       "/api/v1/tunnels*",
		RequestsPerMinute: 2,
		WindowSec:         &win,
		Burst:             &burst,
		Action:            "block_429",
	})
	if resp.StatusCode != http.StatusCreated || !env.OK {
		t.Fatalf("create rate limit rule failed: status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// First 2 requests succeed
	for i := 0; i < 2; i++ {
		r, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels", loginRes.AccessToken, orgID, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("request %d expected 200 before limit, got %d", i+1, r.StatusCode)
		}
	}

	// 3rd request hits 429 Too Many Requests with Retry-After header
	r429, env429 := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels", loginRes.AccessToken, orgID, nil)
	if r429.StatusCode != http.StatusTooManyRequests || env429.Error == nil || env429.Error.Code != "RATE_LIMIT_EXCEEDED" {
		t.Fatalf("expected 429 RATE_LIMIT_EXCEEDED, got status=%d err=%+v", r429.StatusCode, env429.Error)
	}
	if r429.Header.Get("Retry-After") == "" {
		t.Errorf("expected Retry-After header on 429 response")
	}

	// Security event & audit log were recorded automatically
	secEvents, _, _ := store.ListSecurityEvents(context.Background(), orgID, models.SecurityEventFilter{Category: "rate_limit"})
	if len(secEvents) == 0 {
		t.Fatalf("expected security event for triggered rate limit")
	}

	// Audit logs have no mutable PATCH/DELETE routes and PostgreSQL migration enforces immutability trigger
	patchResp, _ := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/security/audit-logs", loginRes.AccessToken, orgID, map[string]any{"action": "tamper"})
	if patchResp.StatusCode != http.StatusNotFound && patchResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 404/405 for PATCH /api/v1/security/audit-logs, got %d", patchResp.StatusCode)
	}
	delResp, _ := doJSON(t, http.MethodDelete, ts.URL+"/api/v1/security/audit-logs", loginRes.AccessToken, orgID, nil)
	if delResp.StatusCode != http.StatusNotFound && delResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 404/405 for DELETE /api/v1/security/audit-logs, got %d", delResp.StatusCode)
	}

	migSQL, err := os.ReadFile("../migrations/007_security_access_policies.up.sql")
	if err != nil {
		t.Fatalf("read migration 007: %v", err)
	}
	if !strings.Contains(string(migSQL), "trg_audit_events_immutable") {
		t.Fatalf("expected immutable audit trigger trg_audit_events_immutable in migration 007")
	}
}
