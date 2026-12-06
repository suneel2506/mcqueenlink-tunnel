package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/server"
)

func newAuthTestServer(t *testing.T, rateLimitPerMin int) (*httptest.Server, *server.Server, *repositories.MemoryStore) {
	t.Helper()
	store := repositories.NewMemoryStore()
	if rateLimitPerMin <= 0 {
		rateLimitPerMin = 100
	}
	cfg := config.Config{
		AppEnv:                       "test",
		HTTPAddr:                     ":0",
		AllowedOrigins:               []string{"http://localhost:3000"},
		ReadTimeout:                  5 * time.Second,
		WriteTimeout:                 5 * time.Second,
		IdleTimeout:                  15 * time.Second,
		MaxBodyBytes:                 1 << 20,
		AuthJWTSecret:                "test_jwt_secret_at_least_32_characters_long_012345",
		AuthAccessTTL:                15 * time.Minute,
		AuthRefreshTTL:               14 * 24 * time.Hour,
		AuthEmailVerifyTTL:           1 * time.Hour,
		AuthPasswordResetTTL:         30 * time.Minute,
		AuthCookieName:               "mql_refresh_token",
		AuthCookieSecure:             false,
		AuthCookieSameSite:           "lax",
		AuthRequireEmailVerification: true,
		AuthRateLimitPerMin:          rateLimitPerMin,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := server.New(cfg, store, logger)
	ts := httptest.NewServer(srv.Handler)
	t.Cleanup(func() {
		srv.Hub.Close()
		ts.Close()
	})
	return ts, srv, store
}

func doAuthRequest(t *testing.T, method, url string, body any, headers map[string]string, cookies []*http.Cookie) (*http.Response, apiEnvelope) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()

	var env apiEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatalf("decode response %s %s (status %d): %v", method, url, resp.StatusCode, err)
	}
	return resp, env
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestAuthRegistrationValidationAndDuplicateEmail(t *testing.T) {
	ts, _, store := newAuthTestServer(t, 100)

	// 1. Invalid email rejected -> 422
	resp, env := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", models.RegisterRequest{
		FullName:        "Alex Mercer",
		Email:           "not-an-email",
		Password:        "StrongPass123!",
		ConfirmPassword: "StrongPass123!",
		AcceptTerms:     true,
	}, nil, nil)
	if resp.StatusCode != http.StatusUnprocessableEntity || env.Error == nil || env.Error.Field != "email" {
		t.Fatalf("expected 422 invalid email, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// 2. Weak password rejected -> 422
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", models.RegisterRequest{
		FullName:        "Alex Mercer",
		Email:           "alex@example.com",
		Password:        "short",
		ConfirmPassword: "short",
		AcceptTerms:     true,
	}, nil, nil)
	if resp.StatusCode != http.StatusUnprocessableEntity || env.Error == nil || env.Error.Field != "password" {
		t.Fatalf("expected 422 weak password, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// 3. Successful registration creates free workspace + Organization Admin role (never Super Admin, even if client injects fields)
	rawBody := map[string]any{
		"fullName":        "Alex Mercer",
		"email":           "Alex.Mercer@Example.com",
		"password":        "StrongPass123!",
		"confirmPassword": "StrongPass123!",
		"workspaceName":   "Alex Homelab",
		"acceptTerms":     true,
		"role":            "Super Admin",
		"organizationId":  "org_injected",
	}
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", rawBody, nil, nil)
	if resp.StatusCode != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 Created, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	var reg models.RegisterResponse
	if err := json.Unmarshal(env.Data, &reg); err != nil {
		t.Fatalf("unmarshal register response: %v", err)
	}
	if reg.User.Email != "alex.mercer@example.com" {
		t.Errorf("expected normalized lowercase email, got %q", reg.User.Email)
	}
	if reg.User.Role != "Organization Admin" {
		t.Errorf("expected server-assigned Organization Admin role, got %q", reg.User.Role)
	}
	if reg.Organization.ID == "org_injected" || reg.Organization.Plan != "Free Public Platform" {
		t.Errorf("unexpected organization created: %+v", reg.Organization)
	}
	if reg.DevVerificationToken == "" {
		t.Fatalf("expected devVerificationToken in test environment")
	}

	// Verify password stored as Argon2id hash, never plaintext
	storedUser, err := store.FindUserByEmail(context.Background(), "alex.mercer@example.com")
	if err != nil {
		t.Fatalf("stored user missing: %v", err)
	}
	if !strings.HasPrefix(storedUser.PasswordHash, "$argon2id$") {
		t.Fatalf("expected Argon2id PHC hash, got %q", storedUser.PasswordHash)
	}

	// 4. Duplicate email (case-insensitive) -> 409 Conflict
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", models.RegisterRequest{
		FullName:        "Another Alex",
		Email:           "ALEX.MERCER@example.com",
		Password:        "StrongPass123!",
		ConfirmPassword: "StrongPass123!",
		AcceptTerms:     true,
	}, nil, nil)
	if resp.StatusCode != http.StatusConflict || env.Error == nil || env.Error.Code != "CONFLICT" {
		t.Fatalf("expected 409 Conflict on duplicate email, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
}

func TestAuthEmailVerificationLoginRefreshRotationAndLogout(t *testing.T) {
	ts, srv, _ := newAuthTestServer(t, 100)
	now := time.Now().UTC()
	srv.AuthService.SetClock(func() time.Time { return now })

	// Register account
	resp, env := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", models.RegisterRequest{
		FullName:        "Priya Nair",
		Email:           "priya@example.org",
		Password:        "SecureTunnel99!",
		ConfirmPassword: "SecureTunnel99!",
		AcceptTerms:     true,
	}, nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register failed: %d", resp.StatusCode)
	}
	var reg models.RegisterResponse
	_ = json.Unmarshal(env.Data, &reg)

	// 1. Login before email verification must fail with 403 EMAIL_NOT_VERIFIED
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "priya@example.org",
		Password: "SecureTunnel99!",
	}, nil, nil)
	if resp.StatusCode != http.StatusForbidden || env.Error == nil || env.Error.Code != "EMAIL_NOT_VERIFIED" {
		t.Fatalf("expected 403 EMAIL_NOT_VERIFIED for unverified account, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// 2. Verify email succeeds once
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", models.VerifyEmailRequest{
		Token: reg.DevVerificationToken,
	}, nil, nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 verify-email, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// 3. Reusing the same email verification token fails -> 400 TOKEN_ALREADY_USED
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", models.VerifyEmailRequest{
		Token: reg.DevVerificationToken,
	}, nil, nil)
	if resp.StatusCode != http.StatusBadRequest || env.Error == nil || env.Error.Code != "TOKEN_ALREADY_USED" {
		t.Fatalf("expected 400 TOKEN_ALREADY_USED on second verification, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// 4. Invalid password fails -> 401
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "priya@example.org",
		Password: "WrongPassword99!",
	}, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", resp.StatusCode)
	}

	// 5. Valid login succeeds -> 200 + HttpOnly refresh cookie + access token
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "priya@example.org",
		Password: "SecureTunnel99!",
	}, nil, nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 login, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	refreshCookie1 := findCookie(resp.Cookies(), "mql_refresh_token")
	if refreshCookie1 == nil || refreshCookie1.Value == "" || !refreshCookie1.HttpOnly {
		t.Fatalf("expected HttpOnly mql_refresh_token cookie, got %+v", refreshCookie1)
	}
	var session models.AuthSessionResponse
	_ = json.Unmarshal(env.Data, &session)
	if session.AccessToken == "" || len(session.Organizations) != 1 {
		t.Fatalf("expected access token and personal workspace, got %+v", session)
	}

	// 6. GET /api/v1/auth/me works with JWT access token
	resp, env = doAuthRequest(t, http.MethodGet, ts.URL+"/api/v1/auth/me", nil, map[string]string{
		"Authorization": "Bearer " + session.AccessToken,
	}, nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 /auth/me, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// 7. CSRF protection rejects refresh from disallowed Origin
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil, map[string]string{
		"Origin": "https://evil.example.net",
	}, []*http.Cookie{refreshCookie1})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF rejection for evil Origin, got %d", resp.StatusCode)
	}

	// 8. Refresh rotates refresh cookie cleanly
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil, map[string]string{
		"Origin": "http://localhost:3000",
	}, []*http.Cookie{refreshCookie1})
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 refresh rotation, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	refreshCookie2 := findCookie(resp.Cookies(), "mql_refresh_token")
	if refreshCookie2 == nil || refreshCookie2.Value == "" || refreshCookie2.Value == refreshCookie1.Value {
		t.Fatalf("expected rotated refresh cookie value")
	}

	// 9. Replaying old rotated refreshCookie1 triggers family revocation -> 401
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil, map[string]string{
		"Origin": "http://localhost:3000",
	}, []*http.Cookie{refreshCookie1})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed rotated refresh token, got %d", resp.StatusCode)
	}

	// 10. Because the family was revoked on replay, refreshCookie2 is now ALSO rejected -> 401
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil, map[string]string{
		"Origin": "http://localhost:3000",
	}, []*http.Cookie{refreshCookie2})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after refresh family revocation, got %d", resp.StatusCode)
	}

	// 11. Login again and verify logout revokes refresh session
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "priya@example.org",
		Password: "SecureTunnel99!",
	}, nil, nil)
	refreshCookie3 := findCookie(resp.Cookies(), "mql_refresh_token")

	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/logout", nil, map[string]string{
		"X-Requested-With": "XMLHttpRequest",
	}, []*http.Cookie{refreshCookie3})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 logout, got %d", resp.StatusCode)
	}

	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil, map[string]string{
		"X-Requested-With": "XMLHttpRequest",
	}, []*http.Cookie{refreshCookie3})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on refresh after logout revocation, got %d", resp.StatusCode)
	}
}

func TestAuthTokenExpirationAndPasswordResetFlow(t *testing.T) {
	ts, srv, _ := newAuthTestServer(t, 100)
	current := time.Now().UTC()
	srv.AuthService.SetClock(func() time.Time { return current })

	// Register user A and test expired email verification token
	resp, env := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", models.RegisterRequest{
		FullName:        "Expired Token User",
		Email:           "expired@example.org",
		Password:        "InitialPass123!",
		ConfirmPassword: "InitialPass123!",
		AcceptTerms:     true,
	}, nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register failed: %d", resp.StatusCode)
	}
	var regExpired models.RegisterResponse
	_ = json.Unmarshal(env.Data, &regExpired)

	// Advance clock beyond 1h verification TTL
	current = current.Add(2 * time.Hour)
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", models.VerifyEmailRequest{
		Token: regExpired.DevVerificationToken,
	}, nil, nil)
	if resp.StatusCode != http.StatusBadRequest || env.Error == nil || env.Error.Code != "TOKEN_EXPIRED" {
		t.Fatalf("expected 400 TOKEN_EXPIRED for expired verification token, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// Register user B, verify email, log in, request password reset, complete reset, and confirm old refresh revoked
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/register", models.RegisterRequest{
		FullName:        "Reset Flow User",
		Email:           "resetuser@example.org",
		Password:        "OldPassword123!",
		ConfirmPassword: "OldPassword123!",
		AcceptTerms:     true,
	}, nil, nil)
	var regB models.RegisterResponse
	_ = json.Unmarshal(env.Data, &regB)
	_, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", models.VerifyEmailRequest{
		Token: regB.DevVerificationToken,
	}, nil, nil)

	loginResp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "resetuser@example.org",
		Password: "OldPassword123!",
	}, nil, nil)
	preResetCookie := findCookie(loginResp.Cookies(), "mql_refresh_token")

	// Forgot password returns 200 for unknown email too (anti-enumeration)
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", models.ForgotPasswordRequest{
		Email: "does-not-exist@example.org",
	}, nil, nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected non-enumerating 200 on unknown forgot-password email, got %d", resp.StatusCode)
	}

	// Request reset for resetuser@example.org
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", models.ForgotPasswordRequest{
		Email: "resetuser@example.org",
	}, nil, nil)
	var forgot models.ForgotPasswordResponse
	_ = json.Unmarshal(env.Data, &forgot)
	if forgot.DevResetToken == "" {
		t.Fatalf("expected devResetToken in test env")
	}

	// Complete password reset
	resp, env = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", models.ResetPasswordRequest{
		Token:           forgot.DevResetToken,
		Password:        "NewStrongPass456!",
		ConfirmPassword: "NewStrongPass456!",
	}, nil, nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 reset-password, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// Pre-reset refresh cookie must be revoked
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil, map[string]string{
		"X-Requested-With": "XMLHttpRequest",
	}, []*http.Cookie{preResetCookie})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on pre-reset refresh cookie, got %d", resp.StatusCode)
	}

	// Old password fails, new password succeeds
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "resetuser@example.org",
		Password: "OldPassword123!",
	}, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with old password after reset, got %d", resp.StatusCode)
	}
	resp, _ = doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "resetuser@example.org",
		Password: "NewStrongPass456!",
	}, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login with new password after reset, got %d", resp.StatusCode)
	}
}

func TestAuthRateLimitAndMultiTenantIsolation(t *testing.T) {
	// Low rate limit of 3 requests/min for rate-limit check
	ts, _, store := newAuthTestServer(t, 3)

	// Hit login 3 times -> 401, 4th time -> 429 RATE_LIMITED
	for i := 0; i < 3; i++ {
		resp, _ := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
			Email:    "nobody@example.com",
			Password: "WrongPassword123!",
		}, nil, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, resp.StatusCode)
		}
	}
	resp, env := doAuthRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/login", models.LoginRequest{
		Email:    "nobody@example.com",
		Password: "WrongPassword123!",
	}, nil, nil)
	if resp.StatusCode != http.StatusTooManyRequests || env.Error == nil || env.Error.Code != "RATE_LIMITED" {
		t.Fatalf("expected 429 RATE_LIMITED on 4th attempt, got status=%d err=%+v", resp.StatusCode, env.Error)
	}

	// Separate high-limit server for two-tenant JWT isolation & role authorization
	tsIso, _, storeIso := newAuthTestServer(t, 100)
	_ = store

	registerAndLogin := func(name, email string) (string, string) {
		_, regEnv := doAuthRequest(t, http.MethodPost, tsIso.URL+"/api/v1/auth/register", models.RegisterRequest{
			FullName:        name,
			Email:           email,
			Password:        "TenantPass123!",
			ConfirmPassword: "TenantPass123!",
			AcceptTerms:     true,
		}, nil, nil)
		var reg models.RegisterResponse
		_ = json.Unmarshal(regEnv.Data, &reg)
		_, _ = doAuthRequest(t, http.MethodPost, tsIso.URL+"/api/v1/auth/verify-email", models.VerifyEmailRequest{
			Token: reg.DevVerificationToken,
		}, nil, nil)
		_, loginEnv := doAuthRequest(t, http.MethodPost, tsIso.URL+"/api/v1/auth/login", models.LoginRequest{
			Email:    email,
			Password: "TenantPass123!",
		}, nil, nil)
		var sess models.AuthSessionResponse
		_ = json.Unmarshal(loginEnv.Data, &sess)
		return sess.AccessToken, reg.Organization.ID
	}

	tokenA, orgA := registerAndLogin("Tenant One", "one@example.org")
	tokenB, orgB := registerAndLogin("Tenant Two", "two@example.org")

	// Tenant A creates a tunnel in Org A -> 201
	enabled := true
	resp, env = doAuthRequest(t, http.MethodPost, tsIso.URL+"/api/v1/tunnels", models.CreateTunnelRequest{
		Name:        "tenant-a-app",
		Hostname:    "app.tenant-a.example.org",
		LocalOrigin: "http://127.0.0.1:4000",
		Protocol:    "HTTP/HTTPS",
		Enabled:     &enabled,
	}, map[string]string{
		"Authorization":     "Bearer " + tokenA,
		"X-Organization-ID": orgA,
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating tunnel in own org, got %d err=%+v", resp.StatusCode, env.Error)
	}

	// Tenant B attempting to access Org A via X-Organization-ID -> 403 Forbidden
	resp, _ = doAuthRequest(t, http.MethodGet, tsIso.URL+"/api/v1/tunnels", nil, map[string]string{
		"Authorization":     "Bearer " + tokenB,
		"X-Organization-ID": orgA,
	}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant access denial, got %d", resp.StatusCode)
	}

	// Downgrade Tenant B's role in Org B to Viewer -> creating tunnel must be rejected with 403
	userB, _ := storeIso.FindUserByEmail(context.Background(), "two@example.org")
	storeIso.AddMembership(userB.ID, orgB, "Viewer")

	resp, _ = doAuthRequest(t, http.MethodPost, tsIso.URL+"/api/v1/tunnels", models.CreateTunnelRequest{
		Name:        "viewer-attempt",
		Hostname:    "blocked.tenant-b.example.org",
		LocalOrigin: "http://127.0.0.1:5000",
		Protocol:    "HTTP/HTTPS",
		Enabled:     &enabled,
	}, map[string]string{
		"Authorization":     "Bearer " + tokenB,
		"X-Organization-ID": orgB,
	}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Viewer creating tunnel, got %d", resp.StatusCode)
	}
}
