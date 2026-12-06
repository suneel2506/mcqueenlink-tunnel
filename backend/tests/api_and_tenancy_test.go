package tests

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/server"
)

type apiEnvelope struct {
	OK         bool            `json:"ok"`
	Data       json.RawMessage `json:"data"`
	Pagination *struct {
		Page       int `json:"page"`
		PageSize   int `json:"pageSize"`
		Total      int `json:"total"`
		TotalPages int `json:"totalPages"`
	} `json:"pagination"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Field   string `json:"field"`
	} `json:"error"`
}

func newTestServer(t *testing.T) (*httptest.Server, *server.Server, *repositories.MemoryStore, map[string]string) {
	t.Helper()
	store := repositories.NewMemoryStore()

	// Seed two isolated organizations
	store.Orgs["org_alpha"] = models.Organization{ID: "org_alpha", Name: "Alpha Homelab", Slug: "alpha-homelab", Plan: "Self-Hosted Community", Region: "Debian Local", Status: "Active", CreatedAt: "2026-01-10", MemberCount: 2}
	store.Orgs["org_beta"] = models.Organization{ID: "org_beta", Name: "Beta Studio", Slug: "beta-studio", Plan: "Team Operations", Region: "Debian Secondary", Status: "Active", CreatedAt: "2026-02-10", MemberCount: 1}

	store.AddMembership("usr_alpha", "org_alpha", "Organization Admin")
	store.AddMembership("usr_viewer", "org_alpha", "Viewer")
	store.AddMembership("usr_beta", "org_beta", "Organization Admin")

	store.Connectors["agt_alpha"] = models.Connector{
		ID: "agt_alpha", OrganizationID: "org_alpha", Name: "debian-alpha-01",
		Platform: "Debian Linux (amd64)", Version: "0.2.0", Transport: "QUIC / TLS 1.3",
		Status: "Online", IPAddress: "192.168.1.20", PublicKeyID: "ed25519:aaaa",
	}
	store.Connectors["agt_beta"] = models.Connector{
		ID: "agt_beta", OrganizationID: "org_beta", Name: "debian-beta-01",
		Platform: "Debian Linux (arm64)", Version: "0.2.0", Transport: "QUIC / TLS 1.3",
		Status: "Online", IPAddress: "10.0.0.15", PublicKeyID: "ed25519:bbbb",
	}

	store.Domains["dom_alpha"] = models.Domain{
		ID: "dom_alpha", OrganizationID: "org_alpha", DomainName: "alpha.example.com",
		Status: "Verified (Demo)", VerificationToken: "mcqueenlink-verify=aaa", CertificateStatus: "Pending DNS",
	}
	store.Domains["dom_beta"] = models.Domain{
		ID: "dom_beta", OrganizationID: "org_beta", DomainName: "beta.example.com",
		Status: "Pending Verification", VerificationToken: "mcqueenlink-verify=bbb", CertificateStatus: "Pending DNS",
	}

	store.Tunnels["tnl_alpha_1"] = models.Tunnel{
		ID: "tnl_alpha_1", OrganizationID: "org_alpha", Name: "alpha-grafana",
		ConnectorID: "agt_alpha", ConnectorName: "debian-alpha-01",
		Hostname: "grafana.alpha.example.com", LocalOrigin: "http://127.0.0.1:3001",
		Protocol: "HTTP/HTTPS", Status: "Connected", Enabled: true,
		Requests24h: 1200, BandwidthGb: 3.4, ErrorRate: 0.5, LatencyMs: 14,
		CreatedAt: "2026-06-01T10:00:00Z",
	}
	store.Tunnels["tnl_beta_1"] = models.Tunnel{
		ID: "tnl_beta_1", OrganizationID: "org_beta", Name: "beta-secret-api",
		ConnectorID: "agt_beta", ConnectorName: "debian-beta-01",
		Hostname: "api.beta.example.com", LocalOrigin: "http://127.0.0.1:9000",
		Protocol: "HTTP/HTTPS", Status: "Connected", Enabled: true,
		Requests24h: 500, BandwidthGb: 1.2, ErrorRate: 0.1, LatencyMs: 18,
		CreatedAt: "2026-06-01T11:00:00Z",
	}

	store.Logs = append(store.Logs,
		models.LogEntry{ID: "log_a1", OrganizationID: "org_alpha", TunnelID: "tnl_alpha_1", Timestamp: "2026-06-01T10:01:00Z", Level: "INFO", Component: "control-api", CorrelationID: "req_a1", Message: "alpha ready"},
		models.LogEntry{ID: "log_b1", OrganizationID: "org_beta", TunnelID: "tnl_beta_1", Timestamp: "2026-06-01T11:01:00Z", Level: "WARN", Component: "auth", CorrelationID: "req_b1", Message: "beta secret log"},
	)

	tokens := map[string]string{
		"dev":    "mql_dev_test_token_1234567890",
		"alpha":  "mql_live_alpha_secret_token_001",
		"beta":   "mql_live_beta_secret_token_002",
		"viewer": "mql_live_viewer_secret_token_003",
	}

	store.APITokens[middleware.HashToken(tokens["alpha"])] = models.APITokenRecord{
		ID: "tok_a", UserID: "usr_alpha", UserEmail: "alpha@example.local", UserRole: "Organization Admin",
		OrganizationID: "org_alpha", Scopes: []string{"tunnels:write", "tunnels:read"},
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}
	store.APITokens[middleware.HashToken(tokens["beta"])] = models.APITokenRecord{
		ID: "tok_b", UserID: "usr_beta", UserEmail: "beta@example.local", UserRole: "Organization Admin",
		OrganizationID: "org_beta", Scopes: []string{"tunnels:write", "tunnels:read"},
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}
	store.APITokens[middleware.HashToken(tokens["viewer"])] = models.APITokenRecord{
		ID: "tok_v", UserID: "usr_viewer", UserEmail: "viewer@example.local", UserRole: "Viewer",
		OrganizationID: "org_alpha", Scopes: []string{"tunnels:read"},
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}

	cfg := config.Config{
		AppEnv:         "test",
		HTTPAddr:       ":0",
		AllowedOrigins: []string{"http://localhost:3000"},
		ReadTimeout:    5 * time.Second,
		WriteTimeout:   5 * time.Second,
		IdleTimeout:    15 * time.Second,
		MaxBodyBytes:   1 << 20,
		DevAuthEnabled: true,
		DevAuthToken:   tokens["dev"],
		DevUserID:      "usr_alpha",
		DevUserEmail:   "alpha@example.local",
		DevUserRole:    "Organization Admin",
		DevOrgID:       "org_alpha",
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := server.New(cfg, store, logger)
	ts := httptest.NewServer(srv.Handler)
	t.Cleanup(func() {
		srv.Hub.Close()
		ts.Close()
	})
	return ts, srv, store, tokens
}

func doJSON(t *testing.T, method, url, token, orgID string, body any) (*http.Response, apiEnvelope) {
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
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if orgID != "" {
		req.Header.Set("X-Organization-ID", orgID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()

	var env apiEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatalf("decode response for %s %s (status %d): %v", method, url, resp.StatusCode, err)
	}
	return resp, env
}

func TestRESTEndpoints_AuthAndCRUD(t *testing.T) {
	ts, _, _, tokens := newTestServer(t)

	// 1. Public health check works without auth
	resp, env := doJSON(t, http.MethodGet, ts.URL+"/api/v1/health", "", "", nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 healthy, got status=%d ok=%v", resp.StatusCode, env.OK)
	}

	// 2. Every protected endpoint must reject unauthenticated requests with 401
	protectedPaths := []string{
		"/api/v1/organizations",
		"/api/v1/tunnels",
		"/api/v1/tunnels/tnl_alpha_1",
		"/api/v1/connectors",
		"/api/v1/domains",
		"/api/v1/analytics/overview",
		"/api/v1/logs",
	}
	for _, path := range protectedPaths {
		r, e := doJSON(t, http.MethodGet, ts.URL+path, "", "org_alpha", nil)
		if r.StatusCode != http.StatusUnauthorized || e.OK {
			t.Errorf("expected 401 on unauthenticated GET %s, got %d", path, r.StatusCode)
		}
	}

	// 3. Organizations endpoint returns only caller's memberships
	resp, env = doJSON(t, http.MethodGet, ts.URL+"/api/v1/organizations", tokens["dev"], "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /organizations failed: %d", resp.StatusCode)
	}
	var orgs []models.Organization
	_ = json.Unmarshal(env.Data, &orgs)
	if len(orgs) != 1 || orgs[0].ID != "org_alpha" {
		t.Fatalf("expected only org_alpha for usr_alpha, got %+v", orgs)
	}

	// 4. Create tunnel -> 201 Created
	enabled := true
	resp, env = doJSON(t, http.MethodPost, ts.URL+"/api/v1/tunnels", tokens["alpha"], "org_alpha", models.CreateTunnelRequest{
		Name:        "alpha-prometheus",
		ConnectorID: "agt_alpha",
		Hostname:    "prom.alpha.example.com",
		LocalOrigin: "http://127.0.0.1:9090",
		Protocol:    "HTTP/HTTPS",
		Enabled:     &enabled,
	})
	if resp.StatusCode != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 Created, got %d err=%+v", resp.StatusCode, env.Error)
	}
	var created models.Tunnel
	_ = json.Unmarshal(env.Data, &created)
	if created.ID == "" || created.OrganizationID != "org_alpha" {
		t.Fatalf("unexpected created tunnel: %+v", created)
	}

	// 5. Validation error on bad origin -> 422
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/tunnels", tokens["alpha"], "org_alpha", models.CreateTunnelRequest{
		Name:        "bad-origin-tunnel",
		Hostname:    "bad.alpha.example.com",
		LocalOrigin: "not-a-url",
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("expected 422 for invalid localOrigin, got %d", resp.StatusCode)
	}

	// 6. Get, Patch, Delete tunnel
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels/"+created.ID, tokens["alpha"], "org_alpha", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET tunnel by id failed: %d", resp.StatusCode)
	}

	disabled := false
	resp, env = doJSON(t, http.MethodPatch, ts.URL+"/api/v1/tunnels/"+created.ID, tokens["alpha"], "org_alpha", models.UpdateTunnelRequest{
		Enabled: &disabled,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH tunnel failed: %d", resp.StatusCode)
	}
	var patched models.Tunnel
	_ = json.Unmarshal(env.Data, &patched)
	if patched.Enabled || patched.Status != "Disabled" {
		t.Errorf("expected patched tunnel disabled, got enabled=%v status=%s", patched.Enabled, patched.Status)
	}

	// 7. Connectors, Domains, Overview Analytics, Logs
	for _, endpoint := range []string{"/api/v1/connectors", "/api/v1/domains", "/api/v1/analytics/overview", "/api/v1/logs"} {
		r, e := doJSON(t, http.MethodGet, ts.URL+endpoint, tokens["alpha"], "org_alpha", nil)
		if r.StatusCode != http.StatusOK || !e.OK {
			t.Errorf("GET %s failed: status=%d err=%+v", endpoint, r.StatusCode, e.Error)
		}
	}

	// 8. Delete created tunnel
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/tunnels/"+created.ID, tokens["alpha"], "org_alpha", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE tunnel failed: %d", resp.StatusCode)
	}
}

func TestTenantIsolationAndRBAC(t *testing.T) {
	ts, _, _, tokens := newTestServer(t)

	// 1. Alpha dev-token user requesting Org Beta via X-Organization-ID must get 403
	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels", tokens["dev"], "org_beta", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 when usr_alpha requests org_beta, got %d", resp.StatusCode)
	}

	// 2. Alpha API token requesting Org Beta via X-Organization-ID must get 403
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/connectors", tokens["alpha"], "org_beta", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 when org_alpha API token requests org_beta, got %d", resp.StatusCode)
	}

	// 3. Alpha attempting to read/patch/delete Beta's tunnel ID under Alpha org must get 404 (invisible across tenants)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/tunnels/tnl_beta_1", tokens["alpha"], "org_alpha", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 when reading another tenant's tunnel ID, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/tunnels/tnl_beta_1", tokens["alpha"], "org_alpha", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 when deleting another tenant's tunnel ID, got %d", resp.StatusCode)
	}

	// 4. Listing logs for Alpha must NEVER include Beta's logs
	resp, env := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs", tokens["alpha"], "org_alpha", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /logs failed: %d", resp.StatusCode)
	}
	var logs []models.LogEntry
	_ = json.Unmarshal(env.Data, &logs)
	for _, entry := range logs {
		if entry.OrganizationID != "org_alpha" {
			t.Fatalf("tenant leak detected in logs: found entry for %s", entry.OrganizationID)
		}
	}

	// 5. Viewer role cannot mutate tunnels
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/tunnels", tokens["viewer"], "org_alpha", models.CreateTunnelRequest{
		Name:        "viewer-blocked",
		Hostname:    "blocked.alpha.example.com",
		LocalOrigin: "http://127.0.0.1:8000",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 for Viewer creating tunnel, got %d", resp.StatusCode)
	}
}
