package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func TestPhase5ConnectorEnrollmentAndHonestHeartbeatFlow(t *testing.T) {
	ts, _, _, tokens := newTestServer(t)
	defer ts.Close()

	// 1. Create enrollment for a Linux connector -> starts as Pending, never Online
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/enrollments", tokens["alpha"], "org_alpha", map[string]any{
		"name":        "debian-edge-01",
		"description": "Primary Debian 12 homelab connector",
		"os":          "Linux",
		"platform":    "Linux amd64",
	})
	if code != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 on connector enrollment creation, got %d (%+v)", code, env.Error)
	}
	var enrollRes models.ConnectorEnrollmentResponse
	if err := json.Unmarshal(env.Data, &enrollRes); err != nil {
		t.Fatalf("unmarshal ConnectorEnrollmentResponse: %v", err)
	}
	if enrollRes.Connector.Status != "Pending" {
		t.Fatalf("expected newly registered connector status='Pending', got %q", enrollRes.Connector.Status)
	}
	if enrollRes.EnrollmentToken == "" {
		t.Fatalf("expected one-time enrollmentToken in response")
	}

	// 2. GET /api/v1/connectors/{id} must never leak plaintext enrollmentToken or agentToken
	code, env = doJSONRequest(t, ts, http.MethodGet, "/api/v1/connectors/"+enrollRes.Connector.ID, tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on GET connector, got %d", code)
	}
	var rawMap map[string]any
	_ = json.Unmarshal(env.Data, &rawMap)
	if _, hasPlain := rawMap["enrollmentToken"]; hasPlain {
		t.Fatalf("GET connector must never leak enrollmentToken")
	}
	if _, hasAgentPlain := rawMap["agentToken"]; hasAgentPlain {
		t.Fatalf("GET connector must never leak agentToken")
	}
	if _, hasHash := rawMap["agentTokenHash"]; hasHash {
		t.Fatalf("GET connector must never leak agentTokenHash")
	}

	// 3. POST /api/v1/agent/enroll redeems the single-use enrollment token and returns one-time agentToken
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": enrollRes.EnrollmentToken,
		"os":              "Linux",
		"platform":        "Linux amd64",
		"version":         "0.5.0-mcqueen-agent",
		"hostname":        "debian-edge-01.local",
		"publicKeyId":     "ed25519:de01",
	})
	if code != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 on agent enroll, got %d (%+v)", code, env.Error)
	}
	var agentEnroll models.AgentEnrollResponse
	if err := json.Unmarshal(env.Data, &agentEnroll); err != nil {
		t.Fatalf("unmarshal AgentEnrollResponse: %v", err)
	}
	if agentEnroll.AgentToken == "" {
		t.Fatalf("expected one-time agentToken after enrollment")
	}
	if agentEnroll.Connector.Status != "Pending" {
		t.Fatalf("connector must remain Pending until first verified heartbeat, got %q", agentEnroll.Connector.Status)
	}

	// 4. POST /api/v1/agent/heartbeat with valid agentToken transitions connector to Online
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/heartbeat", agentEnroll.AgentToken, "", map[string]any{
		"connectorId": enrollRes.Connector.ID,
		"version":     "0.5.0-mcqueen-agent",
		"hostname":    "debian-edge-01.local",
	})
	if code != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 on valid agent heartbeat, got %d (%+v)", code, env.Error)
	}
	var hbRes models.AgentHeartbeatResponse
	_ = json.Unmarshal(env.Data, &hbRes)
	if hbRes.Status != "Online" || hbRes.Connector.Status != "Online" {
		t.Fatalf("expected connector status='Online' after verified heartbeat, got %q", hbRes.Status)
	}
	if hbRes.Connector.LastHeartbeatAt == nil {
		t.Fatalf("expected LastHeartbeatAt timestamp after heartbeat")
	}
}

func TestPhase5ExpiredAndReusedEnrollmentTokens(t *testing.T) {
	ts, store, _, tokens := newTestServer(t)
	defer ts.Close()

	// Create enrollment
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/enrollments", tokens["alpha"], "org_alpha", map[string]any{
		"name":     "win-workstation-01",
		"os":       "Windows",
		"platform": "Windows amd64",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating enrollment, got %d", code)
	}
	var enrollRes models.ConnectorEnrollmentResponse
	_ = json.Unmarshal(env.Data, &enrollRes)

	// 1. First enrollment succeeds
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": enrollRes.EnrollmentToken,
		"version":         "0.5.0-win",
		"hostname":        "win-dev-01",
	})
	if code != http.StatusOK {
		t.Fatalf("expected first enrollment to succeed with 200, got %d", code)
	}

	// 2. Reusing the same single-use enrollment token MUST fail with 409 Conflict
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": enrollRes.EnrollmentToken,
		"version":         "0.5.0-win",
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for reused enrollment token, got %d", code)
	}
	if env.Error == nil || env.Error.Code != "ENROLLMENT_TOKEN_USED" {
		t.Fatalf("expected ENROLLMENT_TOKEN_USED error code, got %+v", env.Error)
	}

	// 3. Seed an already-expired enrollment token directly in store and verify 401 Unauthorized
	expiredPlain := "mql_enr_expired_secret_token_9999"
	expiredConn := models.Connector{
		ID:                  "agt_exp01",
		OrganizationID:      "org_alpha",
		Name:                "expired-node-01",
		OS:                  "Linux",
		Platform:            "Linux amd64",
		Version:             "Pending enrollment",
		Transport:           "QUIC / TLS 1.3",
		Status:              "Pending",
		IPAddress:           "Awaiting enrollment",
		HeartbeatTimeoutSec: 90,
		RegisteredAt:        time.Now().UTC().Add(-1 * time.Hour),
		CreatedAt:           time.Now().UTC().Add(-1 * time.Hour),
		UpdatedAt:           time.Now().UTC().Add(-1 * time.Hour),
	}
	expiredRec := models.ConnectorEnrollmentRecord{
		ID:             "enr_exp01",
		OrganizationID: "org_alpha",
		ConnectorID:    "agt_exp01",
		TokenHash:      middleware.HashToken(expiredPlain),
		TokenPrefix:    "mql_enr_expire",
		TargetOS:       "Linux",
		TargetPlatform: "Linux amd64",
		ExpiresAt:      time.Now().UTC().Add(-5 * time.Minute),
		CreatedBy:      "usr_admin",
		CreatedAt:      time.Now().UTC().Add(-20 * time.Minute),
	}
	if _, err := store.CreateConnectorWithEnrollment(context.Background(), expiredConn, expiredRec); err != nil {
		t.Fatalf("seed expired enrollment: %v", err)
	}

	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": expiredPlain,
		"version":         "0.5.0",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for expired enrollment token, got %d", code)
	}
	if env.Error == nil || env.Error.Code != "ENROLLMENT_TOKEN_EXPIRED" {
		t.Fatalf("expected ENROLLMENT_TOKEN_EXPIRED error code, got %+v", env.Error)
	}
}

func TestPhase5CrossOrganizationEnrollmentAndInvalidAuth(t *testing.T) {
	ts, _, _, tokens := newTestServer(t)
	defer ts.Close()

	// Create enrollment in org_alpha
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/enrollments", tokens["alpha"], "org_alpha", map[string]any{
		"name":     "alpha-connector-01",
		"os":       "Linux",
		"platform": "Linux amd64",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating enrollment, got %d", code)
	}
	var enrollRes models.ConnectorEnrollmentResponse
	_ = json.Unmarshal(env.Data, &enrollRes)

	// 1. Cross-organization enrollment attempt in body must be rejected with 403 Forbidden
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": enrollRes.EnrollmentToken,
		"organizationId":  "org_beta",
		"version":         "0.5.0",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-organization enrollment body, got %d", code)
	}
	if env.Error == nil || env.Error.Code != "CROSS_ORG_ENROLLMENT_FORBIDDEN" {
		t.Fatalf("expected CROSS_ORG_ENROLLMENT_FORBIDDEN, got %+v", env.Error)
	}

	// 2. Cross-organization enrollment attempt via X-Organization-ID header must be rejected with 403 Forbidden
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "org_beta", map[string]any{
		"enrollmentToken": enrollRes.EnrollmentToken,
		"version":         "0.5.0",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-organization header enrollment, got %d", code)
	}

	// 3. Invalid enrollment token must be rejected with 401 Unauthorized
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": "mql_enr_invalid_nonexistent_token",
		"version":         "0.5.0",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for invalid enrollment token, got %d", code)
	}

	// 4. Unauthorized heartbeat without token or with invalid token must be rejected with 401 Unauthorized
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/heartbeat", "", "", map[string]any{
		"version": "0.5.0",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing agent heartbeat token, got %d", code)
	}

	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/heartbeat", "mql_agt_invalid_fake_token", "", map[string]any{
		"version": "0.5.0",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid agent heartbeat token, got %d", code)
	}
}

func TestPhase5CredentialRotationAndRevocation(t *testing.T) {
	ts, _, _, tokens := newTestServer(t)
	defer ts.Close()

	// Create and enroll connector
	_, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/enrollments", tokens["alpha"], "org_alpha", map[string]any{
		"name":     "rotation-node-01",
		"os":       "Linux",
		"platform": "Linux arm64",
	})
	var enrollRes models.ConnectorEnrollmentResponse
	_ = json.Unmarshal(env.Data, &enrollRes)

	_, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": enrollRes.EnrollmentToken,
		"version":         "0.5.0",
		"hostname":        "arm64-node.local",
	})
	var agentEnroll models.AgentEnrollResponse
	_ = json.Unmarshal(env.Data, &agentEnroll)
	initialToken := agentEnroll.AgentToken

	// 1. Rotate connector token
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/"+enrollRes.Connector.ID+"/rotate-token", tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 rotating connector token, got %d (%+v)", code, env.Error)
	}
	var rotRes models.ConnectorRotateTokenResponse
	_ = json.Unmarshal(env.Data, &rotRes)
	if rotRes.AgentToken == "" || rotRes.AgentToken == initialToken {
		t.Fatalf("expected a new rotated agentToken distinct from initialToken")
	}

	// 2. Old agent token must immediately fail heartbeat with 401 Unauthorized
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/heartbeat", initialToken, "", map[string]any{
		"version": "0.5.0",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized when using old rotated token, got %d", code)
	}

	// 3. New rotated agent token succeeds on heartbeat
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/heartbeat", rotRes.AgentToken, "", map[string]any{
		"version": "0.5.0",
	})
	if code != http.StatusOK {
		t.Fatalf("expected 200 OK when using newly rotated token, got %d", code)
	}

	// 4. Revoke connector
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/"+enrollRes.Connector.ID+"/revoke", tokens["alpha"], "org_alpha", map[string]any{
		"reason": "Host decommissioned",
	})
	if code != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 revoking connector, got %d", code)
	}
	var revokedConn models.Connector
	_ = json.Unmarshal(env.Data, &revokedConn)
	if revokedConn.Status != "Revoked" {
		t.Fatalf("expected status='Revoked', got %q", revokedConn.Status)
	}

	// 5. Heartbeat with rotated token after revocation must fail with 403 Forbidden
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/agent/heartbeat", rotRes.AgentToken, "", map[string]any{
		"version": "0.5.0",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for heartbeat on revoked connector, got %d", code)
	}
	if env.Error == nil || env.Error.Code != "CONNECTOR_REVOKED" {
		t.Fatalf("expected CONNECTOR_REVOKED code, got %+v", env.Error)
	}

	// 6. Rotating a revoked connector must fail with 409 Conflict
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/"+enrollRes.Connector.ID+"/rotate-token", tokens["alpha"], "org_alpha", nil)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict rotating revoked connector, got %d", code)
	}

	// 7. Creating a tunnel bound to a revoked connector must fail with 422
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["alpha"], "org_alpha", map[string]any{
		"name":           "Revoked Connector Tunnel",
		"connectorId":    enrollRes.Connector.ID,
		"hostname":       "revoked.alpha.example.com",
		"serviceAddress": "127.0.0.1",
		"servicePort":    8080,
		"protocol":       "HTTP",
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when binding tunnel to revoked connector, got %d", code)
	}
}

func TestPhase5UnauthorizedDeletionAndTenantIsolation(t *testing.T) {
	ts, store, _, tokens := newTestServer(t)
	defer ts.Close()

	// Seed a Developer token in org_alpha
	devToken := "mql_live_dev_phase5_token"
	store.AddMembership("usr_dev_p5", "org_alpha", "Developer")
	store.APITokens[middleware.HashToken(devToken)] = models.APITokenRecord{
		ID:             "tok_dev_p5",
		UserID:         "usr_dev_p5",
		UserEmail:      "dev.p5@example.local",
		UserRole:       "Developer",
		OrganizationID: "org_alpha",
		Scopes:         []string{"connectors:write", "connectors:read"},
		ExpiresAt:      time.Now().UTC().Add(24 * time.Hour),
	}

	// Developer creates a connector enrollment in org_alpha
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/enrollments", devToken, "org_alpha", map[string]any{
		"name":     "dev-registered-node",
		"os":       "Linux",
		"platform": "Linux amd64",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected Developer to be allowed to register connector (201), got %d", code)
	}
	var enrollRes models.ConnectorEnrollmentResponse
	_ = json.Unmarshal(env.Data, &enrollRes)
	connID := enrollRes.Connector.ID

	// 1. Viewer cannot register, update, rotate, revoke, or delete connector (403 Forbidden)
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/connectors/enrollments", tokens["viewer"], "org_alpha", map[string]any{
		"name":     "viewer-node",
		"os":       "Linux",
		"platform": "Linux amd64",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Viewer creating connector enrollment, got %d", code)
	}

	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/connectors/"+connID, tokens["viewer"], "org_alpha", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Viewer deleting connector, got %d", code)
	}

	// 2. Developer cannot delete connector (403 Forbidden — Organization Admin required)
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/connectors/"+connID, devToken, "org_alpha", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Developer deleting connector, got %d", code)
	}

	// 3. Tenant isolation: org_beta admin gets 404 Not Found on all org_alpha connector endpoints
	for _, tc := range []struct {
		method string
		path   string
		body   map[string]any
	}{
		{http.MethodGet, "/api/v1/connectors/" + connID, nil},
		{http.MethodPatch, "/api/v1/connectors/" + connID, map[string]any{"name": "hijack"}},
		{http.MethodPost, "/api/v1/connectors/" + connID + "/rotate-token", nil},
		{http.MethodPost, "/api/v1/connectors/" + connID + "/revoke", nil},
		{http.MethodGet, "/api/v1/connectors/" + connID + "/events", nil},
		{http.MethodDelete, "/api/v1/connectors/" + connID, nil},
	} {
		c, _ := doJSONRequest(t, ts, tc.method, tc.path, tokens["beta"], "org_beta", tc.body)
		if c != http.StatusNotFound {
			t.Fatalf("tenant isolation breach: expected 404 for org_beta on %s %s, got %d", tc.method, tc.path, c)
		}
	}

	// 4. Bind a tunnel in org_alpha to connID, then delete connID as Organization Admin and verify tunnel is safely unbound
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["alpha"], "org_alpha", map[string]any{
		"name":           "Bound Service",
		"connectorId":    connID,
		"hostname":       "bound.alpha.example.com",
		"serviceAddress": "127.0.0.1",
		"servicePort":    3000,
		"protocol":       "HTTP",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating bound tunnel, got %d", code)
	}
	var createdTun models.Tunnel
	_ = json.Unmarshal(env.Data, &createdTun)

	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/connectors/"+connID, tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for Organization Admin deleting connector, got %d", code)
	}

	// Verify tunnel was safely unbound
	code, env = doJSONRequest(t, ts, http.MethodGet, "/api/v1/tunnels/"+createdTun.ID, tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 fetching tunnel after connector deletion, got %d", code)
	}
	var afterTun models.Tunnel
	_ = json.Unmarshal(env.Data, &afterTun)
	if afterTun.ConnectorID != "" {
		t.Fatalf("expected tunnel connectorId to be unbound (''), got %q", afterTun.ConnectorID)
	}
	if afterTun.ObservedState != "Waiting for connector" {
		t.Fatalf("expected unbound tunnel observedState='Waiting for connector', got %q", afterTun.ObservedState)
	}
}
