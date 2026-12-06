package tests

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func addDeveloperToken(storeTokenMap map[string]string, storeAPITokens map[string]models.APITokenRecord, addMembership func(string, string, string)) string {
	devTok := "mql_live_developer_secret_token_004"
	storeTokenMap["developer"] = devTok
	addMembership("usr_dev", "org_alpha", "Developer")
	storeAPITokens[middleware.HashToken(devTok)] = models.APITokenRecord{
		ID:             "tok_dev",
		UserID:         "usr_dev",
		UserEmail:      "developer@example.local",
		UserRole:       "Developer",
		OrganizationID: "org_alpha",
		Scopes:         []string{"tunnels:write", "tunnels:read"},
		ExpiresAt:      time.Now().UTC().Add(24 * time.Hour),
	}
	return devTok
}

func TestPhase4TunnelCreationAndHonestStates(t *testing.T) {
	ts, _, _, tokens := newTestServer(t)
	defer ts.Close()

	// 1. Create tunnel WITHOUT connector -> desired_state=running, observed_state="Waiting for connector"
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["alpha"], "org_alpha", map[string]any{
		"name":           "Local Docs Site",
		"description":    "Internal engineering documentation",
		"hostname":       "docs.alpha.example.com",
		"domainId":       "dom_alpha",
		"subdomain":      "docs",
		"serviceAddress": "127.0.0.1",
		"servicePort":    4000,
		"servicePath":    "/docs",
		"protocol":       "HTTP",
		"desiredState":   "running",
	})
	if code != http.StatusCreated || !env.OK {
		t.Fatalf("expected 201 for unassigned tunnel, got %d (%+v)", code, env.Error)
	}
	var unassigned models.Tunnel
	if err := json.Unmarshal(env.Data, &unassigned); err != nil {
		t.Fatalf("unmarshal tunnel: %v", err)
	}
	if unassigned.DesiredState != "running" {
		t.Fatalf("expected desiredState=running, got %q", unassigned.DesiredState)
	}
	if unassigned.ObservedState != "Waiting for connector" {
		t.Fatalf("expected honest observedState='Waiting for connector', got %q", unassigned.ObservedState)
	}
	if unassigned.Status == "Connected" {
		t.Fatalf("must NEVER fake Connected state on creation")
	}
	if unassigned.LocalOrigin != "http://127.0.0.1:4000/docs" {
		t.Fatalf("expected composed localOrigin http://127.0.0.1:4000/docs, got %q", unassigned.LocalOrigin)
	}
	if unassigned.DNSReadinessStatus != "Domain Verified (Pending Relay)" {
		t.Fatalf("expected DNS readiness 'Domain Verified (Pending Relay)', got %q", unassigned.DNSReadinessStatus)
	}

	// 2. Create tunnel WITH connector -> desired_state=running, observed_state="Pending"
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["alpha"], "org_alpha", map[string]any{
		"name":           "Realtime Socket",
		"connectorId":    "agt_alpha",
		"hostname":       "ws.alpha.example.com",
		"serviceAddress": "192.168.1.50",
		"servicePort":    9001,
		"servicePath":    "/socket",
		"protocol":       "WebSocket",
		"desiredState":   "running",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 for WebSocket tunnel with connector, got %d (%+v)", code, env.Error)
	}
	var bound models.Tunnel
	_ = json.Unmarshal(env.Data, &bound)
	if bound.ObservedState != "Pending" {
		t.Fatalf("expected honest observedState='Pending', got %q", bound.ObservedState)
	}
	if bound.LocalOrigin != "ws://192.168.1.50:9001/socket" {
		t.Fatalf("expected composed ws origin, got %q", bound.LocalOrigin)
	}

	// 3. Duplicate hostname conflict within organization returns 409
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["alpha"], "org_alpha", map[string]any{
		"name":           "Duplicate Host",
		"hostname":       "docs.alpha.example.com",
		"serviceAddress": "127.0.0.1",
		"servicePort":    4001,
		"protocol":       "HTTP",
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate hostname, got %d", code)
	}
}

func TestPhase4InvalidConfigurationRejection(t *testing.T) {
	ts, _, _, tokens := newTestServer(t)
	defer ts.Close()

	badCases := []struct {
		label string
		body  map[string]any
	}{
		{
			label: "cloud metadata SSRF address 169.254.169.254",
			body: map[string]any{
				"name": "Bad Metadata", "hostname": "m1.alpha.example.com",
				"serviceAddress": "169.254.169.254", "servicePort": 80, "protocol": "HTTP",
			},
		},
		{
			label: "wildcard 0.0.0.0 address",
			body: map[string]any{
				"name": "Bad Wildcard", "hostname": "m2.alpha.example.com",
				"serviceAddress": "0.0.0.0", "servicePort": 8080, "protocol": "HTTP",
			},
		},
		{
			label: "public internet IP 8.8.8.8",
			body: map[string]any{
				"name": "Bad Public IP", "hostname": "m3.alpha.example.com",
				"serviceAddress": "8.8.8.8", "servicePort": 443, "protocol": "HTTPS",
			},
		},
		{
			label: "external public domain target",
			body: map[string]any{
				"name": "Bad Public Domain", "hostname": "m4.alpha.example.com",
				"serviceAddress": "google.com", "servicePort": 443, "protocol": "HTTPS",
			},
		},
		{
			label: "port out of range 65536",
			body: map[string]any{
				"name": "Bad Port High", "hostname": "m5.alpha.example.com",
				"serviceAddress": "127.0.0.1", "servicePort": 65536, "protocol": "HTTP",
			},
		},
		{
			label: "path traversal in servicePath",
			body: map[string]any{
				"name": "Bad Path", "hostname": "m6.alpha.example.com",
				"serviceAddress": "127.0.0.1", "servicePort": 8080, "servicePath": "/../etc/passwd", "protocol": "HTTP",
			},
		},
		{
			label: "wildcard hostname",
			body: map[string]any{
				"name": "Bad Host Wildcard", "hostname": "*.alpha.example.com",
				"serviceAddress": "127.0.0.1", "servicePort": 8080, "protocol": "HTTP",
			},
		},
		{
			label: "reserved localhost hostname",
			body: map[string]any{
				"name": "Bad Host Localhost", "hostname": "localhost",
				"serviceAddress": "127.0.0.1", "servicePort": 8080, "protocol": "HTTP",
			},
		},
		{
			label: "IP literal as public hostname",
			body: map[string]any{
				"name": "Bad Host IP", "hostname": "192.168.1.5",
				"serviceAddress": "127.0.0.1", "servicePort": 8080, "protocol": "HTTP",
			},
		},
	}

	for _, tc := range badCases {
		code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["alpha"], "org_alpha", tc.body)
		if code != http.StatusUnprocessableEntity {
			t.Fatalf("[%s] expected 422, got %d (%+v)", tc.label, code, env.Error)
		}
	}
}

func TestPhase4LifecycleEditingConnectorBindingAndEvents(t *testing.T) {
	ts, _, store, tokens := newTestServer(t)
	defer ts.Close()

	// Create unassigned tunnel
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["alpha"], "org_alpha", map[string]any{
		"name":           "App Preview",
		"hostname":       "preview.alpha.example.com",
		"serviceAddress": "127.0.0.1",
		"servicePort":    5173,
		"protocol":       "HTTP",
		"desiredState":   "running",
	})
	if code != http.StatusCreated {
		t.Fatalf("create failed: %d", code)
	}
	var created models.Tunnel
	_ = json.Unmarshal(env.Data, &created)

	// Edit config + attempt status spoofing (client passes status: Connected -> must be ignored!)
	code, env = doJSONRequest(t, ts, http.MethodPatch, "/api/v1/tunnels/"+created.ID, tokens["alpha"], "org_alpha", map[string]any{
		"name":           "App Preview Updated",
		"description":    "Updated local Vite dev server",
		"serviceAddress": "localhost",
		"servicePort":    5174,
		"protocol":       "HTTPS",
		"status":         "Connected",
	})
	if code != http.StatusOK {
		t.Fatalf("patch failed: %d (%+v)", code, env.Error)
	}
	var edited models.Tunnel
	_ = json.Unmarshal(env.Data, &edited)
	if edited.ObservedState != "Waiting for connector" {
		t.Fatalf("anti-spoofing failed: expected 'Waiting for connector', got %q", edited.ObservedState)
	}
	if edited.LocalOrigin != "https://localhost:5174" {
		t.Fatalf("expected updated localOrigin https://localhost:5174, got %q", edited.LocalOrigin)
	}

	// Associate connector -> observed state transitions to Pending
	code, env = doJSONRequest(t, ts, http.MethodPatch, "/api/v1/tunnels/"+created.ID, tokens["alpha"], "org_alpha", map[string]any{
		"connectorId": "agt_alpha",
	})
	if code != http.StatusOK {
		t.Fatalf("bind connector failed: %d", code)
	}
	var bound models.Tunnel
	_ = json.Unmarshal(env.Data, &bound)
	if bound.ObservedState != "Pending" {
		t.Fatalf("expected observedState='Pending' after connector bind, got %q", bound.ObservedState)
	}

	// Stop -> desiredState=stopped, observedState=Offline
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/"+created.ID+"/stop", tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("stop failed: %d", code)
	}
	var stopped models.Tunnel
	_ = json.Unmarshal(env.Data, &stopped)
	if stopped.DesiredState != "stopped" || stopped.ObservedState != "Offline" || stopped.StoppedAt == "" {
		t.Fatalf("unexpected stop state: desired=%q observed=%q stoppedAt=%q", stopped.DesiredState, stopped.ObservedState, stopped.StoppedAt)
	}

	// Start -> desiredState=running, observedState=Pending
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/"+created.ID+"/start", tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("start failed: %d", code)
	}
	var started models.Tunnel
	_ = json.Unmarshal(env.Data, &started)
	if started.DesiredState != "running" || started.ObservedState != "Pending" || started.StartedAt == "" {
		t.Fatalf("unexpected start state: desired=%q observed=%q startedAt=%q", started.DesiredState, started.ObservedState, started.StartedAt)
	}

	// Restart -> desiredState=running, restartedAt populated
	code, env = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/"+created.ID+"/restart", tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("restart failed: %d", code)
	}
	var restarted models.Tunnel
	_ = json.Unmarshal(env.Data, &restarted)
	if restarted.RestartedAt == "" || restarted.ObservedState != "Pending" {
		t.Fatalf("unexpected restart state: observed=%q restartedAt=%q", restarted.ObservedState, restarted.RestartedAt)
	}

	// Unbind connector -> observedState transitions back to Waiting for connector
	code, env = doJSONRequest(t, ts, http.MethodPatch, "/api/v1/tunnels/"+created.ID, tokens["alpha"], "org_alpha", map[string]any{
		"connectorId": "",
	})
	if code != http.StatusOK {
		t.Fatalf("unbind connector failed: %d", code)
	}
	var unbound models.Tunnel
	_ = json.Unmarshal(env.Data, &unbound)
	if unbound.ObservedState != "Waiting for connector" {
		t.Fatalf("expected 'Waiting for connector' after unbind, got %q", unbound.ObservedState)
	}

	// Verify lifecycle event history endpoint
	code, env = doJSONRequest(t, ts, http.MethodGet, "/api/v1/tunnels/"+created.ID+"/events", tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("events list failed: %d", code)
	}
	var events []models.TunnelEvent
	if err := json.Unmarshal(env.Data, &events); err != nil {
		t.Fatalf("unmarshal events: %v", err)
	}
	if len(events) < 6 {
		t.Fatalf("expected at least 6 lifecycle events, got %d", len(events))
	}

	// Verify audit trail captured lifecycle events
	if len(store.AuditLogs) == 0 {
		t.Fatalf("expected audit events to be recorded")
	}
}

func TestPhase4RolePermissionsAndOrganizationIsolation(t *testing.T) {
	ts, _, store, tokens := newTestServer(t)
	defer ts.Close()

	devTok := addDeveloperToken(tokens, store.APITokens, store.AddMembership)

	// Viewer cannot create, edit, start, stop, restart, or delete
	code, _ := doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["viewer"], "org_alpha", map[string]any{
		"name": "Viewer Tunnel", "hostname": "v.alpha.example.com",
		"serviceAddress": "127.0.0.1", "servicePort": 8080, "protocol": "HTTP",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Viewer create, got %d", code)
	}
	for _, action := range []string{"start", "stop", "restart"} {
		code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/tnl_alpha_1/"+action, tokens["viewer"], "org_alpha", nil)
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 for Viewer %s, got %d", action, code)
		}
	}
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/tunnels/tnl_alpha_1", tokens["viewer"], "org_alpha", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Viewer delete, got %d", code)
	}

	// Developer CAN create, edit, start, stop, restart, but CANNOT delete (403)
	code, env := doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", devTok, "org_alpha", map[string]any{
		"name": "Dev Service", "hostname": "devsvc.alpha.example.com",
		"serviceAddress": "127.0.0.1", "servicePort": 3005, "protocol": "HTTP",
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 for Developer create, got %d (%+v)", code, env.Error)
	}
	var devTunnel models.Tunnel
	_ = json.Unmarshal(env.Data, &devTunnel)

	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels/"+devTunnel.ID+"/stop", devTok, "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for Developer stop, got %d", code)
	}
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/tunnels/"+devTunnel.ID, devTok, "org_alpha", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for Developer delete, got %d", code)
	}

	// Organization Admin CAN delete
	code, _ = doJSONRequest(t, ts, http.MethodDelete, "/api/v1/tunnels/"+devTunnel.ID, tokens["alpha"], "org_alpha", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 for Org Admin delete, got %d", code)
	}

	// Organization isolation (anti-IDOR): Beta cannot access Alpha's tunnel or events, nor bind Alpha's connector/domain
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/tunnels/tnl_alpha_1"},
		{http.MethodPatch, "/api/v1/tunnels/tnl_alpha_1"},
		{http.MethodDelete, "/api/v1/tunnels/tnl_alpha_1"},
		{http.MethodPost, "/api/v1/tunnels/tnl_alpha_1/start"},
		{http.MethodPost, "/api/v1/tunnels/tnl_alpha_1/stop"},
		{http.MethodPost, "/api/v1/tunnels/tnl_alpha_1/restart"},
		{http.MethodGet, "/api/v1/tunnels/tnl_alpha_1/events"},
	} {
		var body any
		if tc.method == http.MethodPatch {
			body = map[string]any{"name": "IDOR Attempt"}
		}
		code, _ = doJSONRequest(t, ts, tc.method, tc.path, tokens["beta"], "org_beta", body)
		if code != http.StatusNotFound {
			t.Fatalf("expected 404 for cross-org %s %s, got %d", tc.method, tc.path, code)
		}
	}

	// Cross-org connectorId and domainId rejected with 422
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["beta"], "org_beta", map[string]any{
		"name": "Cross Org Connector", "hostname": "c1.beta.example.com",
		"connectorId": "agt_alpha", "serviceAddress": "127.0.0.1", "servicePort": 8080, "protocol": "HTTP",
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for cross-org connectorId, got %d", code)
	}
	code, _ = doJSONRequest(t, ts, http.MethodPost, "/api/v1/tunnels", tokens["beta"], "org_beta", map[string]any{
		"name": "Cross Org Domain", "hostname": "c2.alpha.example.com",
		"domainId": "dom_alpha", "serviceAddress": "127.0.0.1", "servicePort": 8080, "protocol": "HTTP",
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for cross-org domainId, got %d", code)
	}
}
