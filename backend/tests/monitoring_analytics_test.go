package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	gorillaws "github.com/gorilla/websocket"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func TestPhase8AnalyticsOverviewTrafficAndHonestUnavailableState(t *testing.T) {
	ts, _, store, tokens := newTestServer(t)

	// Upgrade alpha token scopes with analytics:read / logs:read / connectors:read
	alphaRec := store.APITokens[middleware.HashToken(tokens["alpha"])]
	alphaRec.Scopes = []string{"*"}
	store.APITokens[middleware.HashToken(tokens["alpha"])] = alphaRec

	// 1. Without any traffic_measurements rows, relay telemetry must explicitly report available=false and zero fabricated metrics.
	resp, env := doJSON(t, http.MethodGet, ts.URL+"/api/v1/analytics/overview?range=24h", tokens["alpha"], "org_alpha", nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 on analytics overview, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	var overview models.Phase8AnalyticsOverviewResponse
	if err := json.Unmarshal(env.Data, &overview); err != nil {
		t.Fatalf("unmarshal Phase8AnalyticsOverviewResponse: %v", err)
	}
	if overview.RelayTraffic.Available || overview.RelayTraffic.DataSource != "relay_unavailable" {
		t.Fatalf("expected relayTraffic.available=false & dataSource='relay_unavailable' when no measurements exist, got %+v", overview.RelayTraffic)
	}
	if overview.TotalRequests24h != 0 || overview.FailedRequests24h != 0 || overview.BandwidthGb24h != 0 {
		t.Fatalf("expected zero fabricated request/bandwidth counts without relay measurements, got %+v", overview)
	}
	if overview.TotalTunnels != 1 || overview.OnlineConnectors != 1 {
		t.Fatalf("expected real control-plane tunnel/connector counts (1/1), got totalTunnels=%d onlineConnectors=%d", overview.TotalTunnels, overview.OnlineConnectors)
	}

	// 2. Date range validation: > 90 days and inverted bounds (to < from) must be rejected with 422.
	badRangeResp, badRangeEnv := doJSON(t, http.MethodGet, ts.URL+"/api/v1/analytics/overview?range=custom&from=2025-01-01&to=2025-06-01", tokens["alpha"], "org_alpha", nil)
	if badRangeResp.StatusCode != http.StatusUnprocessableEntity || badRangeEnv.Error == nil {
		t.Fatalf("expected 422 for >90d custom analytics range, got status=%d err=%+v", badRangeResp.StatusCode, badRangeEnv.Error)
	}
	invertedResp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/analytics/traffic?range=custom&from=2026-06-10&to=2026-06-01", tokens["alpha"], "org_alpha", nil)
	if invertedResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for inverted date range, got %d", invertedResp.StatusCode)
	}

	// 3. Insert an authentic traffic measurement bucket for org_alpha and verify exact aggregation without GeoIP fabrication.
	now := time.Now().UTC()
	err := store.CreateTrafficMeasurement(context.Background(), models.TrafficMeasurementRecord{
		ID:             "tm_alpha_test_1",
		OrganizationID: "org_alpha",
		TunnelID:       "tnl_alpha_1",
		BucketStart:    now.Add(-45 * time.Minute),
		BucketEnd:      now.Add(-15 * time.Minute),
		RequestCount:   250,
		SuccessCount:   240,
		ErrorCount:     10,
		BytesIn:        1048576,
		BytesOut:       4194304,
		Status2xx:      240,
		Status3xx:      0,
		Status4xx:      8,
		Status5xx:      2,
		MethodCounts:   map[string]int64{"GET": 200, "POST": 50},
		AvgLatencyMs:   22,
		Source:         "relay",
	})
	if err != nil {
		t.Fatalf("CreateTrafficMeasurement failed: %v", err)
	}

	tResp, tEnv := doJSON(t, http.MethodGet, ts.URL+"/api/v1/analytics/traffic?range=24h", tokens["alpha"], "org_alpha", nil)
	if tResp.StatusCode != http.StatusOK || !tEnv.OK {
		t.Fatalf("expected 200 on traffic analytics, got status=%d err=%+v", tResp.StatusCode, tEnv.Error)
	}
	var traffic models.TrafficAnalyticsResponse
	if err := json.Unmarshal(tEnv.Data, &traffic); err != nil {
		t.Fatalf("unmarshal TrafficAnalyticsResponse: %v", err)
	}
	if !traffic.Summary.Available || traffic.Summary.TotalRequests != 250 || traffic.Summary.FailedRequests != 10 {
		t.Fatalf("expected aggregated recorded traffic (250 req, 10 errors), got %+v", traffic.Summary)
	}
	if len(traffic.StatusDistribution) != 4 || len(traffic.MethodDistribution) != 2 {
		t.Fatalf("expected status and method distributions from recorded bucket, got status=%d method=%d", len(traffic.StatusDistribution), len(traffic.MethodDistribution))
	}
	if traffic.GeoAnalytics.Available {
		t.Fatalf("expected GeoAnalytics.Available=false when no GeoIP bucket counts exist, got %+v", traffic.GeoAnalytics)
	}

	// 4. GET /api/v1/analytics/tunnels reports measured per-tunnel telemetry state.
	tunResp, tunEnv := doJSON(t, http.MethodGet, ts.URL+"/api/v1/analytics/tunnels?range=24h", tokens["alpha"], "org_alpha", nil)
	if tunResp.StatusCode != http.StatusOK || !tunEnv.OK {
		t.Fatalf("expected 200 on tunnel analytics, got %d", tunResp.StatusCode)
	}
	var tunnelAnalytics models.TunnelAnalyticsResponse
	_ = json.Unmarshal(tunEnv.Data, &tunnelAnalytics)
	if tunnelAnalytics.TelemetryState != "available" || len(tunnelAnalytics.Tunnels) != 1 || tunnelAnalytics.Tunnels[0].Requests != 250 {
		t.Fatalf("unexpected tunnel analytics payload: %+v", tunnelAnalytics)
	}
}

func TestPhase8LogsExplorerFilteringRedactionAndTenantIsolation(t *testing.T) {
	ts, _, store, tokens := newTestServer(t)

	alphaRec := store.APITokens[middleware.HashToken(tokens["alpha"])]
	alphaRec.Scopes = []string{"*"}
	store.APITokens[middleware.HashToken(tokens["alpha"])] = alphaRec

	betaRec := store.APITokens[middleware.HashToken(tokens["beta"])]
	betaRec.Scopes = []string{"*"}
	store.APITokens[middleware.HashToken(tokens["beta"])] = betaRec

	// Seed a log containing secret-like fragments in org_alpha to verify defense-in-depth redaction.
	err := store.CreateLogEntry(context.Background(), models.LogEntry{
		ID:             "log_secret_redaction_1",
		OrganizationID: "org_alpha",
		TunnelID:       "tnl_alpha_1",
		ConnectorID:    "agt_alpha",
		Category:       models.LogCategorySecurity,
		Action:         "token.audit",
		Level:          "WARN",
		Component:      "security-service",
		CorrelationID:  "req_redact_01",
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Message:        "Rejected credential mql_tok_supersecret123456 and Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3IifQ.sig12345 with password=topsecretpass",
		Metadata: map[string]any{
			"tokenPrefix":     "mql_tok_safe",
			"plaintextToken":  "mql_tok_never_expose",
			"enrollmentToken": "mql_enr_never_expose",
			"agentToken":      "mql_agt_never_expose",
			"privateKey":      "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
		},
	})
	if err != nil {
		t.Fatalf("CreateLogEntry failed: %v", err)
	}

	// 1. Filter by category=security & connectorId=agt_alpha
	resp, env := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs?category=security&connectorId=agt_alpha&level=WARN", tokens["alpha"], "org_alpha", nil)
	if resp.StatusCode != http.StatusOK || !env.OK {
		t.Fatalf("expected 200 listing logs, got status=%d err=%+v", resp.StatusCode, env.Error)
	}
	var entries []models.LogEntry
	if err := json.Unmarshal(env.Data, &entries); err != nil {
		t.Fatalf("unmarshal LogEntry slice: %v", err)
	}
	if len(entries) != 1 || entries[0].ID != "log_secret_redaction_1" {
		t.Fatalf("expected 1 filtered security log entry, got %+v", entries)
	}
	rawMsg := entries[0].Message
	if strings.Contains(rawMsg, "mql_tok_supersecret123456") || strings.Contains(rawMsg, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") || strings.Contains(rawMsg, "topsecretpass") {
		t.Fatalf("expected sensitive tokens/JWT/password to be redacted from log message, got %q", rawMsg)
	}
	if entries[0].Metadata["tokenPrefix"] != "mql_tok_safe" {
		t.Fatalf("expected safe tokenPrefix to be preserved, got %v", entries[0].Metadata["tokenPrefix"])
	}
	if entries[0].Metadata["plaintextToken"] != "[REDACTED]" || entries[0].Metadata["agentToken"] != "[REDACTED]" || entries[0].Metadata["privateKey"] != "[REDACTED]" {
		t.Fatalf("expected sensitive metadata fields redacted, got %+v", entries[0].Metadata)
	}

	// 2. Single log detail lookup succeeds in owning org and rejects cross-tenant org_beta with 404.
	detailResp, detailEnv := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/log_secret_redaction_1", tokens["alpha"], "org_alpha", nil)
	if detailResp.StatusCode != http.StatusOK || !detailEnv.OK {
		t.Fatalf("expected 200 on owning org log detail, got %d", detailResp.StatusCode)
	}
	crossResp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/log_secret_redaction_1", tokens["beta"], "org_beta", nil)
	if crossResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant GET /api/v1/logs/{id}, got %d", crossResp.StatusCode)
	}
}

func TestPhase8ConnectorHeartbeatMonitoringAndOfflineTransition(t *testing.T) {
	ts, _, store, tokens := newTestServer(t)

	alphaRec := store.APITokens[middleware.HashToken(tokens["alpha"])]
	alphaRec.Scopes = []string{"*"}
	store.APITokens[middleware.HashToken(tokens["alpha"])] = alphaRec

	// Create connector enrollment -> Pending
	resp, env := doJSON(t, http.MethodPost, ts.URL+"/api/v1/connectors/enrollments", tokens["alpha"], "org_alpha", map[string]any{
		"name":     "monitoring-node-01",
		"os":       "Linux",
		"platform": "Linux amd64",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 enrollment create, got %d", resp.StatusCode)
	}
	var enrollRes models.ConnectorEnrollmentResponse
	_ = json.Unmarshal(env.Data, &enrollRes)

	// Enroll agent
	resp, env = doJSON(t, http.MethodPost, ts.URL+"/api/v1/agent/enroll", "", "", map[string]any{
		"enrollmentToken": enrollRes.EnrollmentToken,
		"os":              "Linux",
		"platform":        "Linux amd64",
		"version":         "0.8.0-agent",
		"hostname":        "monitoring-node-01.local",
		"publicKeyId":     "ed25519:mon01",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 agent enroll, got %d", resp.StatusCode)
	}
	var agentEnroll models.AgentEnrollResponse
	_ = json.Unmarshal(env.Data, &agentEnroll)

	// First heartbeat -> Online & records heartbeat history row
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/agent/heartbeat", agentEnroll.AgentToken, "", map[string]any{
		"connectorId": enrollRes.Connector.ID,
		"version":     "0.8.0-agent",
		"hostname":    "monitoring-node-01.local",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 first heartbeat, got %d", resp.StatusCode)
	}

	// Simulate missed 90s heartbeat timeout by shifting stored LastHeartbeatAt back 3 minutes
	store.mu.Lock()
	conn := store.Connectors[enrollRes.Connector.ID]
	staleAt := time.Now().UTC().Add(-3 * time.Minute).Format(time.RFC3339)
	conn.LastHeartbeatAt = staleAt
	conn.LastSeenAt = staleAt
	store.Connectors[enrollRes.Connector.ID] = conn
	store.mu.Unlock()

	// Next heartbeat detects stale Offline -> Online transition ("reconnected") and records both transitions
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/agent/heartbeat", agentEnroll.AgentToken, "", map[string]any{
		"connectorId": enrollRes.Connector.ID,
		"version":     "0.8.0-agent",
		"hostname":    "monitoring-node-01.local",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 reconnection heartbeat, got %d", resp.StatusCode)
	}

	monResp, monEnv := doJSON(t, http.MethodGet, ts.URL+"/api/v1/analytics/connectors?range=24h", tokens["alpha"], "org_alpha", nil)
	if monResp.StatusCode != http.StatusOK || !monEnv.OK {
		t.Fatalf("expected 200 on connector monitoring, got status=%d err=%+v", monResp.StatusCode, monEnv.Error)
	}
	var mon models.ConnectorMonitoringResponse
	if err := json.Unmarshal(monEnv.Data, &mon); err != nil {
		t.Fatalf("unmarshal ConnectorMonitoringResponse: %v", err)
	}
	if mon.HeartbeatTimeoutSec != 90 || mon.ReconnectionEvents < 1 || mon.OfflineTransitions < 1 {
		t.Fatalf("expected 90s heartbeat policy with recorded offline_transition & reconnection event, got %+v", mon)
	}
	if !strings.Contains(mon.ResourceStatsNotice, "unavailable") {
		t.Fatalf("expected explicit resource stats unavailability notice, got %q", mon.ResourceStatsNotice)
	}
	// Ensure no fabricated cpuPercent / memoryMb fields exist on ConnectorMonitoringItem JSON
	if strings.Contains(string(monEnv.Data), "cpuPercent") || strings.Contains(string(monEnv.Data), "memoryMb") {
		t.Fatalf("ConnectorMonitoringResponse must not fabricate CPU or memory fields")
	}
}

func TestPhase8HealthComponentsAndWebSocketMonitoringEvents(t *testing.T) {
	ts, srv, _, tokens := newTestServer(t)

	// 1. Component health reports truthful states: Backend/PG/WS Operational, Redis & Public Relay Not configured
	hResp, hEnv := doJSON(t, http.MethodGet, ts.URL+"/api/v1/health/components", "", "", nil)
	if hResp.StatusCode != http.StatusOK || !hEnv.OK {
		t.Fatalf("expected 200 on /api/v1/health/components, got %d", hResp.StatusCode)
	}
	var hc models.SystemHealthComponentsResponse
	if err := json.Unmarshal(hEnv.Data, &hc); err != nil {
		t.Fatalf("unmarshal SystemHealthComponentsResponse: %v", err)
	}
	statusByKey := map[string]string{}
	for _, c := range hc.Components {
		statusByKey[c.Key] = c.Status
	}
	if statusByKey["backend_api"] != models.ComponentStatusOperational ||
		statusByKey["websocket"] != models.ComponentStatusOperational ||
		statusByKey["redis"] != models.ComponentStatusNotConfigured ||
		statusByKey["public_relay"] != models.ComponentStatusNotConfigured {
		t.Fatalf("unexpected truthful component statuses: %+v", statusByKey)
	}

	// 2. WebSocket security.event & dashboard.refresh tenant isolation
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	alphaHeaders := http.Header{}
	alphaHeaders.Set("Authorization", "Bearer "+tokens["alpha"])
	alphaHeaders.Set("Origin", "http://localhost:3000")
	connAlpha, _, err := gorillaws.DefaultDialer.Dial(wsBase+"/api/v1/ws?organizationId=org_alpha", alphaHeaders)
	if err != nil {
		t.Fatalf("alpha WS dial failed: %v", err)
	}
	defer connAlpha.Close()

	betaHeaders := http.Header{}
	betaHeaders.Set("Authorization", "Bearer "+tokens["beta"])
	betaHeaders.Set("Origin", "http://localhost:3000")
	connBeta, _, err := gorillaws.DefaultDialer.Dial(wsBase+"/api/v1/ws?organizationId=org_beta", betaHeaders)
	if err != nil {
		t.Fatalf("beta WS dial failed: %v", err)
	}
	defer connBeta.Close()

	var ackA, ackB models.WSEvent
	_ = connAlpha.ReadJSON(&ackA)
	_ = connBeta.ReadJSON(&ackB)

	srv.Hub.BroadcastToOrg("org_alpha", models.WSEvent{
		Version:        "1",
		Type:           models.WSEventSecurityEvent,
		OrganizationID: "org_alpha",
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Payload:        map[string]any{"action": "policy.created"},
	})
	srv.Hub.BroadcastToOrg("org_alpha", models.WSEvent{
		Version:        "1",
		Type:           models.WSEventDashboardRefresh,
		OrganizationID: "org_alpha",
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Payload:        map[string]any{"scopes": []string{"analytics", "health"}},
	})

	_ = connAlpha.SetReadDeadline(time.Now().Add(2 * time.Second))
	var evt1, evt2 models.WSEvent
	if err := connAlpha.ReadJSON(&evt1); err != nil || evt1.Type != models.WSEventSecurityEvent {
		t.Fatalf("expected security.event on alpha WS, got %+v err=%v", evt1, err)
	}
	if err := connAlpha.ReadJSON(&evt2); err != nil || evt2.Type != models.WSEventDashboardRefresh {
		t.Fatalf("expected dashboard.refresh on alpha WS, got %+v err=%v", evt2, err)
	}

	_ = connBeta.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var leak json.RawMessage
	if err := connBeta.ReadJSON(&leak); err == nil {
		t.Fatalf("tenant leak: org_beta received org_alpha security/dashboard WS event: %s", string(leak))
	}
}
