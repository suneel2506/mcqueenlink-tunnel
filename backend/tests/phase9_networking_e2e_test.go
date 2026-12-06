package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mcqueenlink/tunnel/backend/internal/agentauth"
	"github.com/mcqueenlink/tunnel/backend/internal/connector"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
	"github.com/mcqueenlink/tunnel/backend/internal/relay"
	"github.com/mcqueenlink/tunnel/backend/internal/router"
	"github.com/mcqueenlink/tunnel/backend/internal/transport"
)

func TestPhase9ProtocolFramingAndHopByHopFiltering(t *testing.T) {
	var buf bytes.Buffer
	env, err := protocol.NewEnvelope(
		protocol.MsgHTTPRequest,
		"req_101",
		"",
		"org_alpha",
		"agt_alpha",
		"tnl_alpha",
		protocol.HTTPRequestPayload{
			RequestID: "req_101",
			TunnelID:  "tnl_alpha",
			Hostname:  "app.alpha.example.com",
			Method:    "POST",
			Path:      "/api/echo",
			Body:      []byte(`{"hello":"world"}`),
		},
	)
	if err != nil {
		t.Fatalf("NewEnvelope failed: %v", err)
	}
	if err := protocol.WriteFrame(&buf, env, protocol.MaxControlFrameBytes); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	decoded, err := protocol.ReadFrame(&buf, protocol.MaxControlFrameBytes)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if decoded.Version != protocol.ProtocolVersion || decoded.Type != protocol.MsgHTTPRequest || decoded.RequestID != "req_101" {
		t.Fatalf("unexpected decoded envelope: %+v", decoded)
	}

	// Reject frame exceeding max limit
	var smallBuf bytes.Buffer
	_ = protocol.WriteFrame(&smallBuf, env, protocol.MaxControlFrameBytes)
	if _, err := protocol.ReadFrame(&smallBuf, 16); err == nil {
		t.Fatalf("expected ReadFrame to reject oversized frame")
	}

	// Hop-by-hop header filtering
	rawHeaders := http.Header{
		"Connection":        []string{"keep-alive, X-Internal-Secret-Hop"},
		"Keep-Alive":        []string{"timeout=5"},
		"Transfer-Encoding": []string{"chunked"},
		"X-Internal-Secret-Hop": []string{"drop-me"},
		"X-Custom-App":      []string{"keep-me"},
	}
	filtered := protocol.FilterHopByHopHeaders(rawHeaders)
	if _, exists := filtered["Connection"]; exists {
		t.Fatalf("expected Connection header to be stripped")
	}
	if _, exists := filtered["Transfer-Encoding"]; exists {
		t.Fatalf("expected Transfer-Encoding header to be stripped")
	}
	if _, exists := filtered["X-Internal-Secret-Hop"]; exists {
		t.Fatalf("expected custom Connection token header to be stripped")
	}
	if got := filtered["X-Custom-App"]; len(got) != 1 || got[0] != "keep-me" {
		t.Fatalf("expected X-Custom-App to be preserved, got %v", got)
	}
}

func TestPhase9AgentAuthReplayResistanceAnd0600Storage(t *testing.T) {
	rig := newPhase5TestRig(t)
	defer rig.Close()

	ctx := context.Background()
	enrResp, err := rig.Server.Service.CreateConnectorEnrollment(
		ctx,
		models.Principal{UserID: rig.AlphaAdminUserID, Email: rig.AlphaAdminEmail, Role: "Organization Admin"},
		rig.AlphaOrgID,
		"req_enr_p9",
		"127.0.0.1",
		models.CreateConnectorEnrollmentRequest{
			Name: "alpha-edge-agent",
			OS:   "Linux",
			Arch: "amd64",
		},
	)
	if err != nil {
		t.Fatalf("CreateConnectorEnrollment failed: %v", err)
	}

	enrolled, err := rig.Server.Service.AgentEnroll(
		ctx,
		enrResp.EnrollmentToken,
		rig.AlphaOrgID,
		"req_enroll_p9",
		"127.0.0.1",
		models.AgentEnrollRequest{
			OrganizationID: rig.AlphaOrgID,
			ConnectorID:    enrResp.Connector.ID,
			Version:        "0.9.0",
			Hostname:       "edge-node-01",
		},
	)
	if err != nil {
		t.Fatalf("AgentEnroll failed: %v", err)
	}

	verifier := agentauth.NewVerifier(rig.Store)
	now := time.Now().UTC()
	verifier.SetClock(func() time.Time { return now })

	challengeNonce, _ := agentauth.GenerateNonce()
	authReq, err := agentauth.BuildAuthRequest(
		enrolled.AgentToken,
		enrolled.Connector.ID,
		rig.AlphaOrgID,
		challengeNonce,
		"0.9.0",
		"edge-node-01",
		"Linux",
		"amd64",
		"linux-amd64",
		now,
	)
	if err != nil {
		t.Fatalf("BuildAuthRequest failed: %v", err)
	}

	// 1. Valid challenge-response succeeds
	verifiedConn, err := verifier.VerifyAuthRequest(ctx, challengeNonce, authReq, "127.0.0.1")
	if err != nil || verifiedConn.Status != "Online" {
		t.Fatalf("expected VerifyAuthRequest to succeed and mark connector Online, err=%v", err)
	}

	// 2. Replaying the exact same AuthRequest is rejected
	if _, err := verifier.VerifyAuthRequest(ctx, challengeNonce, authReq, "127.0.0.1"); err == nil {
		t.Fatalf("expected replayed AuthRequest to be rejected")
	}

	// 3. Invalid token signature is rejected
	challenge2, _ := agentauth.GenerateNonce()
	badAuthReq, _ := agentauth.BuildAuthRequest(
		"mql_agt_invalid_wrong_token_value_123456",
		enrolled.Connector.ID,
		rig.AlphaOrgID,
		challenge2,
		"0.9.0",
		"edge-node-01",
		"Linux",
		"amd64",
		"linux-amd64",
		now,
	)
	if _, err := verifier.VerifyAuthRequest(ctx, challenge2, badAuthReq, "127.0.0.1"); err == nil {
		t.Fatalf("expected invalid token signature to be rejected")
	}

	// 4. Clock skew outside ±60s is rejected
	challenge3, _ := agentauth.GenerateNonce()
	skewedAuthReq, _ := agentauth.BuildAuthRequest(
		enrolled.AgentToken,
		enrolled.Connector.ID,
		rig.AlphaOrgID,
		challenge3,
		"0.9.0",
		"edge-node-01",
		"Linux",
		"amd64",
		"linux-amd64",
		now.Add(-5*time.Minute),
	)
	if _, err := verifier.VerifyAuthRequest(ctx, challenge3, skewedAuthReq, "127.0.0.1"); err == nil {
		t.Fatalf("expected clock-skewed auth request to be rejected")
	}

	// 5. Credential storage writes 0600 permissions
	tmpDir := t.TempDir()
	credFile := filepath.Join(tmpDir, "agent-credentials.json")
	if err := agentauth.SaveAgentCredentials(credFile, agentauth.StoredAgentCredentials{
		OrganizationID: rig.AlphaOrgID,
		ConnectorID:    enrolled.Connector.ID,
		TokenPrefix:    enrolled.TokenPrefix,
		AgentToken:     enrolled.AgentToken,
		ControlAPIURL:  rig.HTTPServer.URL,
		RelayAddress:   "127.0.0.1:9443",
		EnrolledAt:     now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("SaveAgentCredentials failed: %v", err)
	}
	info, err := os.Stat(credFile)
	if err != nil {
		t.Fatalf("stat credential file failed: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 file permissions, got %o", info.Mode().Perm())
	}
	loaded, err := agentauth.LoadAgentCredentials(credFile)
	if err != nil || loaded.AgentToken != enrolled.AgentToken {
		t.Fatalf("LoadAgentCredentials failed: %v", err)
	}
}

func TestPhase9EndToEndHTTPWebSocketPoliciesAndAnalytics(t *testing.T) {
	rig := newPhase5TestRig(t)
	defer rig.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start a real local origin HTTP + WebSocket test service
	upgrader := websocket.Upgrader{
		CheckOrigin: func(_ *http.Request) bool { return true },
	}
	localOriginMux := http.NewServeMux()
	localOriginMux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Origin-Custom", "from-local-service")
		status := http.StatusOK
		if codeStr := r.URL.Query().Get("status"); codeStr == "500" {
			status = http.StatusInternalServerError
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"method":          r.Method,
			"path":            r.URL.Path,
			"query":           r.URL.RawQuery,
			"receivedHeader":  r.Header.Get("X-Client-Header"),
			"forwardedHost":   r.Header.Get("X-Forwarded-Host"),
			"tunnelIdHeader":  r.Header.Get("X-MCQueenLink-Tunnel-ID"),
			"body":            string(body),
		})
	})
	localOriginMux.HandleFunc("/ws/echo", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			mt, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			reply := append([]byte("echo:"), msg...)
			if err := conn.WriteMessage(mt, reply); err != nil {
				return
			}
		}
	})

	localOriginSrv := httptest.NewServer(localOriginMux)
	defer localOriginSrv.Close()

	parsedOrigin, err := url.Parse(localOriginSrv.URL)
	if err != nil {
		t.Fatalf("parse localOriginSrv URL: %v", err)
	}
	originHost, originPortStr, _ := net.SplitHostPort(parsedOrigin.Host)
	var originPort int
	_, _ = fmt.Sscanf(originPortStr, "%d", &originPort)

	// 2. Register & enroll connector in Organization Alpha
	alphaPrincipal := models.Principal{
		UserID: rig.AlphaAdminUserID,
		Email:  rig.AlphaAdminEmail,
		Role:   "Organization Admin",
	}
	enrResp, err := rig.Server.Service.CreateConnectorEnrollment(
		ctx,
		alphaPrincipal,
		rig.AlphaOrgID,
		"req_c1",
		"127.0.0.1",
		models.CreateConnectorEnrollmentRequest{
			Name: "alpha-local-connector",
			OS:   "Linux",
			Arch: "amd64",
		},
	)
	if err != nil {
		t.Fatalf("CreateConnectorEnrollment: %v", err)
	}

	// Create tunnel in Organization Alpha bound to the local origin port
	tunnelHost := "echo.alpha.tunnel.local"
	tun, err := rig.Server.Service.CreateTunnel(
		ctx,
		alphaPrincipal,
		rig.AlphaOrgID,
		"req_t1",
		"127.0.0.1",
		models.CreateTunnelRequest{
			Name:           "Alpha Echo Service",
			Hostname:       tunnelHost,
			Protocol:       "HTTP",
			ServiceAddress: originHost,
			ServicePort:    originPort,
			ServicePath:    "/",
			ConnectorID:    enrResp.Connector.ID,
			DesiredState:   "running",
		},
	)
	if err != nil {
		t.Fatalf("CreateTunnel: %v", err)
	}

	// 3. Start the real Phase 9 Public Relay Server with ephemeral TLS 1.3
	tlsBundle, err := transport.GenerateDevEphemeralTLSBundle([]string{"localhost", "127.0.0.1", tunnelHost}, time.Hour)
	if err != nil {
		t.Fatalf("GenerateDevEphemeralTLSBundle: %v", err)
	}

	relaySrv := relay.NewServer(relay.Config{
		RelayID:              "rly_e2e_test",
		HTTPListenAddr:       "127.0.0.1:0",
		HTTPSListenAddr:      "127.0.0.1:0",
		AgentListenAddr:      "127.0.0.1:0",
		DefaultSNICert:       &tlsBundle.Certificate,
		AllowDevEphemeralSNI: true,
		AgentTLSConfig: transport.TLS13Config{
			ServerCert:       tlsBundle.Certificate,
			DevEphemeralCert: true,
		},
	}, rig.Store, rig.Server.SecurityService)

	if err := relaySrv.Start(ctx); err != nil {
		t.Fatalf("relaySrv.Start: %v", err)
	}
	defer func() {
		_ = relaySrv.Shutdown(context.Background())
	}()

	rig.Server.Service.AttachRelayRuntime(relaySrv)
	_ = relaySrv.SyncOrganizationFromStore(ctx, rig.AlphaOrgID)

	// 4. Before connector connects, requests to the tunnel hostname return 502 CONNECTOR_OFFLINE
	httpCli := &http.Client{Timeout: 5 * time.Second}
	offlineReq, _ := http.NewRequest(http.MethodGet, "http://"+relaySrv.HTTPAddr()+"/api/echo", nil)
	offlineReq.Host = tunnelHost
	offlineResp, err := httpCli.Do(offlineReq)
	if err != nil {
		t.Fatalf("request while connector offline failed: %v", err)
	}
	_ = offlineResp.Body.Close()
	if offlineResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway when connector is offline, got %d", offlineResp.StatusCode)
	}

	// 5. Start the real Connector Agent (auto-enrolls against control API and connects over TLS 1.3 to Relay)
	agent := connector.NewAgent(connector.Config{
		OrganizationID:  rig.AlphaOrgID,
		ConnectorID:     enrResp.Connector.ID,
		EnrollmentToken: enrResp.EnrollmentToken,
		ControlAPIURL:   rig.HTTPServer.URL,
		RelayAddr:       relaySrv.AgentAddr(),
		TLSConfig: transport.TLS13Config{
			RootCAs:          tlsBundle.CertPool,
			ServerName:       "localhost",
			DevEphemeralCert: true,
		},
		HeartbeatInterval:    2 * time.Second,
		ReconnectBaseBackoff: 100 * time.Millisecond,
		ReconnectMaxBackoff:  500 * time.Millisecond,
	})
	go func() {
		_ = agent.Run(ctx)
	}()
	defer func() {
		_ = agent.Shutdown()
	}()

	// Wait for connector session to authenticate and register
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if relaySrv.IsConnectorOnline(rig.AlphaOrgID, enrResp.Connector.ID) && len(agent.ActiveRoutes()) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !relaySrv.IsConnectorOnline(rig.AlphaOrgID, enrResp.Connector.ID) {
		t.Fatalf("expected connector to be authenticated and online on relay")
	}

	// 6. End-to-End HTTP Forwarding: POST with query params, custom headers, and JSON body
	reqPayload := []byte(`{"message":"real-e2e-forwarding"}`)
	e2eReq, _ := http.NewRequest(http.MethodPost, "http://"+relaySrv.HTTPAddr()+"/api/echo?mode=live&page=2", bytes.NewReader(reqPayload))
	e2eReq.Host = tunnelHost
	e2eReq.Header.Set("X-Client-Header", "verified-header-value")
	e2eReq.Header.Set("Content-Type", "application/json")

	e2eResp, err := httpCli.Do(e2eReq)
	if err != nil {
		t.Fatalf("E2E HTTP request through relay failed: %v", err)
	}
	respBytes, _ := io.ReadAll(e2eResp.Body)
	_ = e2eResp.Body.Close()

	if e2eResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from E2E tunnel forward, got %d (%s)", e2eResp.StatusCode, string(respBytes))
	}
	if e2eResp.Header.Get("X-Origin-Custom") != "from-local-service" {
		t.Fatalf("expected X-Origin-Custom response header from local origin")
	}

	var echoData map[string]any
	if err := json.Unmarshal(respBytes, &echoData); err != nil {
		t.Fatalf("decode echo response: %v", err)
	}
	if echoData["method"] != "POST" || echoData["query"] != "mode=live&page=2" || echoData["receivedHeader"] != "verified-header-value" || echoData["body"] != string(reqPayload) || echoData["tunnelIdHeader"] != tun.ID {
		t.Fatalf("unexpected E2E proxied response payload: %+v", echoData)
	}

	// 7. End-to-End WebSocket Upgrade and Bidirectional Frame Forwarding
	wsDialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	wsHeaders := http.Header{"Host": []string{tunnelHost}}
	wsURL := "ws://" + relaySrv.HTTPAddr() + "/ws/echo"
	wsConn, wsHTTPResp, err := wsDialer.Dial(wsURL, wsHeaders)
	if err != nil {
		status := 0
		if wsHTTPResp != nil {
			status = wsHTTPResp.StatusCode
		}
		t.Fatalf("E2E WebSocket upgrade through relay failed (status=%d): %v", status, err)
	}
	for i := 1; i <= 3; i++ {
		msg := fmt.Sprintf("frame-%d", i)
		if err := wsConn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
			t.Fatalf("wsConn.WriteMessage: %v", err)
		}
		_, reply, err := wsConn.ReadMessage()
		if err != nil {
			t.Fatalf("wsConn.ReadMessage: %v", err)
		}
		if string(reply) != "echo:"+msg {
			t.Fatalf("expected WebSocket echo:%s, got %s", msg, string(reply))
		}
	}
	_ = wsConn.Close()

	// 8. Unknown hostname returns 404 Not Found
	unknownReq, _ := http.NewRequest(http.MethodGet, "http://"+relaySrv.HTTPAddr()+"/api/echo", nil)
	unknownReq.Host = "unknown.nonexistent.local"
	unknownResp, err := httpCli.Do(unknownReq)
	if err != nil {
		t.Fatalf("unknown hostname request error: %v", err)
	}
	_ = unknownResp.Body.Close()
	if unknownResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown hostname, got %d", unknownResp.StatusCode)
	}

	// 9. Cross-Organization Isolation: Organization Beta cannot hijack Organization Alpha's hostname in the router
	err = relaySrv.RouteTable().Upsert(router.RouteTarget{
		Hostname:       tunnelHost,
		OrganizationID: rig.BetaOrgID,
		TunnelID:       "tnl_beta_hijack",
		ConnectorID:    "agt_beta",
		Enabled:        true,
		DesiredState:   "running",
	})
	if !strings.Contains(fmt.Sprintf("%v", err), "already bound by another organization") {
		t.Fatalf("expected cross-organization hostname hijack to be rejected, got %v", err)
	}

	// 10. Phase 7 Access Policy Enforcement on the Relay Data Plane (require_auth -> 401 when unauthenticated)
	priority := 10
	enabled := true
	policy, pErr := rig.Server.SecurityService.CreateAccessPolicy(
		ctx,
		alphaPrincipal,
		rig.AlphaOrgID,
		"req_pol_p9",
		"127.0.0.1",
		models.CreateAccessPolicyRequest{
			Name:           "Require Auth on Echo Tunnel",
			TunnelID:       tun.ID,
			TargetHostname: tunnelHost,
			AuthMode:       "authenticated",
			Action:         "require_auth",
			Priority:       &priority,
			Enabled:        &enabled,
		},
	)
	if pErr != nil {
		t.Fatalf("CreateAccessPolicy: %v", pErr)
	}

	unauthReq, _ := http.NewRequest(http.MethodGet, "http://"+relaySrv.HTTPAddr()+"/api/echo", nil)
	unauthReq.Host = tunnelHost
	unauthResp, err := httpCli.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauthenticated policy test request failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized when access policy requires authentication, got %d", unauthResp.StatusCode)
	}

	// Clean up access policy so we can test rate limiting
	_ = rig.Server.SecurityService.DeleteAccessPolicy(ctx, alphaPrincipal, rig.AlphaOrgID, policy.ID, "req_del_pol", "127.0.0.1")

	// 11. Phase 7 Rate Limit Enforcement on the Relay Data Plane (429 Too Many Requests)
	winSec := 60
	burst := 2
	_, rlErr := rig.Server.SecurityService.CreateRateLimitRule(
		ctx,
		alphaPrincipal,
		rig.AlphaOrgID,
		"req_rl_p9",
		"127.0.0.1",
		models.CreateRateLimitRuleRequest{
			Name:              "Strict Echo Rate Limit",
			TunnelID:          tun.ID,
			Scope:             "per_ip",
			PathPattern:       "/api/*",
			RequestsPerMinute: 2,
			WindowSec:         &winSec,
			Burst:             &burst,
			Action:            "block_429",
			Enabled:           &enabled,
		},
	)
	if rlErr != nil {
		t.Fatalf("CreateRateLimitRule: %v", rlErr)
	}

	var got429 bool
	for i := 0; i < 4; i++ {
		rlReq, _ := http.NewRequest(http.MethodGet, "http://"+relaySrv.HTTPAddr()+"/api/echo", nil)
		rlReq.Host = tunnelHost
		rlResp, reqErr := httpCli.Do(rlReq)
		if reqErr != nil {
			t.Fatalf("rate limit request %d error: %v", i, reqErr)
		}
		_ = rlResp.Body.Close()
		if rlResp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			if rlResp.Header.Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429 response")
			}
			break
		}
	}
	if !got429 {
		t.Fatalf("expected relay to enforce 429 Too Many Requests when rate limit rule is exceeded")
	}

	// 12. Phase 8 Analytics Integration: Real relay traffic measurements are recorded in store & returned by GetTrafficAnalytics
	trafficAnalytics, err := rig.Server.Service.GetTrafficAnalytics(ctx, rig.AlphaOrgID, tun.ID, "24h", "", "")
	if err != nil {
		t.Fatalf("GetTrafficAnalytics failed: %v", err)
	}
	if !trafficAnalytics.Summary.Available || trafficAnalytics.Summary.TotalRequests < 4 {
		t.Fatalf("expected real relay traffic measurements to be recorded in Phase 8 analytics, got %+v", trafficAnalytics.Summary)
	}

	// 13. System Health Components reports Public Edge Relay as Operational when attached
	healthComps := rig.Server.Service.GetSystemHealthComponents(ctx, rig.AlphaOrgID)
	var foundOperationalRelay bool
	for _, comp := range healthComps.Components {
		if comp.Key == "public_relay" && comp.Status == models.ComponentStatusOperational {
			foundOperationalRelay = true
			break
		}
	}
	if !foundOperationalRelay {
		t.Fatalf("expected public_relay component to report Operational when relay runtime is attached")
	}
}
