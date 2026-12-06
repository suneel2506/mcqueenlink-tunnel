package tests

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	gorillaws "github.com/gorilla/websocket"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func toWSURL(httpURL string) string {
	return "ws" + strings.TrimPrefix(httpURL, "http")
}

func TestWebSocket_AuthOriginAndTenantIsolation(t *testing.T) {
	ts, srv, _, tokens := newTestServer(t)
	wsBase := toWSURL(ts.URL)

	// 1. Unauthenticated WebSocket upgrade must be rejected with 401
	_, resp, err := gorillaws.DefaultDialer.Dial(wsBase+"/api/v1/ws?organizationId=org_alpha", nil)
	if err == nil {
		t.Fatal("expected unauthenticated WS dial to fail")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated WS upgrade, got %+v", resp)
	}

	// 2. Cross-tenant WebSocket upgrade (alpha token -> org_beta) must be rejected with 403
	headersCross := http.Header{}
	headersCross.Set("Authorization", "Bearer "+tokens["alpha"])
	headersCross.Set("Origin", "http://localhost:3000")
	_, resp, err = gorillaws.DefaultDialer.Dial(wsBase+"/api/v1/ws?organizationId=org_beta", headersCross)
	if err == nil {
		t.Fatal("expected cross-tenant WS dial to fail")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant WS upgrade, got %+v", resp)
	}

	// 3. Disallowed Origin must be rejected
	badOriginHeaders := http.Header{}
	badOriginHeaders.Set("Authorization", "Bearer "+tokens["alpha"])
	badOriginHeaders.Set("Origin", "https://evil.untrusted.example")
	_, resp, err = gorillaws.DefaultDialer.Dial(wsBase+"/api/v1/ws?organizationId=org_alpha", badOriginHeaders)
	if err == nil {
		t.Fatal("expected disallowed Origin WS dial to fail")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on disallowed WS Origin, got %+v", resp)
	}

	// 4. Connect authenticated Alpha and Beta WebSocket clients simultaneously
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

	// Consume initial system.connected ack on both sockets
	_ = connAlpha.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ackA models.WSEvent
	if err := connAlpha.ReadJSON(&ackA); err != nil || ackA.Type != models.WSEventConnected || ackA.OrganizationID != "org_alpha" {
		t.Fatalf("unexpected alpha ack: %+v err=%v", ackA, err)
	}

	_ = connBeta.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ackB models.WSEvent
	if err := connBeta.ReadJSON(&ackB); err != nil || ackB.Type != models.WSEventConnected || ackB.OrganizationID != "org_beta" {
		t.Fatalf("unexpected beta ack: %+v err=%v", ackB, err)
	}

	// 5. Broadcast connector.health + traffic.update to org_alpha ONLY
	srv.Hub.BroadcastToOrg("org_alpha", models.WSEvent{
		Version:        "1",
		Type:           models.WSEventConnectorHealth,
		OrganizationID: "org_alpha",
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Payload:        map[string]any{"connectorId": "agt_alpha", "status": "Online"},
	})

	_ = connAlpha.SetReadDeadline(time.Now().Add(2 * time.Second))
	var evtA models.WSEvent
	if err := connAlpha.ReadJSON(&evtA); err != nil {
		t.Fatalf("alpha failed to receive broadcast: %v", err)
	}
	if evtA.Type != models.WSEventConnectorHealth || evtA.OrganizationID != "org_alpha" {
		t.Fatalf("unexpected alpha event: %+v", evtA)
	}

	// Beta MUST NOT receive Org A's event
	_ = connBeta.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	var leaked json.RawMessage
	if err := connBeta.ReadJSON(&leaked); err == nil {
		t.Fatalf("tenant leak: org_beta received org_alpha WebSocket event: %s", string(leaked))
	}
}
