# MCQUEENLINK TUNNEL — Local End-to-End Integration Testing Guide

You can test the complete Phase 9 networking engine (`local origin service <- mcqueenlink-agent <- TLS 1.3 -> mcqueenlink-relay <- HTTP/WebSocket client`) on a single development machine without a VPS, public IP, or external DNS provider.

## 1. Automated Go End-to-End Test Suite

On any machine with Go 1.22+ installed, run the automated integration and E2E test suite from `/backend`:

```bash
cd backend
go test -v ./tests -run TestPhase9
```

`TestPhase9EndToEndHTTPWebSocketPoliciesAndAnalytics` automatically starts:
1. An in-process local HTTP + WebSocket test origin (`httptest.Server` with `/api/echo` and `/ws/echo`)
2. The Go Control-Plane API & store (`newPhase5TestRig`)
3. A real `mcqueenlink-relay` server with ephemeral ECDSA P-256 TLS 1.3 certificates
4. A real `mcqueenlink-agent` connector that enrolls with the control plane, authenticates with the relay over TLS 1.3, synchronizes tunnel routes, and forwards live HTTP POST requests and bidirectional WebSocket frames while enforcing Phase 7 security policies and recording Phase 8 traffic measurements.

## 2. Manual Local Stack Walkthrough

### Step 1: Start the Control-Plane API
```bash
cd backend
APP_ENV=development go run ./cmd/server
```

### Step 2: Start the Local Public Relay (`mcqueenlink-relay`)
```bash
cd backend
go run ./cmd/relay \
  -http-addr 127.0.0.1:8088 \
  -https-addr 127.0.0.1:8443 \
  -agent-addr 127.0.0.1:9443 \
  -dev-ephemeral-tls=true
```

### Step 3: Register a Connector & Tunnel in the Web Console
1. Create a connector in `/app/connectors` and copy the single-use enrollment token (`mql_enr_...`).
2. Create a tunnel in `/app/tunnels` with hostname `app.local.test`, local service `127.0.0.1:3000`, and assign it to your connector.

### Step 4: Start the Connector Agent (`mcqueenlink-agent`)
```bash
cd backend
go run ./cmd/connector \
  -org-id <YOUR_ORG_ID> \
  -connector-id <YOUR_CONNECTOR_ID> \
  -enroll-token <YOUR_MQL_ENR_TOKEN> \
  -credentials-file /tmp/mql-agent-credentials.json \
  -control-url http://127.0.0.1:8080 \
  -relay-addr 127.0.0.1:9443
```

### Step 5: Send Real Traffic Through the Relay
```bash
curl -i -H "Host: app.local.test" http://127.0.0.1:8088/
```
