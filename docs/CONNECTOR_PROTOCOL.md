# MCQUEENLINK TUNNEL — Connector-to-Relay Wire Protocol (`mql-tunnel/v1`)

## 1. Overview & Non-Proprietary Design

MCQUEENLINK Tunnel uses an independently designed, versioned wire protocol (`mql-tunnel/v1`) between the outbound **Connector Agent** (`mcqueenlink-agent`) and the **Public Relay Server** (`mcqueenlink-relay`). It does not use or claim compatibility with proprietary third-party tunnel protocols.

## 2. Transport Abstraction (`tls13-framed-tcp` vs `quic-tls13`)

All communication is isolated behind `transport.Session`, `transport.Listener`, and `transport.Dialer` in `/backend/internal/transport/transport.go`:

- **Active Default (`tls13-framed-tcp`)**: Strict TLS 1.3 (`tls.VersionTLS13` minimum and maximum) over TCP using Go's standard library `crypto/tls`, with mandatory server hostname verification (`ServerName`), per-session stream concurrency limits (`DefaultMaxConcurrentStreams = 256`), and read/write deadlines.
- **QUIC Adapter Interface (`quic-tls13`)**: The `transport` package isolates framing and session management behind interfaces so a UDP QUIC adapter (`quic-go`) can be plugged in on production edge nodes without altering protocol framing, authentication, or hostname routing. The active `tls13-framed-tcp` mode is explicitly reported as `quicProductionActive: false`.

## 3. Binary Frame Format

Every frame on the TLS 1.3 stream begins with an 8-byte binary header followed by a UTF-8 JSON `Envelope`:

```text
+-------------------+-------------------+-----------------------------------+
| Magic (4 bytes)   | Length (4 bytes)  | JSON Envelope Payload (N bytes)   |
| "MQL1"            | uint32 Big-Endian | UTF-8 JSON                        |
+-------------------+-------------------+-----------------------------------+
```

- **Max Control Frame Size**: `1 MiB` (`1,048,576` bytes)
- **Max Data Frame Size**: `12 MiB` (`12,582,912` bytes, accommodating up to `10 MiB` HTTP payloads)
- **Max WebSocket Frame Size**: `1 MiB` (`1,048,576` bytes)

Frames with an invalid magic prefix, zero length, or length exceeding the configured bound are rejected before buffer allocation.

## 4. Replay-Resistant Challenge-Response Authentication

1. **`auth.challenge` (Relay -> Connector)**: Immediately upon TLS 1.3 handshake completion, the Relay generates a 24-byte random hex `challengeNonce` and sends `AuthChallengePayload`.
2. **`auth.request` (Connector -> Relay)**: The Connector generates a 24-byte random `clientNonce`, current UTC RFC3339Nano `timestamp`, and computes:
   ```text
   key       = lowercase_hex(SHA256(rawAgentToken))
   message   = challengeNonce + "|" + clientNonce + "|" + timestamp + "|" + connectorId + "|" + organizationId
   signature = HMAC_SHA256_HEX(key, message)
   ```
   Because `key` is the SHA-256 hash stored in PostgreSQL (`connectors.credential_hash`), the raw agent token is never transmitted over the relay wire or stored in plaintext on the server.
3. **Verification & Replay Protection**: The Relay's `agentauth.Verifier` checks:
   - Exact `challengeNonce` match
   - Clock skew within `±60 seconds`
   - Bounded nonce replay cache (`challengeNonce:clientNonce` rejected if seen before)
   - Organization ownership (`connector.OrganizationID == organizationId`) and non-revoked status
   - Constant-time HMAC comparison (`subtle.ConstantTimeCompare`)
4. **`auth.response` & `connector.register_confirm` (Relay -> Connector)**: Confirms the authenticated `sessionId`, heartbeat interval, and initial `[]TunnelRouteConfig` routes.

## 5. Message Types

| Message Type | Direction | Purpose |
| :--- | :--- | :--- |
| `auth.challenge` | Relay -> Agent | Issues cryptographic challenge nonce on new TLS 1.3 connection |
| `auth.request` | Agent -> Relay | Submits replay-resistant HMAC-SHA256 challenge-response proof |
| `auth.response` | Relay -> Agent | Confirms or rejects session authentication |
| `connector.register_confirm` | Relay -> Agent | Delivers initial active tunnel route assignments |
| `config.sync` | Relay -> Agent | Pushes updated tunnel route table on tunnel start/stop/update |
| `tunnel.command` | Relay -> Agent | Direct `start`, `stop`, or `restart` route command |
| `heartbeat.ping` | Agent -> Relay | Periodic liveness frame with active tunnel and stream counts |
| `heartbeat.pong` | Relay -> Agent | Server timestamp and Online status acknowledgment |
| `http.request` | Relay -> Agent | Proxied HTTP request with hop-by-hop headers stripped |
| `http.response` | Agent -> Relay | Local origin HTTP status, sanitized headers, body, and latency |
| `ws.upgrade_request` | Relay -> Agent | Initiates a bidirectional WebSocket stream (`streamId`) |
| `ws.upgrade_response` | Agent -> Relay | Reports `101 Switching Protocols` or origin rejection |
| `ws.frame` | Bidirectional | Carries Text, Binary, Ping, or Pong WebSocket frames over `streamId` |
| `ws.close` | Bidirectional | Cleanly terminates an active WebSocket stream |
| `protocol.error` | Bidirectional | Structured protocol or stream error notification |
| `session.graceful_close` | Bidirectional | Notifies peer of clean shutdown before socket close |
