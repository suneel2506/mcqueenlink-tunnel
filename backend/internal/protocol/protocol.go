package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

const (
	// ProtocolVersion identifies the MCQUEENLINK connector-to-relay framing wire version.
	ProtocolVersion = "mql-tunnel/v1"

	// FrameMagic is the 4-byte wire header prefix ("MQL1") preceding every length-prefixed JSON frame.
	FrameMagic = "MQL1"

	// MaxControlFrameBytes caps control/handshake frames at 1 MiB.
	MaxControlFrameBytes = 1 << 20
	// MaxDataFrameBytes caps data/HTTP envelope frames at 12 MiB (accommodating 10 MiB body + base64/headers).
	MaxDataFrameBytes = 12 << 20
	// MaxHTTPBodyBytes is the default maximum proxied HTTP request/response payload size (10 MiB).
	MaxHTTPBodyBytes = 10 << 20
	// MaxWSFrameBytes is the default maximum WebSocket message payload size (1 MiB).
	MaxWSFrameBytes = 1 << 20
)

// MessageType enumerates all versioned protocol messages exchanged between Connector Agent and Public Relay.
type MessageType string

const (
	MsgAuthChallenge     MessageType = "auth.challenge"
	MsgAuthRequest       MessageType = "auth.request"
	MsgAuthResponse      MessageType = "auth.response"
	MsgRegisterConfirm   MessageType = "connector.register_confirm"
	MsgHeartbeatPing     MessageType = "heartbeat.ping"
	MsgHeartbeatPong     MessageType = "heartbeat.pong"
	MsgConfigSync        MessageType = "config.sync"
	MsgTunnelCommand     MessageType = "tunnel.command"
	MsgHTTPRequest       MessageType = "http.request"
	MsgHTTPResponse      MessageType = "http.response"
	MsgWSUpgradeRequest  MessageType = "ws.upgrade_request"
	MsgWSUpgradeResponse MessageType = "ws.upgrade_response"
	MsgWSFrame           MessageType = "ws.frame"
	MsgWSClose           MessageType = "ws.close"
	MsgError             MessageType = "protocol.error"
	MsgGracefulClose     MessageType = "session.graceful_close"
)

var (
	ErrInvalidMagic        = errors.New("protocol: invalid frame magic header")
	ErrFrameTooLarge       = errors.New("protocol: frame exceeds maximum allowed size")
	ErrEmptyFrame          = errors.New("protocol: empty frame payload")
	ErrUnsupportedProtocol = errors.New("protocol: unsupported protocol version")
	ErrMalformedEnvelope   = errors.New("protocol: malformed frame envelope")
	ErrUnknownMessageType  = errors.New("protocol: unrecognized message type")
)

// Envelope is the top-level versioned wire frame carried over the authenticated transport session.
type Envelope struct {
	Version       string          `json:"version"`
	Type          MessageType     `json:"type"`
	RequestID     string          `json:"requestId,omitempty"`
	StreamID      string          `json:"streamId,omitempty"`
	ConnectorID   string          `json:"connectorId,omitempty"`
	OrganizationID string         `json:"organizationId,omitempty"`
	TunnelID      string          `json:"tunnelId,omitempty"`
	SentAt        string          `json:"sentAt"`
	Payload       json.RawMessage `json:"payload,omitempty"`
}

// AuthChallengePayload is sent immediately by the Relay upon accepting a TLS 1.3 connection.
type AuthChallengePayload struct {
	ChallengeNonce string `json:"challengeNonce"`
	RelayID        string `json:"relayId"`
	ServerTime     string `json:"serverTime"`
	TransportMode  string `json:"transportMode"`
}

// AuthRequestPayload is sent by the Connector Agent to prove possession of its credential hash without sending raw tokens in cleartext logs.
type AuthRequestPayload struct {
	ConnectorID     string `json:"connectorId"`
	OrganizationID  string `json:"organizationId"`
	TokenPrefix     string `json:"tokenPrefix"`
	ClientNonce     string `json:"clientNonce"`
	ChallengeNonce  string `json:"challengeNonce"`
	Timestamp       string `json:"timestamp"`
	SignatureHex    string `json:"signatureHex"`
	AgentVersion    string `json:"agentVersion"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Platform        string `json:"platform"`
}

// AuthResponsePayload is returned by the Relay after verifying the Connector's challenge-response signature.
type AuthResponsePayload struct {
	Authenticated        bool   `json:"authenticated"`
	SessionID            string `json:"sessionId,omitempty"`
	ConnectorID          string `json:"connectorId,omitempty"`
	OrganizationID       string `json:"organizationId,omitempty"`
	HeartbeatIntervalSec int    `json:"heartbeatIntervalSec,omitempty"`
	HeartbeatTimeoutSec  int    `json:"heartbeatTimeoutSec,omitempty"`
	ErrorCode            string `json:"errorCode,omitempty"`
	Message              string `json:"message,omitempty"`
}

// RegisterConfirmPayload confirms active tunnel routes bound to the authenticated connector session.
type RegisterConfirmPayload struct {
	SessionID      string              `json:"sessionId"`
	ConnectorID    string              `json:"connectorId"`
	OrganizationID string              `json:"organizationId"`
	ActiveRoutes   []TunnelRouteConfig `json:"activeRoutes"`
	ConfirmedAt    string              `json:"confirmedAt"`
}

// TunnelRouteConfig describes an active tunnel route assigned to a connector.
type TunnelRouteConfig struct {
	TunnelID       string `json:"tunnelId"`
	TunnelName     string `json:"tunnelName"`
	OrganizationID string `json:"organizationId"`
	ConnectorID    string `json:"connectorId"`
	Hostname       string `json:"hostname"`
	Protocol       string `json:"protocol"`
	LocalOrigin    string `json:"localOrigin"`
	ServiceAddress string `json:"serviceAddress"`
	ServicePort    int    `json:"servicePort"`
	ServicePath    string `json:"servicePath"`
	DesiredState   string `json:"desiredState"`
	Enabled        bool   `json:"enabled"`
}

// ConfigSyncPayload pushes updated tunnel assignments from the Relay / Control Plane to the Connector Agent.
type ConfigSyncPayload struct {
	Revision       int64               `json:"revision"`
	OrganizationID string              `json:"organizationId"`
	ConnectorID    string              `json:"connectorId"`
	Tunnels        []TunnelRouteConfig `json:"tunnels"`
	SyncedAt       string              `json:"syncedAt"`
}

// TunnelCommandPayload instructs a connector to start, stop, or restart forwarding for a specific tunnel.
type TunnelCommandPayload struct {
	Command        string             `json:"command"` // "start" | "stop" | "restart"
	TunnelID       string             `json:"tunnelId"`
	OrganizationID string             `json:"organizationId"`
	Route          *TunnelRouteConfig `json:"route,omitempty"`
	IssuedAt       string             `json:"issuedAt"`
}

// HeartbeatPingPayload is sent periodically between Connector and Relay.
type HeartbeatPingPayload struct {
	Sequence      uint64 `json:"sequence"`
	ConnectorID   string `json:"connectorId"`
	ActiveTunnels int    `json:"activeTunnels"`
	ActiveStreams int    `json:"activeStreams"`
	SentAt        string `json:"sentAt"`
}

// HeartbeatPongPayload acknowledges a HeartbeatPingPayload.
type HeartbeatPongPayload struct {
	Sequence   uint64 `json:"sequence"`
	ServerTime string `json:"serverTime"`
	Status     string `json:"status"`
}

// HTTPRequestPayload carries a normalized inbound HTTP request from the Public Relay to the Connector Agent.
type HTTPRequestPayload struct {
	RequestID       string              `json:"requestId"`
	TunnelID        string              `json:"tunnelId"`
	OrganizationID  string              `json:"organizationId"`
	Hostname        string              `json:"hostname"`
	Method          string              `json:"method"`
	Path            string              `json:"path"`
	RawQuery        string              `json:"rawQuery,omitempty"`
	Headers         map[string][]string `json:"headers,omitempty"`
	Body            []byte              `json:"body,omitempty"`
	RemoteAddr      string              `json:"remoteAddr"`
	ForwardedProto  string              `json:"forwardedProto"`
	TimeoutMs       int                 `json:"timeoutMs"`
}

// HTTPResponsePayload carries the local origin HTTP response from the Connector Agent back to the Public Relay.
type HTTPResponsePayload struct {
	RequestID   string              `json:"requestId"`
	TunnelID    string              `json:"tunnelId"`
	StatusCode  int                 `json:"statusCode"`
	Headers     map[string][]string `json:"headers,omitempty"`
	Body        []byte              `json:"body,omitempty"`
	LatencyMs   int64               `json:"latencyMs"`
	ErrorCode   string              `json:"errorCode,omitempty"`
	ErrorDetail string              `json:"errorDetail,omitempty"`
}

// WSUpgradeRequestPayload initiates a WebSocket upgrade stream between Relay and Connector Agent.
type WSUpgradeRequestPayload struct {
	StreamID       string              `json:"streamId"`
	RequestID      string              `json:"requestId"`
	TunnelID       string              `json:"tunnelId"`
	OrganizationID string              `json:"organizationId"`
	Hostname       string              `json:"hostname"`
	Path           string              `json:"path"`
	RawQuery       string              `json:"rawQuery,omitempty"`
	Headers        map[string][]string `json:"headers,omitempty"`
	Subprotocols   []string            `json:"subprotocols,omitempty"`
	RemoteAddr     string              `json:"remoteAddr"`
}

// WSUpgradeResponsePayload reports whether the local origin accepted the WebSocket upgrade.
type WSUpgradeResponsePayload struct {
	StreamID     string              `json:"streamId"`
	RequestID    string              `json:"requestId"`
	TunnelID     string              `json:"tunnelId"`
	Accepted     bool                `json:"accepted"`
	StatusCode   int                 `json:"statusCode"`
	Subprotocol  string              `json:"subprotocol,omitempty"`
	Headers      map[string][]string `json:"headers,omitempty"`
	ErrorCode    string              `json:"errorCode,omitempty"`
	ErrorMessage string              `json:"errorMessage,omitempty"`
}

// WSFramePayload carries a single bidirectional WebSocket frame over an established StreamID.
type WSFramePayload struct {
	StreamID    string `json:"streamId"`
	TunnelID    string `json:"tunnelId"`
	MessageType int    `json:"messageType"` // 1=Text, 2=Binary, 8=Close, 9=Ping, 10=Pong
	Data        []byte `json:"data,omitempty"`
}

// WSClosePayload signals clean or error termination of a WebSocket stream.
type WSClosePayload struct {
	StreamID  string `json:"streamId"`
	TunnelID  string `json:"tunnelId"`
	CloseCode int    `json:"closeCode"`
	Reason    string `json:"reason,omitempty"`
}

// ErrorPayload represents a structured protocol-level or stream-level error.
type ErrorPayload struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"requestId,omitempty"`
	StreamID  string `json:"streamId,omitempty"`
	Fatal     bool   `json:"fatal"`
}

// GracefulClosePayload notifies the peer that the session is shutting down cleanly.
type GracefulClosePayload struct {
	SessionID string `json:"sessionId"`
	Reason    string `json:"reason"`
	ClosedAt  string `json:"closedAt"`
}

var knownMessageTypes = map[MessageType]bool{
	MsgAuthChallenge:     true,
	MsgAuthRequest:       true,
	MsgAuthResponse:      true,
	MsgRegisterConfirm:   true,
	MsgHeartbeatPing:     true,
	MsgHeartbeatPong:     true,
	MsgConfigSync:        true,
	MsgTunnelCommand:     true,
	MsgHTTPRequest:       true,
	MsgHTTPResponse:      true,
	MsgWSUpgradeRequest:  true,
	MsgWSUpgradeResponse: true,
	MsgWSFrame:           true,
	MsgWSClose:           true,
	MsgError:             true,
	MsgGracefulClose:     true,
}

// IsValidMessageType returns true if msgType is part of the mql-tunnel/v1 specification.
func IsValidMessageType(msgType MessageType) bool {
	return knownMessageTypes[msgType]
}

// NewEnvelope constructs a versioned protocol Envelope marshaling payload as JSON.
func NewEnvelope(msgType MessageType, requestID, streamID, orgID, connectorID, tunnelID string, payload any) (Envelope, error) {
	if !IsValidMessageType(msgType) {
		return Envelope{}, fmt.Errorf("%w: %s", ErrUnknownMessageType, msgType)
	}
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Envelope{}, fmt.Errorf("protocol: failed to marshal payload: %w", err)
		}
		raw = b
	}
	return Envelope{
		Version:        ProtocolVersion,
		Type:           msgType,
		RequestID:      requestID,
		StreamID:       streamID,
		OrganizationID: orgID,
		ConnectorID:    connectorID,
		TunnelID:       tunnelID,
		SentAt:         time.Now().UTC().Format(time.RFC3339Nano),
		Payload:        raw,
	}, nil
}

// DecodePayload unmarshals an Envelope's JSON payload into target.
func (e Envelope) DecodePayload(target any) error {
	if len(e.Payload) == 0 {
		return ErrEmptyFrame
	}
	if err := json.Unmarshal(e.Payload, target); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedEnvelope, err)
	}
	return nil
}

// WriteFrame serializes env with a 4-byte magic prefix ("MQL1") and a 4-byte big-endian length header.
func WriteFrame(w io.Writer, env Envelope, maxFrameBytes int) error {
	if maxFrameBytes <= 0 {
		maxFrameBytes = MaxDataFrameBytes
	}
	if env.Version == "" {
		env.Version = ProtocolVersion
	}
	if env.SentAt == "" {
		env.SentAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if !IsValidMessageType(env.Type) {
		return fmt.Errorf("%w: %s", ErrUnknownMessageType, env.Type)
	}

	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("protocol: marshal envelope: %w", err)
	}
	if len(body) == 0 {
		return ErrEmptyFrame
	}
	if len(body) > maxFrameBytes {
		return fmt.Errorf("%w: %d bytes > limit %d", ErrFrameTooLarge, len(body), maxFrameBytes)
	}

	header := make([]byte, 8)
	copy(header[0:4], []byte(FrameMagic))
	binary.BigEndian.PutUint32(header[4:8], uint32(len(body)))

	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

// ReadFrame reads a magic-prefixed, length-framed Envelope from r, enforcing maxFrameBytes before allocation.
func ReadFrame(r io.Reader, maxFrameBytes int) (Envelope, error) {
	if maxFrameBytes <= 0 {
		maxFrameBytes = MaxDataFrameBytes
	}

	header := make([]byte, 8)
	if _, err := io.ReadFull(r, header); err != nil {
		return Envelope{}, err
	}
	if string(header[0:4]) != FrameMagic {
		return Envelope{}, ErrInvalidMagic
	}

	frameLen := int(binary.BigEndian.Uint32(header[4:8]))
	if frameLen <= 0 {
		return Envelope{}, ErrEmptyFrame
	}
	if frameLen > maxFrameBytes {
		return Envelope{}, fmt.Errorf("%w: %d bytes > limit %d", ErrFrameTooLarge, frameLen, maxFrameBytes)
	}

	buf := make([]byte, frameLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Envelope{}, err
	}

	var env Envelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return Envelope{}, fmt.Errorf("%w: %v", ErrMalformedEnvelope, err)
	}
	if env.Version != ProtocolVersion {
		return Envelope{}, fmt.Errorf("%w: %q", ErrUnsupportedProtocol, env.Version)
	}
	if !IsValidMessageType(env.Type) {
		return Envelope{}, fmt.Errorf("%w: %q", ErrUnknownMessageType, env.Type)
	}
	return env, nil
}

// hopByHopHeaders lists RFC 7230 Section 6.1 hop-by-hop headers that must never be forwarded across proxy boundaries.
var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// IsHopByHopHeader returns true if headerName is a standard hop-by-hop HTTP header.
func IsHopByHopHeader(headerName string) bool {
	canon := http.CanonicalHeaderKey(strings.TrimSpace(headerName))
	return hopByHopHeaders[canon]
}

// FilterHopByHopHeaders returns a sanitized deep copy of HTTP headers with all hop-by-hop headers
// (including any custom headers named in the Connection header) removed.
func FilterHopByHopHeaders(src http.Header) map[string][]string {
	customDrop := make(map[string]bool)
	for _, connVal := range src.Values("Connection") {
		for _, token := range strings.Split(connVal, ",") {
			t := http.CanonicalHeaderKey(strings.TrimSpace(token))
			if t != "" {
				customDrop[t] = true
			}
		}
	}

	out := make(map[string][]string, len(src))
	for k, vals := range src {
		canon := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if hopByHopHeaders[canon] || customDrop[canon] {
			continue
		}
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[canon] = copied
	}
	return out
}

// FilterWSUpgradeHeaders returns safe request headers to forward when dialing a local WebSocket origin,
// removing hop-by-hop and Sec-WebSocket-* handshake headers that gorilla/websocket regenerates.
func FilterWSUpgradeHeaders(src map[string][]string) http.Header {
	out := make(http.Header)
	for k, vals := range src {
		canon := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if hopByHopHeaders[canon] {
			continue
		}
		lower := strings.ToLower(canon)
		if strings.HasPrefix(lower, "sec-websocket-") || lower == "host" {
			continue
		}
		for _, v := range vals {
			out.Add(canon, v)
		}
	}
	return out
}

// ComputeBackoffWithJitter computes exponential backoff (base * 2^attempt) capped at maxDelay,
// plus cryptographic random jitter in [0, base/2] to prevent reconnect thundering herds.
func ComputeBackoffWithJitter(attempt int, baseDelay, maxDelay time.Duration) time.Duration {
	if baseDelay <= 0 {
		baseDelay = 500 * time.Millisecond
	}
	if maxDelay <= 0 {
		maxDelay = 30 * time.Second
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 10 {
		attempt = 10
	}

	backoff := baseDelay * time.Duration(1<<uint(attempt))
	if backoff > maxDelay || backoff <= 0 {
		backoff = maxDelay
	}

	jitterRange := int64(baseDelay / 2)
	if jitterRange > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(jitterRange)); err == nil {
			backoff += time.Duration(n.Int64())
		}
	}
	if backoff > maxDelay {
		backoff = maxDelay
	}
	return backoff
}
