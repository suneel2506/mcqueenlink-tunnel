package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/agentauth"
	"github.com/mcqueenlink/tunnel/backend/internal/forwarder"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
	"github.com/mcqueenlink/tunnel/backend/internal/transport"
	"github.com/mcqueenlink/tunnel/backend/internal/version"
)

const (
	DefaultAgentVersion          = "1.0.0-phase10"
	DefaultMaxConcurrentForwards = 256
	DefaultHeartbeatTimeout      = 90 * time.Second
)

// Config defines the runtime configuration for a Connector Agent (mcqueenlink-agent).
type Config struct {
	OrganizationID        string
	ConnectorID           string
	EnrollmentToken       string
	AgentToken            string
	CredentialsFilePath   string
	ControlAPIURL         string
	RelayAddr             string
	HealthListenAddr      string
	Dialer                transport.Dialer
	TLSConfig             transport.TLS13Config
	AgentVersion          string
	Hostname              string
	OS                    string
	Arch                  string
	Platform              string
	HeartbeatInterval     time.Duration
	HeartbeatTimeout      time.Duration
	ReconnectBaseBackoff  time.Duration
	ReconnectMaxBackoff   time.Duration
	MaxConcurrentForwards int
	MaxBodyBytes          int64
	MaxWSFrameBytes       int64
	Logger                *slog.Logger
}

// Agent manages the persistent outbound TLS 1.3 session from a user's machine to the Public Relay,
// synchronizes tunnel routes, and forwards HTTP and WebSocket traffic to local services.
type Agent struct {
	cfg          Config
	dialer       transport.Dialer
	fwd          *forwarder.Forwarder
	httpCli      *http.Client
	logger       *slog.Logger
	forwardSem   chan struct{}
	inFlightWG   sync.WaitGroup
	healthServer *http.Server

	mu               sync.RWMutex
	session          transport.Session
	sessionID        string
	connected        bool
	routesByTunnel   map[string]protocol.TunnelRouteConfig
	hbSeq            uint64
	reconnectCount   int64
	lastPongUnixNano int64

	stopOnce sync.Once
	stopCh   chan struct{}
}

// NewAgent initializes a Connector Agent instance.
func NewAgent(cfg Config) *Agent {
	if strings.TrimSpace(cfg.AgentVersion) == "" {
		if version.Version != "" {
			cfg.AgentVersion = version.Version
		} else {
			cfg.AgentVersion = DefaultAgentVersion
		}
	}
	if strings.TrimSpace(cfg.Hostname) == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			cfg.Hostname = strings.TrimSpace(h)
		} else {
			cfg.Hostname = "mcqueenlink-host"
		}
	}
	if strings.TrimSpace(cfg.OS) == "" {
		if strings.EqualFold(runtime.GOOS, "windows") {
			cfg.OS = "Windows"
		} else {
			cfg.OS = "Linux"
		}
	}
	if strings.TrimSpace(cfg.Arch) == "" {
		cfg.Arch = runtime.GOARCH
	}
	if strings.TrimSpace(cfg.Platform) == "" {
		cfg.Platform = strings.ToLower(cfg.OS) + "-" + cfg.Arch
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 25 * time.Second
	}
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = DefaultHeartbeatTimeout
	}
	if cfg.ReconnectBaseBackoff <= 0 {
		cfg.ReconnectBaseBackoff = 250 * time.Millisecond
	}
	if cfg.ReconnectMaxBackoff <= 0 {
		cfg.ReconnectMaxBackoff = 15 * time.Second
	}
	if cfg.MaxConcurrentForwards <= 0 {
		cfg.MaxConcurrentForwards = DefaultMaxConcurrentForwards
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	dialer := cfg.Dialer
	if dialer == nil {
		dialer = transport.NewTLS13Dialer(cfg.TLSConfig)
	}

	return &Agent{
		cfg:            cfg,
		dialer:         dialer,
		fwd:            forwarder.New(cfg.MaxBodyBytes, cfg.MaxWSFrameBytes),
		httpCli:        &http.Client{Timeout: 10 * time.Second},
		logger:         logger,
		forwardSem:     make(chan struct{}, cfg.MaxConcurrentForwards),
		routesByTunnel: make(map[string]protocol.TunnelRouteConfig),
		stopCh:         make(chan struct{}),
	}
}

// Enroll exchanges a single-use EnrollmentToken with the Control Plane API (/api/v1/agent/enroll)
// for a persistent AgentToken and optionally saves it with 0600 permissions to CredentialsFilePath.
func (a *Agent) Enroll(ctx context.Context) (*models.AgentEnrollResponse, error) {
	if strings.TrimSpace(a.cfg.ControlAPIURL) == "" {
		return nil, errors.New("connector: ControlAPIURL is required for enrollment")
	}
	if strings.TrimSpace(a.cfg.EnrollmentToken) == "" {
		return nil, errors.New("connector: EnrollmentToken is required for enrollment")
	}

	reqBody := models.AgentEnrollRequest{
		EnrollmentToken: a.cfg.EnrollmentToken,
		OrganizationID:  a.cfg.OrganizationID,
		ConnectorID:     a.cfg.ConnectorID,
		Version:         a.cfg.AgentVersion,
		Hostname:        a.cfg.Hostname,
	}
	rawJSON, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(a.cfg.ControlAPIURL, "/") + "/api/v1/agent/enroll"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawJSON))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+a.cfg.EnrollmentToken)
	if a.cfg.OrganizationID != "" {
		httpReq.Header.Set("X-Organization-Id", a.cfg.OrganizationID)
	}

	resp, err := a.httpCli.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("connector: enrollment request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("connector: enrollment rejected with status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var envelope struct {
		Data models.AgentEnrollResponse `json:"data"`
	}
	if err := json.Unmarshal(respBytes, &envelope); err != nil {
		return nil, fmt.Errorf("connector: decode enrollment response: %w", err)
	}

	a.mu.Lock()
	a.cfg.AgentToken = envelope.Data.AgentToken
	if envelope.Data.Connector.ID != "" {
		a.cfg.ConnectorID = envelope.Data.Connector.ID
	}
	if envelope.Data.Connector.OrganizationID != "" {
		a.cfg.OrganizationID = envelope.Data.Connector.OrganizationID
	}
	credPath := strings.TrimSpace(a.cfg.CredentialsFilePath)
	a.mu.Unlock()

	if credPath != "" {
		err := agentauth.SaveAgentCredentials(credPath, agentauth.StoredAgentCredentials{
			OrganizationID: a.cfg.OrganizationID,
			ConnectorID:    a.cfg.ConnectorID,
			TokenPrefix:    envelope.Data.TokenPrefix,
			AgentToken:     envelope.Data.AgentToken,
			ControlAPIURL:  a.cfg.ControlAPIURL,
			RelayAddress:   a.cfg.RelayAddr,
			EnrolledAt:     time.Now().UTC().Format(time.RFC3339),
		})
		if err != nil {
			return nil, err
		}
	}

	return &envelope.Data, nil
}

// SetRoutes updates the connector's local tunnel route table directly.
func (a *Agent) SetRoutes(routes []protocol.TunnelRouteConfig) {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := make(map[string]protocol.TunnelRouteConfig, len(routes))
	for _, r := range routes {
		if r.TunnelID != "" {
			next[r.TunnelID] = r
		}
	}
	a.routesByTunnel = next
}

// ActiveRoutes returns a snapshot of the connector's currently synchronized tunnel routes.
func (a *Agent) ActiveRoutes() []protocol.TunnelRouteConfig {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]protocol.TunnelRouteConfig, 0, len(a.routesByTunnel))
	for _, r := range a.routesByTunnel {
		out = append(out, r)
	}
	return out
}

// IsConnected returns true when the connector has an active authenticated session with the Public Relay.
func (a *Agent) IsConnected() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.connected && a.session != nil
}

// ReconnectCount returns how many times the connector has re-established a session after disconnect.
func (a *Agent) ReconnectCount() int64 {
	return atomic.LoadInt64(&a.reconnectCount)
}

// ConnectOnce establishes and authenticates a single TLS 1.3 session to the Public Relay, returning an error if authentication fails.
func (a *Agent) ConnectOnce(ctx context.Context) (transport.Session, error) {
	a.mu.RLock()
	token := strings.TrimSpace(a.cfg.AgentToken)
	connectorID := strings.TrimSpace(a.cfg.ConnectorID)
	orgID := strings.TrimSpace(a.cfg.OrganizationID)
	relayAddr := strings.TrimSpace(a.cfg.RelayAddr)
	a.mu.RUnlock()

	if token == "" && strings.TrimSpace(a.cfg.CredentialsFilePath) != "" {
		if creds, err := agentauth.LoadAgentCredentials(a.cfg.CredentialsFilePath); err == nil {
			token = creds.AgentToken
			if connectorID == "" {
				connectorID = creds.ConnectorID
			}
			if orgID == "" {
				orgID = creds.OrganizationID
			}
			a.mu.Lock()
			a.cfg.AgentToken = token
			a.cfg.ConnectorID = connectorID
			a.cfg.OrganizationID = orgID
			a.mu.Unlock()
		}
	}
	if token == "" {
		return nil, agentauth.ErrMissingCredentials
	}
	if relayAddr == "" {
		return nil, errors.New("connector: RelayAddr is required")
	}

	sess, err := a.dialer.Dial(ctx, relayAddr)
	if err != nil {
		return nil, err
	}

	// Step 1: Read AuthChallenge from Relay
	challengeEnv, err := sess.Receive(protocol.MaxControlFrameBytes)
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("connector: read challenge failed: %w", err)
	}
	if challengeEnv.Type != protocol.MsgAuthChallenge {
		_ = sess.Close()
		return nil, fmt.Errorf("connector: unexpected initial message %s", challengeEnv.Type)
	}
	var challenge protocol.AuthChallengePayload
	if err := challengeEnv.DecodePayload(&challenge); err != nil {
		_ = sess.Close()
		return nil, err
	}

	// Step 2: Send signed replay-resistant AuthRequest
	authPayload, err := agentauth.BuildAuthRequest(
		token,
		connectorID,
		orgID,
		challenge.ChallengeNonce,
		a.cfg.AgentVersion,
		a.cfg.Hostname,
		a.cfg.OS,
		a.cfg.Arch,
		a.cfg.Platform,
		time.Now().UTC(),
	)
	if err != nil {
		_ = sess.Close()
		return nil, err
	}

	authEnv, err := protocol.NewEnvelope(
		protocol.MsgAuthRequest,
		"auth_1",
		"",
		orgID,
		connectorID,
		"",
		authPayload,
	)
	if err != nil || sess.Send(authEnv) != nil {
		_ = sess.Close()
		return nil, errors.New("connector: send auth request failed")
	}

	// Step 3: Read AuthResponse
	respEnv, err := sess.Receive(protocol.MaxControlFrameBytes)
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("connector: read auth response failed: %w", err)
	}
	if respEnv.Type != protocol.MsgAuthResponse {
		_ = sess.Close()
		return nil, fmt.Errorf("connector: unexpected auth response type %s", respEnv.Type)
	}
	var authResp protocol.AuthResponsePayload
	if err := respEnv.DecodePayload(&authResp); err != nil {
		_ = sess.Close()
		return nil, err
	}
	if !authResp.Authenticated {
		_ = sess.Close()
		return nil, fmt.Errorf("connector: relay authentication rejected (%s): %s", authResp.ErrorCode, authResp.Message)
	}

	a.mu.Lock()
	a.session = sess
	a.sessionID = authResp.SessionID
	a.connected = true
	if authResp.HeartbeatTimeoutSec > 0 && a.cfg.HeartbeatTimeout == DefaultHeartbeatTimeout {
		a.cfg.HeartbeatTimeout = time.Duration(authResp.HeartbeatTimeoutSec) * time.Second
	}
	a.mu.Unlock()
	atomic.StoreInt64(&a.lastPongUnixNano, time.Now().UTC().UnixNano())

	return sess, nil
}

// StartHealthServer binds an optional local HTTP diagnostics listener (/healthz and /status) when HealthListenAddr is set.
func (a *Agent) StartHealthServer() error {
	addr := strings.TrimSpace(a.cfg.HealthListenAddr)
	if addr == "" {
		return nil
	}
	mux := http.NewServeMux()
	handler := func(w http.ResponseWriter, _ *http.Request) {
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		a.mu.RLock()
		connected := a.connected && a.session != nil
		sessID := a.sessionID
		routeCount := len(a.routesByTunnel)
		orgID := a.cfg.OrganizationID
		connID := a.cfg.ConnectorID
		a.mu.RUnlock()

		statusLabel := "Operational"
		httpCode := http.StatusOK
		if !connected {
			statusLabel = "Offline"
			httpCode = http.StatusServiceUnavailable
		}
		lastPong := ""
		if ns := atomic.LoadInt64(&a.lastPongUnixNano); ns > 0 {
			lastPong = time.Unix(0, ns).UTC().Format(time.RFC3339)
		}
		vInfo := version.Get("mcqueenlink-agent")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(httpCode)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":                statusLabel,
			"connected":             connected,
			"sessionId":             sessID,
			"connectorId":           connID,
			"organizationId":        orgID,
			"version":               vInfo.Version,
			"gitCommit":             vInfo.GitCommit,
			"buildTime":             vInfo.BuildTime,
			"activeRoutes":          routeCount,
			"inFlightForwards":      len(a.forwardSem),
			"maxConcurrentForwards": a.cfg.MaxConcurrentForwards,
			"reconnectCount":        atomic.LoadInt64(&a.reconnectCount),
			"lastPongAt":            lastPong,
			"goroutines":            runtime.NumGoroutine(),
			"heapAllocBytes":        mem.HeapAlloc,
			"checkedAt":             time.Now().UTC().Format(time.RFC3339),
		})
	}
	mux.HandleFunc("/healthz", handler)
	mux.HandleFunc("/status", handler)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	a.mu.Lock()
	a.healthServer = srv
	a.mu.Unlock()
	go func() {
		_ = srv.ListenAndServe()
	}()
	return nil
}

// Run maintains a persistent connection to the Public Relay, automatically reconnecting with exponential backoff and jitter
// whenever the network link drops, unless the credential has been permanently revoked.
func (a *Agent) Run(ctx context.Context) error {
	_ = a.StartHealthServer()
	if strings.TrimSpace(a.cfg.AgentToken) == "" && strings.TrimSpace(a.cfg.EnrollmentToken) != "" && strings.TrimSpace(a.cfg.ControlAPIURL) != "" {
		if _, err := a.Enroll(ctx); err != nil {
			return err
		}
	}

	attempt := 0
	for {
		select {
		case <-a.stopCh:
			return nil
		case <-ctx.Done():
			return nil
		default:
		}

		sess, err := a.ConnectOnce(ctx)
		if err != nil {
			if strings.Contains(err.Error(), "CONNECTOR_REVOKED") {
				return err
			}
			delay := protocol.ComputeBackoffWithJitter(attempt, a.cfg.ReconnectBaseBackoff, a.cfg.ReconnectMaxBackoff)
			attempt++
			select {
			case <-time.After(delay):
				continue
			case <-a.stopCh:
				return nil
			case <-ctx.Done():
				return nil
			}
		}

		if attempt > 0 {
			atomic.AddInt64(&a.reconnectCount, 1)
		}
		attempt = 0

		a.serveSession(ctx, sess)

		a.mu.Lock()
		a.connected = false
		a.session = nil
		a.mu.Unlock()
		a.fwd.CloseAll()

		select {
		case <-a.stopCh:
			return nil
		case <-ctx.Done():
			return nil
		default:
		}

		delay := protocol.ComputeBackoffWithJitter(attempt, a.cfg.ReconnectBaseBackoff, a.cfg.ReconnectMaxBackoff)
		attempt++
		select {
		case <-time.After(delay):
		case <-a.stopCh:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

func (a *Agent) serveSession(ctx context.Context, sess transport.Session) {
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Spawn periodic heartbeat loop
	go a.heartbeatLoop(sessCtx, sess)

	for {
		env, err := sess.Receive(protocol.MaxDataFrameBytes)
		if err != nil {
			return
		}
		atomic.StoreInt64(&a.lastPongUnixNano, time.Now().UTC().UnixNano())

		switch env.Type {
		case protocol.MsgRegisterConfirm:
			var reg protocol.RegisterConfirmPayload
			if err := env.DecodePayload(&reg); err == nil {
				a.SetRoutes(reg.ActiveRoutes)
			}

		case protocol.MsgConfigSync:
			var syncMsg protocol.ConfigSyncPayload
			if err := env.DecodePayload(&syncMsg); err == nil {
				a.SetRoutes(syncMsg.Tunnels)
			}

		case protocol.MsgTunnelCommand:
			var cmd protocol.TunnelCommandPayload
			if err := env.DecodePayload(&cmd); err == nil {
				a.applyTunnelCommand(cmd)
			}

		case protocol.MsgHTTPRequest:
			var req protocol.HTTPRequestPayload
			if err := env.DecodePayload(&req); err == nil {
				go a.handleHTTPForward(sessCtx, sess, req)
			}

		case protocol.MsgWSUpgradeRequest:
			var wsReq protocol.WSUpgradeRequestPayload
			if err := env.DecodePayload(&wsReq); err == nil {
				go a.handleWSUpgrade(sessCtx, sess, wsReq)
			}

		case protocol.MsgWSFrame:
			var frame protocol.WSFramePayload
			if err := env.DecodePayload(&frame); err == nil {
				_ = a.fwd.DeliverWSFrame(frame)
			}

		case protocol.MsgWSClose:
			var closeMsg protocol.WSClosePayload
			if err := env.DecodePayload(&closeMsg); err == nil {
				a.fwd.CloseWebSocketStream(closeMsg.StreamID, closeMsg.CloseCode, closeMsg.Reason)
			}

		case protocol.MsgHeartbeatPong:
			atomic.StoreInt64(&a.lastPongUnixNano, time.Now().UTC().UnixNano())

		case protocol.MsgGracefulClose:
			return
		}
	}
}

func (a *Agent) applyTunnelCommand(cmd protocol.TunnelCommandPayload) {
	a.mu.Lock()
	defer a.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(cmd.Command)) {
	case "stop":
		if r, ok := a.routesByTunnel[cmd.TunnelID]; ok {
			r.Enabled = false
			r.DesiredState = "stopped"
			a.routesByTunnel[cmd.TunnelID] = r
		}
	case "start", "restart":
		if cmd.Route != nil {
			r := *cmd.Route
			r.Enabled = true
			r.DesiredState = "running"
			a.routesByTunnel[cmd.TunnelID] = r
		} else if r, ok := a.routesByTunnel[cmd.TunnelID]; ok {
			r.Enabled = true
			r.DesiredState = "running"
			a.routesByTunnel[cmd.TunnelID] = r
		}
	}
}

func (a *Agent) handleHTTPForward(ctx context.Context, sess transport.Session, req protocol.HTTPRequestPayload) {
	a.mu.RLock()
	route, ok := a.routesByTunnel[req.TunnelID]
	orgID := a.cfg.OrganizationID
	connectorID := a.cfg.ConnectorID
	a.mu.RUnlock()

	select {
	case a.forwardSem <- struct{}{}:
		a.inFlightWG.Add(1)
		defer func() {
			<-a.forwardSem
			a.inFlightWG.Done()
		}()
	default:
		respEnv, err := protocol.NewEnvelope(
			protocol.MsgHTTPResponse,
			req.RequestID,
			"",
			orgID,
			connectorID,
			req.TunnelID,
			protocol.HTTPResponsePayload{
				RequestID:   req.RequestID,
				TunnelID:    req.TunnelID,
				StatusCode:  http.StatusServiceUnavailable,
				ErrorCode:   "AGENT_BACKPRESSURE_LIMIT",
				ErrorDetail: "Connector agent reached maximum concurrent forward limit.",
			},
		)
		if err == nil {
			_ = sess.Send(respEnv)
		}
		return
	}

	var resp protocol.HTTPResponsePayload
	if !ok {
		resp = protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  http.StatusBadGateway,
			ErrorCode:   "ROUTE_NOT_CONFIGURED_ON_AGENT",
			ErrorDetail: "Connector agent does not have an active route for tunnel " + req.TunnelID,
		}
	} else {
		resp = a.fwd.ForwardHTTP(ctx, route, req)
	}

	respEnv, err := protocol.NewEnvelope(
		protocol.MsgHTTPResponse,
		req.RequestID,
		"",
		orgID,
		connectorID,
		req.TunnelID,
		resp,
	)
	if err == nil {
		_ = sess.Send(respEnv)
	}
}

func (a *Agent) handleWSUpgrade(ctx context.Context, sess transport.Session, req protocol.WSUpgradeRequestPayload) {
	a.mu.RLock()
	route, ok := a.routesByTunnel[req.TunnelID]
	orgID := a.cfg.OrganizationID
	connectorID := a.cfg.ConnectorID
	a.mu.RUnlock()

	select {
	case a.forwardSem <- struct{}{}:
		a.inFlightWG.Add(1)
		defer func() {
			<-a.forwardSem
			a.inFlightWG.Done()
		}()
	default:
		respEnv, err := protocol.NewEnvelope(
			protocol.MsgWSUpgradeResponse,
			req.RequestID,
			req.StreamID,
			orgID,
			connectorID,
			req.TunnelID,
			protocol.WSUpgradeResponsePayload{
				StreamID:     req.StreamID,
				RequestID:    req.RequestID,
				TunnelID:     req.TunnelID,
				Accepted:     false,
				StatusCode:   http.StatusServiceUnavailable,
				ErrorCode:    "AGENT_BACKPRESSURE_LIMIT",
				ErrorMessage: "Connector agent reached maximum concurrent forward limit.",
			},
		)
		if err == nil {
			_ = sess.Send(respEnv)
		}
		return
	}

	var resp protocol.WSUpgradeResponsePayload
	if !ok {
		resp = protocol.WSUpgradeResponsePayload{
			StreamID:     req.StreamID,
			RequestID:    req.RequestID,
			TunnelID:     req.TunnelID,
			Accepted:     false,
			StatusCode:   http.StatusBadGateway,
			ErrorCode:    "ROUTE_NOT_CONFIGURED_ON_AGENT",
			ErrorMessage: "Connector agent does not have an active route for tunnel " + req.TunnelID,
		}
	} else {
		resp = a.fwd.OpenWebSocket(ctx, sess, route, req)
	}

	respEnv, err := protocol.NewEnvelope(
		protocol.MsgWSUpgradeResponse,
		req.RequestID,
		req.StreamID,
		orgID,
		connectorID,
		req.TunnelID,
		resp,
	)
	if err == nil {
		_ = sess.Send(respEnv)
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context, sess transport.Session) {
	ticker := time.NewTicker(a.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-a.stopCh:
			return
		case <-ticker.C:
			// Check whether the relay connection has exceeded HeartbeatTimeout without a pong/frame
			if lastNS := atomic.LoadInt64(&a.lastPongUnixNano); lastNS > 0 && a.cfg.HeartbeatTimeout > 0 {
				if time.Since(time.Unix(0, lastNS)) > a.cfg.HeartbeatTimeout {
					a.logger.Warn("connector heartbeat pong timeout exceeded; closing session to trigger reconnect")
					_ = sess.Close()
					return
				}
			}

			seq := atomic.AddUint64(&a.hbSeq, 1)
			a.mu.RLock()
			routeCount := len(a.routesByTunnel)
			orgID := a.cfg.OrganizationID
			connectorID := a.cfg.ConnectorID
			a.mu.RUnlock()

			pingEnv, err := protocol.NewEnvelope(
				protocol.MsgHeartbeatPing,
				fmt.Sprintf("hb_%d", seq),
				"",
				orgID,
				connectorID,
				"",
				protocol.HeartbeatPingPayload{
					Sequence:      seq,
					ConnectorID:   connectorID,
					ActiveTunnels: routeCount,
					ActiveStreams: sess.ActiveStreamCount(),
					SentAt:        time.Now().UTC().Format(time.RFC3339Nano),
				},
			)
			if err == nil {
				if sendErr := sess.Send(pingEnv); sendErr != nil {
					return
				}
			}
		}
	}
}

// Shutdown drains in-flight requests up to 5 seconds, sends a graceful close notification to the Relay,
// closes all active WebSocket streams, and stops the agent loop.
func (a *Agent) Shutdown() error {
	a.stopOnce.Do(func() {
		close(a.stopCh)
	})

	// Wait up to 5s for in-flight HTTP forwards to complete before tearing down transport
	drainedCh := make(chan struct{})
	go func() {
		a.inFlightWG.Wait()
		close(drainedCh)
	}()
	select {
	case <-drainedCh:
	case <-time.After(5 * time.Second):
	}

	a.fwd.CloseAll()

	a.mu.Lock()
	sess := a.session
	sessID := a.sessionID
	orgID := a.cfg.OrganizationID
	connectorID := a.cfg.ConnectorID
	healthSrv := a.healthServer
	a.session = nil
	a.connected = false
	a.healthServer = nil
	a.mu.Unlock()

	if healthSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = healthSrv.Shutdown(ctx)
		cancel()
	}

	if sess != nil {
		closeEnv, err := protocol.NewEnvelope(
			protocol.MsgGracefulClose,
			"",
			"",
			orgID,
			connectorID,
			"",
			protocol.GracefulClosePayload{
				SessionID: sessID,
				Reason:    "connector agent shutting down",
				ClosedAt:  time.Now().UTC().Format(time.RFC3339),
			},
		)
		if err == nil {
			_ = sess.Send(closeEnv)
		}
		return sess.Close()
	}
	return nil
}
