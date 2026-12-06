package relay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mcqueenlink/tunnel/backend/internal/agentauth"
	"github.com/mcqueenlink/tunnel/backend/internal/auth"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/observability"
	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/router"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
	"github.com/mcqueenlink/tunnel/backend/internal/transport"
	"github.com/mcqueenlink/tunnel/backend/internal/version"
)

const (
	DefaultMaxTotalSessions      = 1024
	DefaultMaxSessionsPerOrg     = 32
	DefaultMaxTotalTunnels       = 4096
	DefaultMaxTunnelsPerOrg      = 128
	DefaultMaxConcurrentRequests = 2048
	DefaultMaxRateLimitBuckets   = 16384
	DefaultProxyTimeout          = 30 * time.Second
)

// Config defines the runtime configuration for the MCQUEENLINK Public Relay Server.
type Config struct {
	RelayID               string
	HTTPListenAddr        string
	HTTPSListenAddr       string
	AgentListenAddr       string
	AgentTLSConfig        transport.TLS13Config
	DefaultSNICert        *tls.Certificate
	AllowDevEphemeralSNI  bool
	MaxBodyBytes          int64
	MaxWSFrameBytes       int64
	MaxTotalSessions      int
	MaxSessionsPerOrg     int
	MaxTotalTunnels       int
	MaxTunnelsPerOrg      int
	MaxConcurrentRequests int
	MaxRateLimitBuckets   int
	ProxyTimeout          time.Duration
	HeartbeatIntervalSec  int
	HeartbeatTimeoutSec   int
	TrustedProxyCIDRs     []*net.IPNet
	JWTSecret             string
	Logger                *slog.Logger
}

// ConnectorSession tracks an authenticated Connector Agent connection on the Relay.
type ConnectorSession struct {
	SessionID      string
	ConnectorID    string
	OrganizationID string
	ConnectorName  string
	AgentVersion   string
	Hostname       string
	RemoteAddr     string
	ConnectedAt    time.Time
	LastSeenAt     time.Time
	Transport      transport.Session

	mu              sync.Mutex
	pendingHTTP     map[string]chan protocol.HTTPResponsePayload
	pendingWSUpgr   map[string]chan protocol.WSUpgradeResponsePayload
	activeWSStreams map[string]*publicWSBridge
	closed          bool
}

type publicWSBridge struct {
	streamID string
	tunnelID string
	orgID    string
	conn     *websocket.Conn
	writeMu  sync.Mutex
	closedCh chan struct{}
	once     sync.Once
}

func (b *publicWSBridge) writeFrame(msgType int, data []byte) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	_ = b.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return b.conn.WriteMessage(msgType, data)
}

func (b *publicWSBridge) close(code int, reason string) {
	b.once.Do(func() {
		close(b.closedCh)
		b.writeMu.Lock()
		_ = b.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = b.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason))
		b.writeMu.Unlock()
		_ = b.conn.Close()
	})
}

// Server implements the MCQUEENLINK Public Relay:
// - Public HTTP and TLS 1.3 HTTPS ingress with SNI certificate lookup
// - Connector Agent TLS 1.3 listener & replay-resistant challenge-response authentication
// - Hostname routing table with strict organization isolation
// - Phase 7 security policy, IP allowlist/denylist, and sliding-window rate-limit enforcement
// - End-to-end HTTP and WebSocket proxying to connected Connector Agents
// - Phase 8 real traffic measurement and log recording
type Server struct {
	cfg             Config
	store           repositories.Store
	securityService *services.SecurityService
	verifier        *agentauth.Verifier
	routeTable      *router.Table
	metrics         *observability.Collector
	logger          *slog.Logger

	agentListener transport.Listener
	httpListener  net.Listener
	httpsListener net.Listener
	httpServer    *http.Server
	httpsServer   *http.Server

	sessionsMu sync.RWMutex
	// session key is orgID + ":" + connectorID
	sessions map[string]*ConnectorSession

	sniMu    sync.RWMutex
	sniCerts map[string]tls.Certificate

	rateMu      sync.Mutex
	rateWindows map[string][]time.Time

	requestSem chan struct{}

	shutdownOnce sync.Once
	shutdownCh   chan struct{}
}

// NewServer initializes a Public Relay Server backed by store and securityService.
func NewServer(cfg Config, store repositories.Store, securityService *services.SecurityService) *Server {
	if strings.TrimSpace(cfg.RelayID) == "" {
		cfg.RelayID = "rly_" + randomHex(6)
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = protocol.MaxHTTPBodyBytes
	}
	if cfg.MaxWSFrameBytes <= 0 {
		cfg.MaxWSFrameBytes = protocol.MaxWSFrameBytes
	}
	if cfg.MaxTotalSessions <= 0 {
		cfg.MaxTotalSessions = DefaultMaxTotalSessions
	}
	if cfg.MaxSessionsPerOrg <= 0 {
		cfg.MaxSessionsPerOrg = DefaultMaxSessionsPerOrg
	}
	if cfg.MaxTotalTunnels <= 0 {
		cfg.MaxTotalTunnels = DefaultMaxTotalTunnels
	}
	if cfg.MaxTunnelsPerOrg <= 0 {
		cfg.MaxTunnelsPerOrg = DefaultMaxTunnelsPerOrg
	}
	if cfg.MaxConcurrentRequests <= 0 {
		cfg.MaxConcurrentRequests = DefaultMaxConcurrentRequests
	}
	if cfg.MaxRateLimitBuckets <= 0 {
		cfg.MaxRateLimitBuckets = DefaultMaxRateLimitBuckets
	}
	if cfg.ProxyTimeout <= 0 {
		cfg.ProxyTimeout = DefaultProxyTimeout
	}
	if cfg.HeartbeatIntervalSec <= 0 {
		cfg.HeartbeatIntervalSec = 30
	}
	if cfg.HeartbeatTimeoutSec <= 0 {
		cfg.HeartbeatTimeoutSec = 90
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	tMeta := transport.DefaultTransportMetadata(cfg.AgentTLSConfig.DevEphemeralCert)
	collector := observability.NewCollector(cfg.RelayID, tMeta.Mode, tMeta.QUICProductionActive, store)
	collector.SetResourceLimits(cfg.MaxTotalSessions, cfg.MaxConcurrentRequests)

	rt := router.NewTable()
	rt.SetLimits(cfg.MaxTotalTunnels, cfg.MaxTunnelsPerOrg)

	return &Server{
		cfg:             cfg,
		store:           store,
		securityService: securityService,
		verifier:        agentauth.NewVerifier(store),
		routeTable:      rt,
		metrics:         collector,
		logger:          logger,
		sessions:        make(map[string]*ConnectorSession),
		sniCerts:        make(map[string]tls.Certificate),
		rateWindows:     make(map[string][]time.Time),
		requestSem:      make(chan struct{}, cfg.MaxConcurrentRequests),
		shutdownCh:      make(chan struct{}),
	}
}

// RouteTable returns the relay's hostname routing table.
func (s *Server) RouteTable() *router.Table {
	return s.routeTable
}

// Metrics returns the relay's real-time observability collector.
func (s *Server) Metrics() *observability.Collector {
	return s.metrics
}

func isTLSCertificateExpired(cert tls.Certificate, now time.Time) bool {
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			leaf = parsed
		}
	}
	if leaf == nil {
		return false
	}
	return now.UTC().After(leaf.NotAfter)
}

// RegisterSNICertificate binds a validated TLS certificate to a lowercase hostname for TLS 1.3 SNI selection.
func (s *Server) RegisterSNICertificate(hostname string, cert tls.Certificate) {
	norm, err := router.NormalizeHostHeader(hostname)
	if err != nil {
		return
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		if parsed, pErr := x509.ParseCertificate(cert.Certificate[0]); pErr == nil {
			cert.Leaf = parsed
		}
	}
	s.sniMu.Lock()
	s.sniCerts[norm] = cert
	s.sniMu.Unlock()
}

// LoadSNICertificateFromFile loads a PEM-encoded X.509 certificate and private key from disk, verifies it is not expired,
// and registers it for TLS 1.3 SNI hostname selection.
func (s *Server) LoadSNICertificateFromFile(hostname, certFile, keyFile string) error {
	norm, err := router.NormalizeHostHeader(hostname)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("relay: load SNI cert for %s: %w", norm, err)
	}
	if len(cert.Certificate) > 0 {
		if parsed, pErr := x509.ParseCertificate(cert.Certificate[0]); pErr == nil {
			cert.Leaf = parsed
			if time.Now().UTC().After(parsed.NotAfter) {
				return fmt.Errorf("relay: SNI certificate for %s expired at %s", norm, parsed.NotAfter.Format(time.RFC3339))
			}
		}
	}
	s.RegisterSNICertificate(norm, cert)
	return nil
}

// selectSNICertificate implements tls.Config.GetCertificate without fabricating production certificates,
// and rejects expired SNI certificates.
func (s *Server) selectSNICertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now().UTC()
	if hello != nil && strings.TrimSpace(hello.ServerName) != "" {
		if norm, err := router.NormalizeHostHeader(hello.ServerName); err == nil {
			s.sniMu.RLock()
			cert, ok := s.sniCerts[norm]
			s.sniMu.RUnlock()
			if ok {
				if isTLSCertificateExpired(cert, now) {
					return nil, fmt.Errorf("relay: configured TLS certificate for %s has expired", norm)
				}
				return &cert, nil
			}
		}
	}
	if s.cfg.AllowDevEphemeralSNI && s.cfg.DefaultSNICert != nil {
		if isTLSCertificateExpired(*s.cfg.DefaultSNICert, now) {
			return nil, errors.New("relay: default ephemeral TLS certificate has expired")
		}
		return s.cfg.DefaultSNICert, nil
	}
	return nil, errors.New("relay: no validated TLS certificate configured for requested SNI hostname")
}

// Start binds the TLS 1.3 Connector Agent listener and public HTTP/HTTPS listeners and begins serving.
func (s *Server) Start(ctx context.Context) error {
	if strings.TrimSpace(s.cfg.AgentListenAddr) != "" {
		ln, err := transport.NewTLS13Listener(s.cfg.AgentListenAddr, s.cfg.AgentTLSConfig)
		if err != nil {
			return err
		}
		s.agentListener = ln
		go s.acceptAgentLoop(ctx)
	}

	if strings.TrimSpace(s.cfg.HTTPListenAddr) != "" {
		ln, err := net.Listen("tcp", s.cfg.HTTPListenAddr)
		if err != nil {
			return fmt.Errorf("relay: listen HTTP on %s: %w", s.cfg.HTTPListenAddr, err)
		}
		s.httpListener = ln
		s.httpServer = &http.Server{
			Handler:           s,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			_ = s.httpServer.Serve(ln)
		}()
	}

	if strings.TrimSpace(s.cfg.HTTPSListenAddr) != "" {
		rawLn, err := net.Listen("tcp", s.cfg.HTTPSListenAddr)
		if err != nil {
			return fmt.Errorf("relay: listen HTTPS on %s: %w", s.cfg.HTTPSListenAddr, err)
		}
		tlsCfg := &tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: s.selectSNICertificate,
		}
		tlsLn := tls.NewListener(rawLn, tlsCfg)
		s.httpsListener = tlsLn
		s.httpsServer = &http.Server{
			Handler:           s,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			_ = s.httpsServer.Serve(tlsLn)
		}()
	}

	go s.reapStaleSessionsLoop(ctx)

	return nil
}

// AgentAddr returns the bound address of the Connector Agent TLS 1.3 listener.
func (s *Server) AgentAddr() string {
	if s.agentListener == nil || s.agentListener.Addr() == nil {
		return ""
	}
	return s.agentListener.Addr().String()
}

// HTTPAddr returns the bound address of the public HTTP listener.
func (s *Server) HTTPAddr() string {
	if s.httpListener == nil || s.httpListener.Addr() == nil {
		return ""
	}
	return s.httpListener.Addr().String()
}

// HTTPSAddr returns the bound address of the public TLS 1.3 HTTPS listener.
func (s *Server) HTTPSAddr() string {
	if s.httpsListener == nil || s.httpsListener.Addr() == nil {
		return ""
	}
	return s.httpsListener.Addr().String()
}

// Shutdown gracefully closes all listeners and notifies connected Connector Agents.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
	if s.agentListener != nil {
		_ = s.agentListener.Close()
	}
	if s.httpServer != nil {
		_ = s.httpServer.Shutdown(ctx)
	}
	if s.httpsServer != nil {
		_ = s.httpsServer.Shutdown(ctx)
	}

	s.sessionsMu.Lock()
	active := make([]*ConnectorSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		active = append(active, sess)
	}
	s.sessions = make(map[string]*ConnectorSession)
	s.sessionsMu.Unlock()

	for _, sess := range active {
		closeEnv, err := protocol.NewEnvelope(
			protocol.MsgGracefulClose,
			"",
			"",
			sess.OrganizationID,
			sess.ConnectorID,
			"",
			protocol.GracefulClosePayload{
				SessionID: sess.SessionID,
				Reason:    "relay shutting down",
				ClosedAt:  time.Now().UTC().Format(time.RFC3339),
			},
		)
		if err == nil {
			_ = sess.Transport.Send(closeEnv)
		}
		s.terminateSession(sess, "relay shutdown")
	}
	s.refreshMetricsGauges()
	return nil
}

// SyncOrganizationFromStore loads tunnels and verified domain hostnames for orgID from store into the relay's routing table.
func (s *Server) SyncOrganizationFromStore(ctx context.Context, orgID string) error {
	if s.store == nil || strings.TrimSpace(orgID) == "" {
		return nil
	}
	tunnels, _, err := s.store.ListTunnels(ctx, orgID, models.TunnelListFilter{Page: 1, PageSize: 500})
	if err != nil {
		return err
	}
	var extraHostnames []models.TunnelHostname
	for _, t := range tunnels {
		if bindings, bErr := s.store.ListTunnelHostnamesByTunnel(ctx, orgID, t.ID); bErr == nil {
			extraHostnames = append(extraHostnames, bindings...)
		}
	}
	if err := s.routeTable.SyncOrganizationTunnels(orgID, tunnels, extraHostnames); err != nil {
		return err
	}
	s.refreshMetricsGauges()

	// Push updated route configurations to any active connector sessions in orgID
	s.PushOrgConfigSync(orgID)
	return nil
}

// PushOrgConfigSync sends a MsgConfigSync frame to all active connector sessions belonging to orgID.
func (s *Server) PushOrgConfigSync(orgID string) {
	s.sessionsMu.RLock()
	orgSessions := make([]*ConnectorSession, 0)
	for _, sess := range s.sessions {
		if sess.OrganizationID == orgID {
			orgSessions = append(orgSessions, sess)
		}
	}
	s.sessionsMu.RUnlock()

	nowISO := time.Now().UTC().Format(time.RFC3339)
	for _, sess := range orgSessions {
		routes := s.routeTable.RoutesForConnector(orgID, sess.ConnectorID)
		env, err := protocol.NewEnvelope(
			protocol.MsgConfigSync,
			"",
			"",
			orgID,
			sess.ConnectorID,
			"",
			protocol.ConfigSyncPayload{
				Revision:       time.Now().UTC().UnixNano(),
				OrganizationID: orgID,
				ConnectorID:    sess.ConnectorID,
				Tunnels:        routes,
				SyncedAt:       nowISO,
			},
		)
		if err == nil {
			_ = sess.Transport.Send(env)
		}
	}
}

func (s *Server) acceptAgentLoop(ctx context.Context) {
	for {
		select {
		case <-s.shutdownCh:
			return
		case <-ctx.Done():
			return
		default:
		}

		tSess, err := s.agentListener.Accept(ctx)
		if err != nil {
			select {
			case <-s.shutdownCh:
				return
			default:
			}
			continue
		}
		go s.handleAgentConnection(ctx, tSess)
	}
}

func (s *Server) handleAgentConnection(ctx context.Context, tSess transport.Session) {
	challengeNonce, err := agentauth.GenerateNonce()
	if err != nil {
		_ = tSess.Close()
		return
	}

	challengeEnv, err := protocol.NewEnvelope(
		protocol.MsgAuthChallenge,
		"",
		"",
		"",
		"",
		"",
		protocol.AuthChallengePayload{
			ChallengeNonce: challengeNonce,
			RelayID:        s.cfg.RelayID,
			ServerTime:     time.Now().UTC().Format(time.RFC3339Nano),
			TransportMode:  tSess.Metadata().Mode,
		},
	)
	if err != nil || tSess.Send(challengeEnv) != nil {
		_ = tSess.Close()
		return
	}

	authEnv, err := tSess.Receive(protocol.MaxControlFrameBytes)
	if err != nil || authEnv.Type != protocol.MsgAuthRequest {
		s.metrics.RecordAuthFailure()
		_ = tSess.Close()
		return
	}

	var authReq protocol.AuthRequestPayload
	if err := authEnv.DecodePayload(&authReq); err != nil {
		s.metrics.RecordAuthFailure()
		_ = tSess.Close()
		return
	}

	remoteIP := extractHostOnly(tSess.RemoteAddr())
	connector, verifyErr := s.verifier.VerifyAuthRequest(ctx, challengeNonce, authReq, remoteIP)
	if verifyErr != nil {
		s.metrics.RecordAuthFailure()
		errCode := "AUTH_FAILED"
		if errors.Is(verifyErr, agentauth.ErrConnectorRevoked) {
			errCode = "CONNECTOR_REVOKED"
		} else if errors.Is(verifyErr, agentauth.ErrReplayDetected) {
			errCode = "REPLAY_DETECTED"
		} else if errors.Is(verifyErr, agentauth.ErrClockSkewExceeded) {
			errCode = "CLOCK_SKEW_EXCEEDED"
		} else if errors.Is(verifyErr, agentauth.ErrCrossOrgMismatch) {
			errCode = "CROSS_ORG_DENIED"
		}
		respEnv, envErr := protocol.NewEnvelope(
			protocol.MsgAuthResponse,
			authEnv.RequestID,
			"",
			authReq.OrganizationID,
			authReq.ConnectorID,
			"",
			protocol.AuthResponsePayload{
				Authenticated: false,
				ErrorCode:     errCode,
				Message:       verifyErr.Error(),
			},
		)
		if envErr == nil {
			_ = tSess.Send(respEnv)
		}
		_ = tSess.Close()
		return
	}

	// Enforce per-organization concurrent connector session limit
	sessionID := "csess_" + randomHex(6)
	connSession := &ConnectorSession{
		SessionID:       sessionID,
		ConnectorID:     connector.ID,
		OrganizationID:  connector.OrganizationID,
		ConnectorName:   connector.Name,
		AgentVersion:    connector.Version,
		Hostname:        connector.Hostname,
		RemoteAddr:      remoteIP,
		ConnectedAt:     time.Now().UTC(),
		LastSeenAt:      time.Now().UTC(),
		Transport:       tSess,
		pendingHTTP:     make(map[string]chan protocol.HTTPResponsePayload),
		pendingWSUpgr:   make(map[string]chan protocol.WSUpgradeResponsePayload),
		activeWSStreams: make(map[string]*publicWSBridge),
	}

	if err := s.registerSession(connSession); err != nil {
		s.metrics.RecordAuthFailure()
		respEnv, _ := protocol.NewEnvelope(
			protocol.MsgAuthResponse,
			authEnv.RequestID,
			"",
			connector.OrganizationID,
			connector.ID,
			"",
			protocol.AuthResponsePayload{
				Authenticated: false,
				ErrorCode:     "ORG_SESSION_LIMIT_EXCEEDED",
				Message:       err.Error(),
			},
		)
		_ = tSess.Send(respEnv)
		_ = tSess.Close()
		return
	}

	// Synchronize organization routes from store and mark bound running tunnels Connected
	_ = s.SyncOrganizationFromStore(ctx, connector.OrganizationID)
	s.updateBoundTunnelsObservedState(ctx, connector.OrganizationID, connector.ID, true)

	authRespEnv, err := protocol.NewEnvelope(
		protocol.MsgAuthResponse,
		authEnv.RequestID,
		"",
		connector.OrganizationID,
		connector.ID,
		"",
		protocol.AuthResponsePayload{
			Authenticated:        true,
			SessionID:            sessionID,
			ConnectorID:          connector.ID,
			OrganizationID:       connector.OrganizationID,
			HeartbeatIntervalSec: s.cfg.HeartbeatIntervalSec,
			HeartbeatTimeoutSec:  s.cfg.HeartbeatTimeoutSec,
			Message:              "Connector session authenticated over TLS 1.3.",
		},
	)
	if err != nil || tSess.Send(authRespEnv) != nil {
		s.unregisterSession(connSession, "handshake send failed")
		return
	}

	assignedRoutes := s.routeTable.RoutesForConnector(connector.OrganizationID, connector.ID)
	regConfirmEnv, err := protocol.NewEnvelope(
		protocol.MsgRegisterConfirm,
		"",
		"",
		connector.OrganizationID,
		connector.ID,
		"",
		protocol.RegisterConfirmPayload{
			SessionID:      sessionID,
			ConnectorID:    connector.ID,
			OrganizationID: connector.OrganizationID,
			ActiveRoutes:   assignedRoutes,
			ConfirmedAt:    time.Now().UTC().Format(time.RFC3339),
		},
	)
	if err == nil {
		_ = tSess.Send(regConfirmEnv)
	}

	s.recordRelayLog(ctx, connector.OrganizationID, "", connector.ID, connector.Name, remoteIP, "INFO", "relay.connector_connected",
		fmt.Sprintf("Connector %s (%s) established authenticated TLS 1.3 session %s with %d active route(s).",
			connector.Name, connector.ID, sessionID, len(assignedRoutes)))

	s.agentSessionReadLoop(ctx, connSession)
}

func (s *Server) registerSession(sess *ConnectorSession) error {
	key := sess.OrganizationID + ":" + sess.ConnectorID
	s.sessionsMu.Lock()
	var old *ConnectorSession
	_, replacingExisting := s.sessions[key]
	if !replacingExisting && s.cfg.MaxTotalSessions > 0 && len(s.sessions) >= s.cfg.MaxTotalSessions {
		s.sessionsMu.Unlock()
		return fmt.Errorf("relay global max concurrent connector sessions (%d) reached", s.cfg.MaxTotalSessions)
	}
	orgCount := 0
	for k, existing := range s.sessions {
		if existing.OrganizationID == sess.OrganizationID && k != key {
			orgCount++
		}
	}
	if orgCount >= s.cfg.MaxSessionsPerOrg {
		s.sessionsMu.Unlock()
		return fmt.Errorf("organization %s reached max concurrent connector sessions (%d)", sess.OrganizationID, s.cfg.MaxSessionsPerOrg)
	}
	if existing, ok := s.sessions[key]; ok {
		old = existing
	}
	s.sessions[key] = sess
	s.sessionsMu.Unlock()

	if old != nil {
		s.terminateSession(old, "replaced by newer connector session")
	}
	s.refreshMetricsGauges()
	return nil
}

// ReapStaleSessions evicts any ConnectorSession whose LastSeenAt is older than HeartbeatTimeoutSec,
// preventing abandoned half-open connections or resource leaks. Returns the number of evicted sessions.
func (s *Server) ReapStaleSessions(now time.Time) int {
	timeout := time.Duration(s.cfg.HeartbeatTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	cutoff := now.UTC().Add(-timeout)

	s.sessionsMu.RLock()
	var stale []*ConnectorSession
	for _, sess := range s.sessions {
		sess.mu.Lock()
		lastSeen := sess.LastSeenAt
		closed := sess.closed
		sess.mu.Unlock()
		if !closed && lastSeen.Before(cutoff) {
			stale = append(stale, sess)
		}
	}
	s.sessionsMu.RUnlock()

	for _, sess := range stale {
		s.metrics.RecordHeartbeatTimeout()
		s.unregisterSession(sess, "heartbeat timeout exceeded")
	}
	return len(stale)
}

func (s *Server) reapStaleSessionsLoop(ctx context.Context) {
	interval := time.Duration(s.cfg.HeartbeatIntervalSec) * time.Second / 2
	if interval < time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.shutdownCh:
			return
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.ReapStaleSessions(now)
		}
	}
}

func (s *Server) unregisterSession(sess *ConnectorSession, reason string) {
	key := sess.OrganizationID + ":" + sess.ConnectorID
	removed := false
	s.sessionsMu.Lock()
	if current, ok := s.sessions[key]; ok && current.SessionID == sess.SessionID {
		delete(s.sessions, key)
		removed = true
	}
	s.sessionsMu.Unlock()

	s.terminateSession(sess, reason)
	if removed {
		s.updateBoundTunnelsObservedState(context.Background(), sess.OrganizationID, sess.ConnectorID, false)
		s.recordRelayLog(context.Background(), sess.OrganizationID, "", sess.ConnectorID, sess.ConnectorName, sess.RemoteAddr, "WARN", "relay.connector_disconnected",
			fmt.Sprintf("Connector %s (%s) session %s disconnected (%s).", sess.ConnectorName, sess.ConnectorID, sess.SessionID, reason))
	}
	s.refreshMetricsGauges()
}

func (s *Server) terminateSession(sess *ConnectorSession, reason string) {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	pendingHTTP := sess.pendingHTTP
	sess.pendingHTTP = make(map[string]chan protocol.HTTPResponsePayload)
	pendingWS := sess.pendingWSUpgr
	sess.pendingWSUpgr = make(map[string]chan protocol.WSUpgradeResponsePayload)
	activeWS := sess.activeWSStreams
	sess.activeWSStreams = make(map[string]*publicWSBridge)
	sess.mu.Unlock()

	for reqID, ch := range pendingHTTP {
		ch <- protocol.HTTPResponsePayload{
			RequestID:   reqID,
			StatusCode:  http.StatusBadGateway,
			ErrorCode:   "CONNECTOR_DISCONNECTED",
			ErrorDetail: "Connector session disconnected while request was in flight: " + reason,
		}
		close(ch)
	}
	for streamID, ch := range pendingWS {
		ch <- protocol.WSUpgradeResponsePayload{
			StreamID:     streamID,
			Accepted:     false,
			StatusCode:   http.StatusBadGateway,
			ErrorCode:    "CONNECTOR_DISCONNECTED",
			ErrorMessage: "Connector session disconnected during WebSocket upgrade.",
		}
		close(ch)
	}
	for _, bridge := range activeWS {
		bridge.close(websocket.CloseGoingAway, "connector disconnected")
		s.metrics.AdjustWebSocketStreams(-1)
	}
	_ = sess.Transport.Close()
}

func (s *Server) agentSessionReadLoop(ctx context.Context, sess *ConnectorSession) {
	defer s.unregisterSession(sess, "connection closed")

	for {
		env, err := sess.Transport.Receive(protocol.MaxDataFrameBytes)
		if err != nil {
			return
		}
		sess.mu.Lock()
		sess.LastSeenAt = time.Now().UTC()
		sess.mu.Unlock()

		switch env.Type {
		case protocol.MsgHeartbeatPing:
			var ping protocol.HeartbeatPingPayload
			if err := env.DecodePayload(&ping); err == nil {
				// Refresh connector heartbeat in store if available
				if s.store != nil {
					if c, cErr := s.store.GetConnector(ctx, sess.OrganizationID, sess.ConnectorID); cErr == nil && c.CredentialHash != "" {
						_, _ = s.store.RecordAgentHeartbeat(
							ctx,
							c.CredentialHash,
							sess.OrganizationID,
							sess.ConnectorID,
							sess.AgentVersion,
							sess.Hostname,
							"",
							"",
							"",
							sess.RemoteAddr,
							time.Now().UTC(),
						)
					}
				}
				pongEnv, pErr := protocol.NewEnvelope(
					protocol.MsgHeartbeatPong,
					env.RequestID,
					"",
					sess.OrganizationID,
					sess.ConnectorID,
					"",
					protocol.HeartbeatPongPayload{
						Sequence:   ping.Sequence,
						ServerTime: time.Now().UTC().Format(time.RFC3339Nano),
						Status:     "Online",
					},
				)
				if pErr == nil {
					_ = sess.Transport.Send(pongEnv)
				}
			}

		case protocol.MsgHTTPResponse:
			var httpResp protocol.HTTPResponsePayload
			if err := env.DecodePayload(&httpResp); err == nil {
				sess.mu.Lock()
				ch, ok := sess.pendingHTTP[httpResp.RequestID]
				if ok {
					delete(sess.pendingHTTP, httpResp.RequestID)
				}
				sess.mu.Unlock()
				if ok {
					ch <- httpResp
					close(ch)
				}
			}

		case protocol.MsgWSUpgradeResponse:
			var wsResp protocol.WSUpgradeResponsePayload
			if err := env.DecodePayload(&wsResp); err == nil {
				sess.mu.Lock()
				ch, ok := sess.pendingWSUpgr[wsResp.StreamID]
				if ok {
					delete(sess.pendingWSUpgr, wsResp.StreamID)
				}
				sess.mu.Unlock()
				if ok {
					ch <- wsResp
					close(ch)
				}
			}

		case protocol.MsgWSFrame:
			var frame protocol.WSFramePayload
			if err := env.DecodePayload(&frame); err == nil {
				sess.mu.Lock()
				bridge, ok := sess.activeWSStreams[frame.StreamID]
				sess.mu.Unlock()
				if ok {
					_ = bridge.writeFrame(frame.MessageType, frame.Data)
				}
			}

		case protocol.MsgWSClose:
			var closeMsg protocol.WSClosePayload
			if err := env.DecodePayload(&closeMsg); err == nil {
				sess.mu.Lock()
				bridge, ok := sess.activeWSStreams[closeMsg.StreamID]
				if ok {
					delete(sess.activeWSStreams, closeMsg.StreamID)
				}
				sess.mu.Unlock()
				if ok {
					bridge.close(closeMsg.CloseCode, closeMsg.Reason)
					s.metrics.AdjustWebSocketStreams(-1)
				}
			}

		case protocol.MsgGracefulClose:
			return
		}
	}
}

// IsConnectorOnline returns true if connectorID in orgID has a live authenticated session on this relay.
func (s *Server) IsConnectorOnline(orgID, connectorID string) bool {
	return s.getActiveSession(orgID, connectorID) != nil
}

func (s *Server) getActiveSession(orgID, connectorID string) *ConnectorSession {
	key := orgID + ":" + connectorID
	s.sessionsMu.RLock()
	sess, ok := s.sessions[key]
	s.sessionsMu.RUnlock()
	if !ok || sess == nil {
		return nil
	}
	sess.mu.Lock()
	closed := sess.closed
	sess.mu.Unlock()
	if closed {
		return nil
	}
	return sess
}

// ActiveSessionCount returns the total number of authenticated Connector Agent sessions across all organizations.
func (s *Server) ActiveSessionCount() int {
	s.sessionsMu.RLock()
	defer s.sessionsMu.RUnlock()
	return len(s.sessions)
}

func (s *Server) refreshMetricsGauges() {
	s.sessionsMu.RLock()
	sessCount := len(s.sessions)
	s.sessionsMu.RUnlock()
	routesCount := len(s.routeTable.Snapshot())
	s.metrics.SetActiveCounts(sessCount, routesCount)
}

func (s *Server) updateBoundTunnelsObservedState(ctx context.Context, orgID, connectorID string, online bool) {
	if s.store == nil || orgID == "" || connectorID == "" {
		return
	}
	tunnels, _, err := s.store.ListTunnels(ctx, orgID, models.TunnelListFilter{Page: 1, PageSize: 500})
	if err != nil {
		return
	}
	for _, t := range tunnels {
		if t.ConnectorID != connectorID {
			continue
		}
		var nextObserved, nextStatus string
		if !t.Enabled || t.DesiredState == "stopped" {
			nextObserved = "Offline"
			nextStatus = "Offline"
		} else if online {
			nextObserved = "Connected"
			nextStatus = "Connected"
		} else {
			nextObserved = "Waiting for connector"
			nextStatus = "Offline"
		}
		_, _ = s.store.UpdateTunnel(ctx, orgID, t.ID, models.UpdateTunnelRequest{
			ObservedState: &nextObserved,
			Status:        &nextStatus,
		})
	}
}

// ============================================================================
// Public HTTP & WebSocket Ingress Handler
// ============================================================================

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	reqID := "req_" + randomHex(8)
	w.Header().Set("X-Request-Id", reqID)
	w.Header().Set("X-MCQueenLink-Relay", s.cfg.RelayID)

	// Built-in Relay Operational Health & Metrics probes
	if r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/_mcqueenlink/healthz", "/_mcqueenlink/readyz":
			snap := s.metrics.Snapshot()
			vInfo := version.Get("mcqueenlink-relay")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":                  "Operational",
				"relayId":                 s.cfg.RelayID,
				"version":                 vInfo.Version,
				"gitCommit":               vInfo.GitCommit,
				"buildTime":               vInfo.BuildTime,
				"transportMode":           snap.TransportMode,
				"quicProductionActive":    snap.QUICProductionActive,
				"activeConnectorSessions": snap.ActiveConnectorSessions,
				"maxTotalSessions":        snap.MaxTotalSessions,
				"activeTunnelRoutes":      snap.ActiveTunnelRoutes,
				"activeWebSocketStreams":  snap.ActiveWebSocketStreams,
				"inFlightRequests":        snap.InFlightRequests,
				"maxConcurrentRequests":   snap.MaxConcurrentRequests,
				"goroutines":              snap.Goroutines,
				"heapAllocBytes":          snap.HeapAllocBytes,
				"startedAt":               snap.StartedAt,
				"checkedAt":               time.Now().UTC().Format(time.RFC3339),
			})
			return
		case "/_mcqueenlink/metrics":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": s.metrics.Snapshot(),
			})
			return
		}
	}

	// Global concurrent request backpressure semaphore
	select {
	case s.requestSem <- struct{}{}:
		s.metrics.AdjustInFlightRequests(1)
		defer func() {
			<-s.requestSem
			s.metrics.AdjustInFlightRequests(-1)
		}()
	default:
		s.metrics.RecordBackpressureRejection()
		w.Header().Set("Retry-After", "1")
		writeRelayErrorJSON(w, http.StatusServiceUnavailable, "RELAY_BACKPRESSURE_LIMIT", "Public relay maximum concurrent request capacity reached; apply client backoff.", reqID)
		return
	}

	clientIP := models.ExtractTrustedClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Real-IP"), s.cfg.TrustedProxyCIDRs)
	if clientIP == "" {
		clientIP = extractHostOnly(r.RemoteAddr)
	}
	if net.ParseIP(clientIP) == nil {
		clientIP = "127.0.0.1"
	}

	target, routeErr := s.routeTable.Resolve(r.Host, s.IsConnectorOnline)
	if routeErr != nil {
		status := http.StatusBadGateway
		code := "TUNNEL_UNAVAILABLE"
		msg := "Requested tunnel route is unavailable."
		switch {
		case errors.Is(routeErr, router.ErrInvalidHostname):
			status = http.StatusBadRequest
			code = "INVALID_HOST"
			msg = "Invalid HTTP Host header."
		case errors.Is(routeErr, router.ErrUnknownHostname):
			status = http.StatusNotFound
			code = "UNKNOWN_TUNNEL_HOSTNAME"
			msg = "No active tunnel is configured for this hostname."
		case errors.Is(routeErr, router.ErrTunnelStopped):
			status = http.StatusServiceUnavailable
			code = "TUNNEL_STOPPED"
			msg = "This tunnel is currently stopped."
		case errors.Is(routeErr, router.ErrConnectorUnassigned), errors.Is(routeErr, router.ErrConnectorOffline):
			status = http.StatusBadGateway
			code = "CONNECTOR_OFFLINE"
			msg = "The connector assigned to this tunnel is currently offline."
		}
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, status, r.ContentLength, 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, status, code, msg, reqID)
		return
	}

	// Enforce Phase 7 Security Policies (IP Blocklist/Allowlist, AccessPolicy, Fail-Closed IdP)
	if deniedStatus, deniedCode, deniedReason := s.enforceSecurityPolicies(r, target, clientIP, reqID); deniedStatus != 0 {
		s.metrics.RecordPolicyDenial()
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, deniedStatus, maxInt64(0, r.ContentLength), 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, deniedStatus, deniedCode, deniedReason, reqID)
		return
	}

	// Enforce Phase 7 Rate Limit Rules (per_ip, per_tunnel, per_org)
	if retryAfter, ruleName, limited := s.enforceRateLimitRules(r.Context(), target, clientIP, r.URL.Path, reqID); limited {
		s.metrics.RecordRateLimitDrop()
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusTooManyRequests, maxInt64(0, r.ContentLength), 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", fmt.Sprintf("Request rate limit exceeded (%s). Retry after %d seconds.", ruleName, retryAfter), reqID)
		return
	}

	sess := s.getActiveSession(target.OrganizationID, target.ConnectorID)
	if sess == nil {
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusBadGateway, maxInt64(0, r.ContentLength), 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusBadGateway, "CONNECTOR_OFFLINE", "Assigned connector session is offline.", reqID)
		return
	}

	if err := sess.Transport.AcquireStreamSlot(r.Context()); err != nil {
		s.metrics.RecordBackpressureRejection()
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusServiceUnavailable, maxInt64(0, r.ContentLength), 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusServiceUnavailable, "CONNECTOR_BUSY", "Connector max concurrent stream limit reached.", reqID)
		return
	}
	defer sess.Transport.ReleaseStreamSlot()

	if websocket.IsWebSocketUpgrade(r) {
		s.handleWebSocketProxy(w, r, sess, target, clientIP, reqID, started)
		return
	}

	s.handleHTTPProxy(w, r, sess, target, clientIP, reqID, started)
}

func (s *Server) handleHTTPProxy(
	w http.ResponseWriter,
	r *http.Request,
	sess *ConnectorSession,
	target router.RouteTarget,
	clientIP, reqID string,
	started time.Time,
) {
	limitedBody := io.LimitReader(r.Body, s.cfg.MaxBodyBytes+1)
	reqBody, err := io.ReadAll(limitedBody)
	if err != nil {
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusBadRequest, 0, 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Failed to read request body.", reqID)
		return
	}
	if int64(len(reqBody)) > s.cfg.MaxBodyBytes {
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusRequestEntityTooLarge, int64(len(reqBody)), 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", fmt.Sprintf("Request body exceeds %d bytes limit.", s.cfg.MaxBodyBytes), reqID)
		return
	}

	forwardedProto := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		forwardedProto = "https"
	}

	respCh := make(chan protocol.HTTPResponsePayload, 1)
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		writeRelayErrorJSON(w, http.StatusBadGateway, "CONNECTOR_OFFLINE", "Connector session closed.", reqID)
		return
	}
	sess.pendingHTTP[reqID] = respCh
	sess.mu.Unlock()

	defer func() {
		sess.mu.Lock()
		delete(sess.pendingHTTP, reqID)
		sess.mu.Unlock()
	}()

	reqPayload := protocol.HTTPRequestPayload{
		RequestID:      reqID,
		TunnelID:       target.TunnelID,
		OrganizationID: target.OrganizationID,
		Hostname:       target.Hostname,
		Method:         r.Method,
		Path:           r.URL.Path,
		RawQuery:       r.URL.RawQuery,
		Headers:        protocol.FilterHopByHopHeaders(r.Header),
		Body:           reqBody,
		RemoteAddr:     clientIP,
		ForwardedProto: forwardedProto,
		TimeoutMs:      int(s.cfg.ProxyTimeout.Milliseconds()),
	}

	reqEnv, err := protocol.NewEnvelope(
		protocol.MsgHTTPRequest,
		reqID,
		"",
		target.OrganizationID,
		target.ConnectorID,
		target.TunnelID,
		reqPayload,
	)
	if err != nil {
		writeRelayErrorJSON(w, http.StatusInternalServerError, "PROTOCOL_ENCODE_ERROR", "Failed to encode tunnel request.", reqID)
		return
	}

	if err := sess.Transport.Send(reqEnv); err != nil {
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusBadGateway, int64(len(reqBody)), 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusBadGateway, "CONNECTOR_SEND_FAILED", "Failed to dispatch request to connector.", reqID)
		return
	}

	timer := time.NewTimer(s.cfg.ProxyTimeout)
	defer timer.Stop()

	select {
	case resp, ok := <-respCh:
		if !ok {
			s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusBadGateway, int64(len(reqBody)), 0, time.Since(started).Milliseconds(), time.Now().UTC())
			writeRelayErrorJSON(w, http.StatusBadGateway, "CONNECTOR_DISCONNECTED", "Connector disconnected before completing response.", reqID)
			return
		}
		if resp.ErrorCode != "" && len(resp.Body) == 0 && len(resp.Headers) == 0 {
			status := resp.StatusCode
			if status < 400 {
				status = http.StatusBadGateway
			}
			s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, status, int64(len(reqBody)), 0, time.Since(started).Milliseconds(), time.Now().UTC())
			writeRelayErrorJSON(w, status, resp.ErrorCode, resp.ErrorDetail, reqID)
			return
		}

		safeHeaders := protocol.FilterHopByHopHeaders(http.Header(resp.Headers))
		for k, vals := range safeHeaders {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		status := resp.StatusCode
		if status <= 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write(resp.Body)

		s.metrics.RecordRequest(
			r.Context(),
			target.OrganizationID,
			target.TunnelID,
			r.Method,
			status,
			int64(len(reqBody)),
			int64(len(resp.Body)),
			time.Since(started).Milliseconds(),
			time.Now().UTC(),
		)

	case <-timer.C:
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, http.StatusGatewayTimeout, int64(len(reqBody)), 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusGatewayTimeout, "TUNNEL_GATEWAY_TIMEOUT", "Timed out waiting for response from connector.", reqID)

	case <-r.Context().Done():
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, r.Method, 499, int64(len(reqBody)), 0, time.Since(started).Milliseconds(), time.Now().UTC())
	}
}

func (s *Server) handleWebSocketProxy(
	w http.ResponseWriter,
	r *http.Request,
	sess *ConnectorSession,
	target router.RouteTarget,
	clientIP, reqID string,
	started time.Time,
) {
	streamID := "wss_" + randomHex(8)
	upgrCh := make(chan protocol.WSUpgradeResponsePayload, 1)

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		writeRelayErrorJSON(w, http.StatusBadGateway, "CONNECTOR_OFFLINE", "Connector session closed.", reqID)
		return
	}
	sess.pendingWSUpgr[streamID] = upgrCh
	sess.mu.Unlock()

	defer func() {
		sess.mu.Lock()
		delete(sess.pendingWSUpgr, streamID)
		sess.mu.Unlock()
	}()

	upgrReq := protocol.WSUpgradeRequestPayload{
		StreamID:       streamID,
		RequestID:      reqID,
		TunnelID:       target.TunnelID,
		OrganizationID: target.OrganizationID,
		Hostname:       target.Hostname,
		Path:           r.URL.Path,
		RawQuery:       r.URL.RawQuery,
		Headers:        protocol.FilterHopByHopHeaders(r.Header),
		Subprotocols:   websocket.Subprotocols(r),
		RemoteAddr:     clientIP,
	}

	env, err := protocol.NewEnvelope(
		protocol.MsgWSUpgradeRequest,
		reqID,
		streamID,
		target.OrganizationID,
		target.ConnectorID,
		target.TunnelID,
		upgrReq,
	)
	if err != nil || sess.Transport.Send(env) != nil {
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, "WS", http.StatusBadGateway, 0, 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, http.StatusBadGateway, "WS_UPGRADE_DISPATCH_FAILED", "Failed to dispatch WebSocket upgrade to connector.", reqID)
		return
	}

	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()

	var wsResp protocol.WSUpgradeResponsePayload
	select {
	case resp, ok := <-upgrCh:
		if !ok {
			writeRelayErrorJSON(w, http.StatusBadGateway, "CONNECTOR_DISCONNECTED", "Connector disconnected during WebSocket handshake.", reqID)
			return
		}
		wsResp = resp
	case <-timer.C:
		writeRelayErrorJSON(w, http.StatusGatewayTimeout, "WS_UPGRADE_TIMEOUT", "Timed out waiting for connector WebSocket upgrade.", reqID)
		return
	case <-r.Context().Done():
		return
	}

	if !wsResp.Accepted {
		status := wsResp.StatusCode
		if status < 400 {
			status = http.StatusBadGateway
		}
		s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, "WS", status, 0, 0, time.Since(started).Milliseconds(), time.Now().UTC())
		writeRelayErrorJSON(w, status, wsResp.ErrorCode, wsResp.ErrorMessage, reqID)
		return
	}

	upgrader := websocket.Upgrader{
		HandshakeTimeout: 10 * time.Second,
		CheckOrigin:      func(_ *http.Request) bool { return true },
	}
	if wsResp.Subprotocol != "" {
		upgrader.Subprotocols = []string{wsResp.Subprotocol}
	}

	pubConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		// Notify connector that public upgrade failed so it cleans up local origin WS
		closeEnv, _ := protocol.NewEnvelope(
			protocol.MsgWSClose,
			reqID,
			streamID,
			target.OrganizationID,
			target.ConnectorID,
			target.TunnelID,
			protocol.WSClosePayload{
				StreamID:  streamID,
				TunnelID:  target.TunnelID,
				CloseCode: websocket.CloseAbnormalClosure,
				Reason:    "public client upgrade failed",
			},
		)
		_ = sess.Transport.Send(closeEnv)
		return
	}

	pubConn.SetReadLimit(s.cfg.MaxWSFrameBytes)
	bridge := &publicWSBridge{
		streamID: streamID,
		tunnelID: target.TunnelID,
		orgID:    target.OrganizationID,
		conn:     pubConn,
		closedCh: make(chan struct{}),
	}

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		bridge.close(websocket.CloseGoingAway, "connector closed")
		return
	}
	sess.activeWSStreams[streamID] = bridge
	sess.mu.Unlock()

	s.metrics.AdjustWebSocketStreams(1)
	s.metrics.RecordRequest(r.Context(), target.OrganizationID, target.TunnelID, "WS", http.StatusSwitchingProtocols, 0, 0, time.Since(started).Milliseconds(), time.Now().UTC())

	defer func() {
		sess.mu.Lock()
		_, stillActive := sess.activeWSStreams[streamID]
		if stillActive {
			delete(sess.activeWSStreams, streamID)
		}
		sess.mu.Unlock()
		if stillActive {
			s.metrics.AdjustWebSocketStreams(-1)
		}
		bridge.close(websocket.CloseNormalClosure, "stream closed")
	}()

	for {
		msgType, data, readErr := pubConn.ReadMessage()
		if readErr != nil {
			closeCode := websocket.CloseNormalClosure
			reason := "client closed"
			var closeErr *websocket.CloseError
			if errors.As(readErr, &closeErr) {
				closeCode = closeErr.Code
				reason = closeErr.Text
			}
			closeEnv, envErr := protocol.NewEnvelope(
				protocol.MsgWSClose,
				"",
				streamID,
				target.OrganizationID,
				target.ConnectorID,
				target.TunnelID,
				protocol.WSClosePayload{
					StreamID:  streamID,
					TunnelID:  target.TunnelID,
					CloseCode: closeCode,
					Reason:    reason,
				},
			)
			if envErr == nil {
				_ = sess.Transport.Send(closeEnv)
			}
			return
		}

		frameEnv, envErr := protocol.NewEnvelope(
			protocol.MsgWSFrame,
			"",
			streamID,
			target.OrganizationID,
			target.ConnectorID,
			target.TunnelID,
			protocol.WSFramePayload{
				StreamID:    streamID,
				TunnelID:    target.TunnelID,
				MessageType: msgType,
				Data:        data,
			},
		)
		if envErr != nil || sess.Transport.Send(frameEnv) != nil {
			return
		}
	}
}

// ============================================================================
// Phase 7 Security Policy & Rate Limit Enforcement on the Relay Data Plane
// ============================================================================

func (s *Server) enforceSecurityPolicies(
	r *http.Request,
	target router.RouteTarget,
	clientIP, reqID string,
) (status int, code string, reason string) {
	if s.securityService == nil || s.store == nil {
		return 0, "", ""
	}

	evalReq := models.PolicyEvaluationRequest{
		TunnelID:     target.TunnelID,
		Hostname:     target.Hostname,
		Path:         r.URL.Path,
		SourceIP:     clientIP,
		AuthProvider: strings.ToLower(strings.TrimSpace(r.Header.Get("X-MCQueenLink-Auth-Provider"))),
	}

	// Inspect optional Bearer token (either JWT user session or scoped API token) or X-MCQueenLink-Token header
	rawBearer := extractBearerOrHeaderToken(r)
	if rawBearer != "" {
		if strings.HasPrefix(rawBearer, "mql_tok_") || strings.HasPrefix(rawBearer, "mql_pat_") || strings.HasPrefix(rawBearer, "mql_live_") {
			sum := sha256.Sum256([]byte(rawBearer))
			tokHash := hex.EncodeToString(sum[:])
			if tokRec, err := s.store.FindAPITokenByHash(r.Context(), tokHash); err == nil && tokRec != nil {
				now := time.Now().UTC()
				if tokRec.RevokedAt == nil && now.Before(tokRec.ExpiresAt) && tokRec.OrganizationID == target.OrganizationID {
					evalReq.HasValidToken = true
					evalReq.TokenScopeValid = tokenHasTunnelAccessScope(tokRec.Scopes)
					evalReq.UserEmail = tokRec.UserEmail
					evalReq.IsOrgMember = true
				}
			}
		} else if s.cfg.JWTSecret != "" {
			if claims, err := auth.VerifyAccessJWT(rawBearer, s.cfg.JWTSecret, time.Now().UTC()); err == nil && claims != nil {
				evalReq.AuthenticatedUser = claims.Email
				evalReq.UserEmail = claims.Email
				if belongs, _, bErr := s.store.UserBelongsToOrganization(r.Context(), claims.UserID, target.OrganizationID); bErr == nil && belongs {
					evalReq.IsOrgMember = true
				}
			}
		}
	}

	// Evaluate policy as an internal Super Admin system principal for target.OrganizationID
	sysPrincipal := models.Principal{
		UserID:   "system-relay",
		Email:    "relay@mcqueenlink.internal",
		Role:     "Super Admin",
		AuthType: "system",
	}
	res, evalErr := s.securityService.EvaluateAccessPolicy(r.Context(), sysPrincipal, target.OrganizationID, evalReq)
	if evalErr != nil || res == nil {
		// Fail closed! Never forward traffic when policy evaluation fails.
		return http.StatusForbidden, "POLICY_EVALUATION_FAILED", "Security policy evaluation failed; failing closed."
	}

	if res.Allowed {
		return 0, "", ""
	}

	_ = s.store.CreateSecurityEvent(r.Context(), models.SecurityEvent{
		ID:             "sec_" + randomHex(6),
		OrganizationID: target.OrganizationID,
		Category:       "policy",
		Severity:       "warning",
		EventType:      "relay.policy_denied",
		ActorEmail:     evalReq.UserEmail,
		SourceIP:       clientIP,
		TargetID:       target.TunnelID,
		TargetLabel:    target.Hostname,
		Outcome:        res.Decision,
		Message:        fmt.Sprintf("Relay blocked request to %s%s from %s: %s", target.Hostname, r.URL.Path, clientIP, res.Reason),
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
	})

	if res.Decision == "require_auth" {
		return http.StatusUnauthorized, "TUNNEL_AUTH_REQUIRED", res.Reason
	}
	if res.EnforcementMode == "unavailable" {
		return http.StatusServiceUnavailable, "IDP_UNAVAILABLE_FAIL_CLOSED", res.Reason
	}
	return http.StatusForbidden, "ACCESS_POLICY_DENIED", res.Reason
}

func (s *Server) enforceRateLimitRules(
	ctx context.Context,
	target router.RouteTarget,
	clientIP, reqPath, _ string,
) (retryAfterSec int, ruleName string, limited bool) {
	if s.store == nil {
		return 0, "", false
	}
	rules, err := s.store.ListRateLimitRules(ctx, target.OrganizationID)
	if err != nil || len(rules) == 0 {
		return 0, "", false
	}

	now := time.Now().UTC()
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if rule.TunnelID != "" && rule.TunnelID != target.TunnelID {
			continue
		}
		if !rateLimitPathMatches(rule.PathPattern, reqPath) {
			continue
		}

		winSec := rule.WindowSec
		if winSec <= 0 {
			winSec = 60
		}
		limitCount := rule.RequestsPerMinute
		if limitCount <= 0 {
			limitCount = 60
		}

		var bucketKey string
		switch rule.Scope {
		case "per_tunnel":
			bucketKey = fmt.Sprintf("rl:%s:%s:tunnel:%s", target.OrganizationID, rule.ID, target.TunnelID)
		case "per_org":
			bucketKey = fmt.Sprintf("rl:%s:%s:org", target.OrganizationID, rule.ID)
		default: // per_ip
			bucketKey = fmt.Sprintf("rl:%s:%s:ip:%s", target.OrganizationID, rule.ID, clientIP)
		}

		if s.slidingWindowExceeded(bucketKey, limitCount, time.Duration(winSec)*time.Second, now) {
			_ = s.store.CreateSecurityEvent(ctx, models.SecurityEvent{
				ID:             "sec_" + randomHex(6),
				OrganizationID: target.OrganizationID,
				Category:       "rate_limit",
				Severity:       "warning",
				EventType:      "security.rate_limit_triggered",
				SourceIP:       clientIP,
				TargetID:       target.TunnelID,
				TargetLabel:    rule.Name,
				Outcome:        rule.Action,
				Message:        fmt.Sprintf("Rate limit rule %q triggered on tunnel %s from %s (%d req/%ds).", rule.Name, target.Hostname, clientIP, limitCount, winSec),
				CreatedAt:      now.Format(time.RFC3339),
			})
			return winSec, rule.Name, true
		}
	}
	return 0, "", false
}

func (s *Server) slidingWindowExceeded(key string, limit int, window time.Duration, now time.Time) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	cutoff := now.Add(-window)
	if s.cfg.MaxRateLimitBuckets > 0 && len(s.rateWindows) >= s.cfg.MaxRateLimitBuckets {
		if _, exists := s.rateWindows[key]; !exists {
			// Sweep expired buckets first, then evict one arbitrary bucket if still at capacity
			for k, hist := range s.rateWindows {
				if len(hist) == 0 || !hist[len(hist)-1].After(cutoff) {
					delete(s.rateWindows, k)
				}
			}
			if len(s.rateWindows) >= s.cfg.MaxRateLimitBuckets {
				for k := range s.rateWindows {
					delete(s.rateWindows, k)
					break
				}
			}
		}
	}

	history := s.rateWindows[key]
	kept := history[:0]
	for _, ts := range history {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		s.rateWindows[key] = kept
		return true
	}
	kept = append(kept, now)
	s.rateWindows[key] = kept
	return false
}

func rateLimitPathMatches(pattern, reqPath string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" || p == "*" || p == "/*" {
		return true
	}
	if strings.HasSuffix(p, "*") {
		prefix := strings.TrimSuffix(p, "*")
		return strings.HasPrefix(reqPath, prefix)
	}
	return reqPath == p
}

func extractBearerOrHeaderToken(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	if tok := strings.TrimSpace(r.Header.Get("X-MCQueenLink-Token")); tok != "" {
		return tok
	}
	return ""
}

func tokenHasTunnelAccessScope(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, sc := range scopes {
		norm := strings.ToLower(strings.TrimSpace(sc))
		if norm == "*" || norm == "tunnels:access" || norm == "tunnels:write" || norm == "tunnels:read" || norm == "relay:access" {
			return true
		}
	}
	return false
}

func (s *Server) recordRelayLog(ctx context.Context, orgID, tunnelID, connectorID, connectorName, sourceIP, level, action, msg string) {
	if s.store == nil || orgID == "" {
		return
	}
	entry := models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       tunnelID,
		ConnectorID:    connectorID,
		ConnectorName:  connectorName,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryTunnel,
		Action:         action,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Level:          level,
		Component:      "public-relay",
		CorrelationID:  s.cfg.RelayID,
		Message:        msg,
	})
	_ = s.store.CreateLogEntry(ctx, entry)
}

func writeRelayErrorJSON(w http.ResponseWriter, status int, code, message, reqID string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":      code,
			"message":   message,
			"requestId": reqID,
		},
	})
}

func extractHostOnly(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return host
	}
	return trimmed
}

func randomHex(nBytes int) string {
	if nBytes <= 0 {
		nBytes = 6
	}
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
