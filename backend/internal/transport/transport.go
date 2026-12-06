package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
)

const (
	// ModeTLS13Framed identifies the standard-library TLS 1.3 length-prefixed framed TCP transport.
	// This transport is explicitly labeled and never claimed to be UDP QUIC.
	ModeTLS13Framed = "tls13-framed-tcp"

	// ModeQUICTLS13 identifies the UDP QUIC over TLS 1.3 transport adapter interface.
	ModeQUICTLS13 = "quic-tls13"

	// DefaultMaxConcurrentStreams caps in-flight request/WebSocket streams per connector session.
	DefaultMaxConcurrentStreams = 256
)

var (
	ErrSessionClosed      = errors.New("transport: session is closed")
	ErrStreamLimitReached = errors.New("transport: max concurrent streams per session exceeded")
	ErrTLS13Required      = errors.New("transport: negotiated TLS version is below TLS 1.3")
)

// TransportMetadata describes the active transport layer truthfully for API responses, logs, and diagnostics.
type TransportMetadata struct {
	Mode                 string `json:"mode"`
	Label                string `json:"label"`
	QUICProductionActive bool   `json:"quicProductionActive"`
	TLSVersion           string `json:"tlsVersion"`
	CipherSuite          string `json:"cipherSuite,omitempty"`
	ALPN                 string `json:"alpn"`
	DevEphemeralCert     bool   `json:"devEphemeralCert"`
	MaxConcurrentStreams int    `json:"maxConcurrentStreams"`
	Summary              string `json:"summary"`
}

// DefaultTransportMetadata returns the truthful descriptor for the built-in TLS 1.3 framed transport.
func DefaultTransportMetadata(devEphemeral bool) TransportMetadata {
	return TransportMetadata{
		Mode:                 ModeTLS13Framed,
		Label:                "TLS 1.3 Framed Transport (QUIC Interface Ready)",
		QUICProductionActive: false,
		TLSVersion:           "TLS 1.3",
		ALPN:                 protocol.ProtocolVersion,
		DevEphemeralCert:     devEphemeral,
		MaxConcurrentStreams: DefaultMaxConcurrentStreams,
		Summary:              "Encrypted TLS 1.3 framed transport over TCP using Go standard library crypto/tls. Isolated behind the Transport interface so quic-go UDP QUIC can be plugged in on production edge nodes without altering protocol or routing logic.",
	}
}

// Session abstracts a persistent, authenticated bidirectional framed connection between a Connector Agent and Public Relay.
type Session interface {
	Send(env protocol.Envelope) error
	Receive(maxFrameBytes int) (protocol.Envelope, error)
	AcquireStreamSlot(ctx context.Context) error
	ReleaseStreamSlot()
	ActiveStreamCount() int
	RemoteAddr() string
	LocalAddr() string
	Metadata() TransportMetadata
	Close() error
}

// Listener abstracts a server-side transport listener accepting inbound connector sessions on the Public Relay.
type Listener interface {
	Accept(ctx context.Context) (Session, error)
	Addr() net.Addr
	Metadata() TransportMetadata
	Close() error
}

// Dialer abstracts a client-side transport dialer used by the Connector Agent to establish an outbound session to the Relay.
type Dialer interface {
	Dial(ctx context.Context, address string) (Session, error)
	Metadata() TransportMetadata
}

// TLS13Config holds TLS 1.3 listener and dialer parameters.
type TLS13Config struct {
	ServerCert           tls.Certificate
	RootCAs              *x509.CertPool
	ClientCAs            *x509.CertPool
	ServerName           string
	RequireClientCert    bool
	DevEphemeralCert     bool
	ReadTimeout          time.Duration
	WriteTimeout         time.Duration
	HandshakeTimeout     time.Duration
	MaxConcurrentStreams int
}

// tls13Session implements Session over a verified TLS 1.3 net.Conn.
type tls13Session struct {
	conn         *tls.Conn
	writeMu      sync.Mutex
	readMu       sync.Mutex
	closeOnce    sync.Once
	closedCh     chan struct{}
	streamSem    chan struct{}
	readTimeout  time.Duration
	writeTimeout time.Duration
	meta         TransportMetadata
}

func newTLS13Session(conn *tls.Conn, cfg TLS13Config) (*tls13Session, error) {
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w (got 0x%04x)", ErrTLS13Required, state.Version)
	}
	maxStreams := cfg.MaxConcurrentStreams
	if maxStreams <= 0 {
		maxStreams = DefaultMaxConcurrentStreams
	}
	readTO := cfg.ReadTimeout
	if readTO <= 0 {
		readTO = 95 * time.Second
	}
	writeTO := cfg.WriteTimeout
	if writeTO <= 0 {
		writeTO = 30 * time.Second
	}
	meta := DefaultTransportMetadata(cfg.DevEphemeralCert)
	meta.MaxConcurrentStreams = maxStreams
	meta.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	if state.NegotiatedProtocol != "" {
		meta.ALPN = state.NegotiatedProtocol
	}
	return &tls13Session{
		conn:         conn,
		closedCh:     make(chan struct{}),
		streamSem:    make(chan struct{}, maxStreams),
		readTimeout:  readTO,
		writeTimeout: writeTO,
		meta:         meta,
	}, nil
}

func (s *tls13Session) Send(env protocol.Envelope) error {
	select {
	case <-s.closedCh:
		return ErrSessionClosed
	default:
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeTimeout > 0 {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	}
	return protocol.WriteFrame(s.conn, env, protocol.MaxDataFrameBytes)
}

func (s *tls13Session) Receive(maxFrameBytes int) (protocol.Envelope, error) {
	select {
	case <-s.closedCh:
		return protocol.Envelope{}, ErrSessionClosed
	default:
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.readTimeout > 0 {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.readTimeout))
	}
	return protocol.ReadFrame(s.conn, maxFrameBytes)
}

func (s *tls13Session) AcquireStreamSlot(ctx context.Context) error {
	select {
	case <-s.closedCh:
		return ErrSessionClosed
	case s.streamSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return ErrStreamLimitReached
	}
}

func (s *tls13Session) ReleaseStreamSlot() {
	select {
	case <-s.streamSem:
	default:
	}
}

func (s *tls13Session) ActiveStreamCount() int {
	return len(s.streamSem)
}

func (s *tls13Session) RemoteAddr() string {
	if s.conn.RemoteAddr() == nil {
		return ""
	}
	return s.conn.RemoteAddr().String()
}

func (s *tls13Session) LocalAddr() string {
	if s.conn.LocalAddr() == nil {
		return ""
	}
	return s.conn.LocalAddr().String()
}

func (s *tls13Session) Metadata() TransportMetadata {
	return s.meta
}

func (s *tls13Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closedCh)
		err = s.conn.Close()
	})
	return err
}

// tls13Listener implements Listener over a net.Listener wrapped with strict TLS 1.3 enforcement.
type tls13Listener struct {
	rawLn net.Listener
	cfg   TLS13Config
	tlsC  *tls.Config
	meta  TransportMetadata
}

// NewTLS13Listener binds a TCP socket on bindAddr and enforces TLS 1.3 for all incoming Connector Agent connections.
func NewTLS13Listener(bindAddr string, cfg TLS13Config) (Listener, error) {
	if len(cfg.ServerCert.Certificate) == 0 {
		return nil, errors.New("transport: server TLS certificate is required for relay connector listener")
	}
	clientAuth := tls.NoClientCert
	if cfg.RequireClientCert {
		clientAuth = tls.RequireAndVerifyClientCert
	} else if cfg.ClientCAs != nil {
		clientAuth = tls.VerifyClientCertIfGiven
	}

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cfg.ServerCert},
		ClientCAs:    cfg.ClientCAs,
		ClientAuth:   clientAuth,
		NextProtos:   []string{protocol.ProtocolVersion},
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("transport: failed to listen on %s: %w", bindAddr, err)
	}

	meta := DefaultTransportMetadata(cfg.DevEphemeralCert)
	if cfg.MaxConcurrentStreams > 0 {
		meta.MaxConcurrentStreams = cfg.MaxConcurrentStreams
	}
	return &tls13Listener{
		rawLn: ln,
		cfg:   cfg,
		tlsC:  tlsCfg,
		meta:  meta,
	}, nil
}

func (l *tls13Listener) Accept(ctx context.Context) (Session, error) {
	rawConn, err := l.rawLn.Accept()
	if err != nil {
		return nil, err
	}

	hsTO := l.cfg.HandshakeTimeout
	if hsTO <= 0 {
		hsTO = 10 * time.Second
	}
	_ = rawConn.SetDeadline(time.Now().Add(hsTO))

	tlsConn := tls.Server(rawConn, l.tlsC)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("transport: TLS 1.3 server handshake failed: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	return newTLS13Session(tlsConn, l.cfg)
}

func (l *tls13Listener) Addr() net.Addr {
	return l.rawLn.Addr()
}

func (l *tls13Listener) Metadata() TransportMetadata {
	return l.meta
}

func (l *tls13Listener) Close() error {
	return l.rawLn.Close()
}

// tls13Dialer implements Dialer for Connector Agent outbound connections.
type tls13Dialer struct {
	cfg  TLS13Config
	meta TransportMetadata
}

// NewTLS13Dialer builds a strict TLS 1.3 outbound dialer with ServerName verification.
func NewTLS13Dialer(cfg TLS13Config) Dialer {
	meta := DefaultTransportMetadata(cfg.DevEphemeralCert)
	if cfg.MaxConcurrentStreams > 0 {
		meta.MaxConcurrentStreams = cfg.MaxConcurrentStreams
	}
	return &tls13Dialer{
		cfg:  cfg,
		meta: meta,
	}
}

func (d *tls13Dialer) Dial(ctx context.Context, address string) (Session, error) {
	serverName := strings.TrimSpace(d.cfg.ServerName)
	if serverName == "" {
		host, _, err := net.SplitHostPort(address)
		if err == nil && host != "" {
			serverName = host
		} else {
			serverName = "localhost"
		}
	}

	hsTO := d.cfg.HandshakeTimeout
	if hsTO <= 0 {
		hsTO = 10 * time.Second
	}

	netDialer := &net.Dialer{Timeout: hsTO}
	rawConn, err := netDialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("transport: dial %s failed: %w", address, err)
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		RootCAs:            d.cfg.RootCAs,
		ServerName:         serverName,
		NextProtos:         []string{protocol.ProtocolVersion},
		InsecureSkipVerify: false,
	}
	if len(d.cfg.ServerCert.Certificate) > 0 {
		tlsCfg.Certificates = []tls.Certificate{d.cfg.ServerCert}
	}

	_ = rawConn.SetDeadline(time.Now().Add(hsTO))
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("transport: TLS 1.3 client handshake failed: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	return newTLS13Session(tlsConn, d.cfg)
}

func (d *tls13Dialer) Metadata() TransportMetadata {
	return d.meta
}

// EphemeralTLSBundle contains a generated ECDSA P-256 certificate and Root CA pool for local development and automated E2E tests.
// It is explicitly marked as DevEphemeralCert=true and must never be claimed as a production ACME certificate.
type EphemeralTLSBundle struct {
	Certificate tls.Certificate
	CertPEM     []byte
	KeyPEM      []byte
	CertPool    *x509.CertPool
}

// GenerateDevEphemeralTLSBundle generates a self-signed ECDSA P-256 TLS 1.3 certificate valid for the given DNS names and IPs.
func GenerateDevEphemeralTLSBundle(hosts []string, validFor time.Duration) (*EphemeralTLSBundle, error) {
	if validFor <= 0 {
		validFor = 24 * time.Hour
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("transport: generate serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"MCQUEENLINK Local Dev Ephemeral Transport CA"},
			CommonName:   "mcqueenlink-dev-relay.local",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1", "::1", "mcqueenlink-dev-relay.local"}
	}
	for _, h := range hosts {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		if ip := net.ParseIP(trimmed); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, trimmed)
		}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("transport: create x509 cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("transport: marshal ecdsa key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("transport: load x509 keypair: %w", err)
	}
	parsedCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, fmt.Errorf("transport: parse x509 cert: %w", err)
	}
	tlsCert.Leaf = parsedCert

	pool := x509.NewCertPool()
	pool.AddCert(parsedCert)

	return &EphemeralTLSBundle{
		Certificate: tlsCert,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		CertPool:    pool,
	}, nil
}
