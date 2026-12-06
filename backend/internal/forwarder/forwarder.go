package forwarder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
	"github.com/mcqueenlink/tunnel/backend/internal/transport"
)

const (
	// DefaultRequestTimeout is applied when HTTPRequestPayload.TimeoutMs is unset.
	DefaultRequestTimeout = 30 * time.Second
	// DefaultWSHandshakeTimeout bounds the local WebSocket origin upgrade handshake.
	DefaultWSHandshakeTimeout = 10 * time.Second
)

// WSStream represents an active bidirectional WebSocket stream bridged by the Connector Agent to a local WS origin.
type WSStream struct {
	streamID  string
	tunnelID  string
	conn      *websocket.Conn
	writeMu   sync.Mutex
	closeOnce sync.Once
	closedCh  chan struct{}
}

// Forwarder executes real HTTP requests and WebSocket streams from the Connector Agent to local origin services.
type Forwarder struct {
	httpClient   *http.Client
	maxBodyBytes int64
	maxWSBytes   int64
	streamsMu    sync.RWMutex
	wsStreams    map[string]*WSStream
}

// safeLocalDialContext resolves the target host at connection time and verifies that every resolved IP
// is an allowed local/loopback/RFC1918 address (blocking cloud metadata 169.254.169.254 and public IPs
// even if a local hostname attempts DNS rebinding).
func safeLocalDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("forwarder: invalid dial address %q: %w", addr, err)
	}
	if _, err := models.ValidateServiceAddress(host); err != nil {
		return nil, fmt.Errorf("forwarder: blocked dial host %q: %w", host, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("forwarder: resolve local host %q failed: %w", host, err)
	}
	for _, candidate := range ips {
		ipStr := candidate.IP.String()
		if _, vErr := models.ValidateServiceAddress(ipStr); vErr != nil {
			return nil, fmt.Errorf("forwarder: DNS rebinding blocked for %q -> %s: %w", host, ipStr, vErr)
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
}

// New creates a local reverse-proxy Forwarder with strict SSRF validation, DNS-rebinding protection, and body size limits.
func New(maxBodyBytes, maxWSBytes int64) *Forwarder {
	if maxBodyBytes <= 0 {
		maxBodyBytes = protocol.MaxHTTPBodyBytes
	}
	if maxWSBytes <= 0 {
		maxWSBytes = protocol.MaxWSFrameBytes
	}

	tr := &http.Transport{
		DialContext:         safeLocalDialContext,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true, // Preserve origin Content-Encoding transparently
	}

	return &Forwarder{
		httpClient: &http.Client{
			Transport: tr,
			// Do not follow redirects on the connector; return 3xx Location headers directly to the client.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxBodyBytes: maxBodyBytes,
		maxWSBytes:   maxWSBytes,
		wsStreams:    make(map[string]*WSStream),
	}
}

// resolveAndValidateLocalTarget verifies that the route points strictly to localhost, loopback, or RFC1918 LAN
// (never cloud metadata 169.254.169.254 or public IPs) and constructs the full target URL.
func resolveAndValidateLocalTarget(route protocol.TunnelRouteConfig, reqPath, rawQuery string, forWebSocket bool) (*url.URL, error) {
	serviceAddr := strings.TrimSpace(route.ServiceAddress)
	servicePort := route.ServicePort
	servicePath := strings.TrimSpace(route.ServicePath)

	if serviceAddr == "" || servicePort <= 0 {
		addr, port, sp, err := models.ParseLocalOriginParts(route.LocalOrigin, route.Protocol)
		if err != nil {
			return nil, fmt.Errorf("invalid local origin configuration: %w", err)
		}
		serviceAddr = addr
		servicePort = port
		if servicePath == "" {
			servicePath = sp
		}
	}

	validatedAddr, err := models.ValidateServiceAddress(serviceAddr)
	if err != nil {
		return nil, fmt.Errorf("disallowed local service address: %w", err)
	}
	validatedPort, err := models.ValidateServicePort(servicePort)
	if err != nil {
		return nil, fmt.Errorf("invalid local service port: %w", err)
	}

	scheme := "http"
	if strings.EqualFold(route.Protocol, "HTTPS") {
		scheme = "https"
	}
	if forWebSocket {
		if scheme == "https" {
			scheme = "wss"
		} else {
			scheme = "ws"
		}
	}

	hostPort := fmt.Sprintf("%s:%d", validatedAddr, validatedPort)
	if strings.Contains(validatedAddr, ":") && !strings.HasPrefix(validatedAddr, "[") {
		hostPort = fmt.Sprintf("[%s]:%d", validatedAddr, validatedPort)
	}

	cleanReqPath := strings.TrimSpace(reqPath)
	if cleanReqPath == "" {
		cleanReqPath = "/"
	}
	if !strings.HasPrefix(cleanReqPath, "/") {
		cleanReqPath = "/" + cleanReqPath
	}

	finalPath := cleanReqPath
	if servicePath != "" && servicePath != "/" {
		basePrefix := "/" + strings.Trim(servicePath, "/")
		if cleanReqPath == "/" {
			finalPath = basePrefix
		} else if !strings.HasPrefix(cleanReqPath, basePrefix+"/") && cleanReqPath != basePrefix {
			finalPath = basePrefix + cleanReqPath
		}
	}

	return &url.URL{
		Scheme:   scheme,
		Host:     hostPort,
		Path:     finalPath,
		RawQuery: rawQuery,
	}, nil
}

// ForwardHTTP executes a real HTTP request against the local service and returns the structured HTTPResponsePayload.
func (f *Forwarder) ForwardHTTP(ctx context.Context, route protocol.TunnelRouteConfig, req protocol.HTTPRequestPayload) protocol.HTTPResponsePayload {
	started := time.Now()

	if !route.Enabled || strings.ToLower(strings.TrimSpace(route.DesiredState)) == "stopped" {
		return protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  http.StatusServiceUnavailable,
			ErrorCode:   "TUNNEL_STOPPED",
			ErrorDetail: "Tunnel is currently stopped by organization configuration.",
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}

	if int64(len(req.Body)) > f.maxBodyBytes {
		return protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  http.StatusRequestEntityTooLarge,
			ErrorCode:   "REQUEST_BODY_TOO_LARGE",
			ErrorDetail: fmt.Sprintf("Request body exceeds maximum allowed size (%d bytes).", f.maxBodyBytes),
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}

	targetURL, err := resolveAndValidateLocalTarget(route, req.Path, req.RawQuery, false)
	if err != nil {
		return protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  http.StatusBadGateway,
			ErrorCode:   "INVALID_LOCAL_ORIGIN",
			ErrorDetail: err.Error(),
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}

	timeout := DefaultRequestTimeout
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}

	httpReq, err := http.NewRequestWithContext(reqCtx, method, targetURL.String(), bytes.NewReader(req.Body))
	if err != nil {
		return protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  http.StatusBadGateway,
			ErrorCode:   "REQUEST_BUILD_FAILED",
			ErrorDetail: err.Error(),
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}

	// Copy safe headers after removing hop-by-hop headers
	filteredIn := protocol.FilterHopByHopHeaders(http.Header(req.Headers))
	for k, vals := range filteredIn {
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	if req.Hostname != "" {
		httpReq.Header.Set("X-Forwarded-Host", req.Hostname)
	}
	if req.RemoteAddr != "" {
		httpReq.Header.Set("X-Forwarded-For", req.RemoteAddr)
	}
	if req.ForwardedProto != "" {
		httpReq.Header.Set("X-Forwarded-Proto", req.ForwardedProto)
	}
	httpReq.Header.Set("X-MCQueenLink-Tunnel-ID", route.TunnelID)

	resp, err := f.httpClient.Do(httpReq)
	if err != nil {
		code := "LOCAL_ORIGIN_UNREACHABLE"
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			code = "LOCAL_ORIGIN_TIMEOUT"
			status = http.StatusGatewayTimeout
		}
		return protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  status,
			ErrorCode:   code,
			ErrorDetail: fmt.Sprintf("Failed to reach local service %s: %v", targetURL.Host, err),
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}
	defer func() { _ = resp.Body.Close() }()

	limited := io.LimitReader(resp.Body, f.maxBodyBytes+1)
	respBody, readErr := io.ReadAll(limited)
	if readErr != nil {
		return protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  http.StatusBadGateway,
			ErrorCode:   "LOCAL_ORIGIN_READ_ERROR",
			ErrorDetail: fmt.Sprintf("Error reading response from local origin: %v", readErr),
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}
	if int64(len(respBody)) > f.maxBodyBytes {
		return protocol.HTTPResponsePayload{
			RequestID:   req.RequestID,
			TunnelID:    req.TunnelID,
			StatusCode:  http.StatusBadGateway,
			ErrorCode:   "RESPONSE_BODY_TOO_LARGE",
			ErrorDetail: fmt.Sprintf("Local origin response body exceeded %d bytes limit.", f.maxBodyBytes),
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}

	outHeaders := protocol.FilterHopByHopHeaders(resp.Header)
	return protocol.HTTPResponsePayload{
		RequestID:  req.RequestID,
		TunnelID:   req.TunnelID,
		StatusCode: resp.StatusCode,
		Headers:    outHeaders,
		Body:       respBody,
		LatencyMs:  time.Since(started).Milliseconds(),
	}
}

// OpenWebSocket dials the local WebSocket origin and registers an active bidirectional WSStream.
// It returns the WSUpgradeResponsePayload to send back to the Relay and spawns a reader loop forwarding local frames to session.
func (f *Forwarder) OpenWebSocket(
	ctx context.Context,
	session transport.Session,
	route protocol.TunnelRouteConfig,
	req protocol.WSUpgradeRequestPayload,
) protocol.WSUpgradeResponsePayload {
	if !route.Enabled || strings.ToLower(strings.TrimSpace(route.DesiredState)) == "stopped" {
		return protocol.WSUpgradeResponsePayload{
			StreamID:     req.StreamID,
			RequestID:    req.RequestID,
			TunnelID:     req.TunnelID,
			Accepted:     false,
			StatusCode:   http.StatusServiceUnavailable,
			ErrorCode:    "TUNNEL_STOPPED",
			ErrorMessage: "Tunnel is stopped.",
		}
	}

	targetURL, err := resolveAndValidateLocalTarget(route, req.Path, req.RawQuery, true)
	if err != nil {
		return protocol.WSUpgradeResponsePayload{
			StreamID:     req.StreamID,
			RequestID:    req.RequestID,
			TunnelID:     req.TunnelID,
			Accepted:     false,
			StatusCode:   http.StatusBadGateway,
			ErrorCode:    "INVALID_LOCAL_ORIGIN",
			ErrorMessage: err.Error(),
		}
	}

	dialer := websocket.Dialer{
		NetDialContext:   safeLocalDialContext,
		HandshakeTimeout: DefaultWSHandshakeTimeout,
		Subprotocols:     req.Subprotocols,
	}
	reqHeaders := protocol.FilterWSUpgradeHeaders(req.Headers)
	if req.Hostname != "" {
		reqHeaders.Set("X-Forwarded-Host", req.Hostname)
	}
	if req.RemoteAddr != "" {
		reqHeaders.Set("X-Forwarded-For", req.RemoteAddr)
	}

	wsConn, httpResp, err := dialer.DialContext(ctx, targetURL.String(), reqHeaders)
	if err != nil {
		status := http.StatusBadGateway
		if httpResp != nil && httpResp.StatusCode > 0 {
			status = httpResp.StatusCode
		}
		return protocol.WSUpgradeResponsePayload{
			StreamID:     req.StreamID,
			RequestID:    req.RequestID,
			TunnelID:     req.TunnelID,
			Accepted:     false,
			StatusCode:   status,
			ErrorCode:    "WS_ORIGIN_DIAL_FAILED",
			ErrorMessage: fmt.Sprintf("Failed to upgrade WebSocket on local origin %s: %v", targetURL.Host, err),
		}
	}

	wsConn.SetReadLimit(f.maxWSBytes)
	stream := &WSStream{
		streamID: req.StreamID,
		tunnelID: req.TunnelID,
		conn:     wsConn,
		closedCh: make(chan struct{}),
	}

	f.streamsMu.Lock()
	f.wsStreams[req.StreamID] = stream
	f.streamsMu.Unlock()

	// Pump frames from local WebSocket origin -> Relay Session
	go f.pumpLocalToRelay(session, route.OrganizationID, route.ConnectorID, stream)

	var respHeaders map[string][]string
	if httpResp != nil {
		respHeaders = protocol.FilterHopByHopHeaders(httpResp.Header)
	}
	return protocol.WSUpgradeResponsePayload{
		StreamID:    req.StreamID,
		RequestID:   req.RequestID,
		TunnelID:    req.TunnelID,
		Accepted:    true,
		StatusCode:  http.StatusSwitchingProtocols,
		Subprotocol: wsConn.Subprotocol(),
		Headers:     respHeaders,
	}
}

func (f *Forwarder) pumpLocalToRelay(session transport.Session, orgID, connectorID string, stream *WSStream) {
	defer func() {
		f.CloseWebSocketStream(stream.streamID, websocket.CloseNormalClosure, "origin closed")
	}()

	for {
		msgType, data, err := stream.conn.ReadMessage()
		if err != nil {
			closeCode := websocket.CloseNormalClosure
			reason := "local origin closed"
			var closeErr *websocket.CloseError
			if errors.As(err, &closeErr) {
				closeCode = closeErr.Code
				reason = closeErr.Text
			}
			closeEnv, envErr := protocol.NewEnvelope(
				protocol.MsgWSClose,
				"",
				stream.streamID,
				orgID,
				connectorID,
				stream.tunnelID,
				protocol.WSClosePayload{
					StreamID:  stream.streamID,
					TunnelID:  stream.tunnelID,
					CloseCode: closeCode,
					Reason:    reason,
				},
			)
			if envErr == nil {
				_ = session.Send(closeEnv)
			}
			return
		}

		frameEnv, envErr := protocol.NewEnvelope(
			protocol.MsgWSFrame,
			"",
			stream.streamID,
			orgID,
			connectorID,
			stream.tunnelID,
			protocol.WSFramePayload{
				StreamID:    stream.streamID,
				TunnelID:    stream.tunnelID,
				MessageType: msgType,
				Data:        data,
			},
		)
		if envErr != nil {
			return
		}
		if sendErr := session.Send(frameEnv); sendErr != nil {
			return
		}
	}
}

// DeliverWSFrame writes a WebSocket frame received from the Relay to the local WebSocket origin connection.
func (f *Forwarder) DeliverWSFrame(frame protocol.WSFramePayload) error {
	f.streamsMu.RLock()
	stream, ok := f.wsStreams[frame.StreamID]
	f.streamsMu.RUnlock()
	if !ok {
		return errors.New("forwarder: websocket stream not found")
	}

	stream.writeMu.Lock()
	defer stream.writeMu.Unlock()

	_ = stream.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return stream.conn.WriteMessage(frame.MessageType, frame.Data)
}

// CloseWebSocketStream cleanly closes and removes an active WebSocket stream.
func (f *Forwarder) CloseWebSocketStream(streamID string, closeCode int, reason string) {
	f.streamsMu.Lock()
	stream, ok := f.wsStreams[streamID]
	if ok {
		delete(f.wsStreams, streamID)
	}
	f.streamsMu.Unlock()

	if !ok || stream == nil {
		return
	}
	stream.closeOnce.Do(func() {
		close(stream.closedCh)
		stream.writeMu.Lock()
		_ = stream.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = stream.conn.WriteMessage(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(closeCode, reason),
		)
		stream.writeMu.Unlock()
		_ = stream.conn.Close()
	})
}

// CloseAll closes all active WebSocket streams on agent shutdown.
func (f *Forwarder) CloseAll() {
	f.streamsMu.RLock()
	ids := make([]string, 0, len(f.wsStreams))
	for id := range f.wsStreams {
		ids = append(ids, id)
	}
	f.streamsMu.RUnlock()

	for _, id := range ids {
		f.CloseWebSocketStream(id, websocket.CloseGoingAway, "connector shutting down")
	}
}
