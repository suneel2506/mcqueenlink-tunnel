package websocket

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	gorillaws "github.com/gorilla/websocket"
	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

const (
	writeWait      = 10 * time.Second
	pongWait       = 45 * time.Second
	pingPeriod     = 30 * time.Second
	maxMessageSize = 4096
	sendQueueSize  = 64
)

// Client represents a single authenticated, organization-scoped WebSocket connection.
type Client struct {
	hub    *Hub
	conn   *gorillaws.Conn
	orgID  string
	userID string
	send   chan []byte
	once   sync.Once
}

func (c *Client) closeSend() {
	c.once.Do(func() {
		close(c.send)
	})
}

// Hub manages organization-isolated WebSocket subscriptions and broadcasts.
type Hub struct {
	mu             sync.RWMutex
	rooms          map[string]map[*Client]struct{}
	allowedOrigins map[string]struct{}
	auth           *middleware.Authenticator
	logger         *slog.Logger
	closed         bool
}

// NewHub creates a new tenant-scoped WebSocket Hub.
func NewHub(auth *middleware.Authenticator, allowedOrigins []string, logger *slog.Logger) *Hub {
	origins := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		origins[strings.TrimRight(strings.TrimSpace(o), "/")] = struct{}{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Hub{
		rooms:          make(map[string]map[*Client]struct{}),
		allowedOrigins: origins,
		auth:           auth,
		logger:         logger,
	}
}

// ServeWS authenticates the request, verifies organization membership, checks Origin,
// and upgrades the connection into an organization-scoped event stream.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())

	principal, orgID, appErr := h.auth.AuthenticateRequest(r, true, true)
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	upgrader := gorillaws.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 4096,
		CheckOrigin:     h.checkOrigin,
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		h.logger.Warn("ws_upgrade_failed",
			slog.String("request_id", reqID),
			slog.String("organization_id", orgID),
			slog.String("error", err.Error()),
		)
		return
	}

	client := &Client{
		hub:    h,
		conn:   conn,
		orgID:  orgID,
		userID: principal.UserID,
		send:   make(chan []byte, sendQueueSize),
	}

	if !h.register(client) {
		_ = conn.Close()
		return
	}

	// Send initial connection acknowledgement event to confirm active org room.
	ack := models.WSEvent{
		Version:        "1",
		Type:           models.WSEventConnected,
		OrganizationID: orgID,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Payload: map[string]any{
			"organizationId": orgID,
			"channels": []models.WSEventType{
				models.WSEventTunnelStatus,
				models.WSEventConnectorHealth,
				models.WSEventTrafficUpdate,
				models.WSEventNotificationCreated,
				models.WSEventLogEntry,
				models.WSEventSecurityEvent,
				models.WSEventDashboardRefresh,
			},
		},
	}
	if encoded, err := json.Marshal(ack); err == nil {
		select {
		case client.send <- encoded:
		default:
		}
	}

	go client.writePump()
	go client.readPump()
}

func (h *Hub) checkOrigin(r *http.Request) bool {
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	// Non-browser clients (CLI, tests) may omit Origin header; browser requests must match allowlist.
	if origin == "" {
		return true
	}
	_, ok := h.allowedOrigins[origin]
	return ok
}

func (h *Hub) register(c *Client) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	if h.rooms[c.orgID] == nil {
		h.rooms[c.orgID] = make(map[*Client]struct{})
	}
	h.rooms[c.orgID][c] = struct{}{}
	return true
}

func (h *Hub) unregister(c *Client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if clients, ok := h.rooms[c.orgID]; ok {
		if _, exists := clients[c]; exists {
			delete(clients, c)
			c.closeSend()
			if len(clients) == 0 {
				delete(h.rooms, c.orgID)
			}
		}
	}
}

// BroadcastToOrg fans out a typed event strictly to authenticated clients subscribed to orgID.
// Slow clients that fill their bounded buffer are disconnected cleanly (backpressure protection).
func (h *Hub) BroadcastToOrg(orgID string, event models.WSEvent) {
	encoded, err := json.Marshal(event)
	if err != nil {
		h.logger.Error("ws_marshal_failed", slog.String("error", err.Error()))
		return
	}

	h.mu.RLock()
	clients := h.rooms[orgID]
	targets := make([]*Client, 0, len(clients))
	for c := range clients {
		targets = append(targets, c)
	}
	h.mu.RUnlock()

	for _, c := range targets {
		select {
		case c.send <- encoded:
		default:
			h.logger.Warn("ws_client_backpressure_disconnect",
				slog.String("organization_id", orgID),
				slog.String("user_id", c.userID),
			)
			h.unregister(c)
			_ = c.conn.Close()
		}
	}
}

// ClientCount returns active WebSocket clients for orgID (useful for diagnostics and tests).
func (h *Hub) ClientCount(orgID string) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.rooms[orgID])
}

// TotalClientCount returns total active WebSocket clients across all organization rooms.
func (h *Hub) TotalClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	total := 0
	for _, clients := range h.rooms {
		total += len(clients)
	}
	return total
}

// Close gracefully closes all active WebSocket connections during server shutdown.
func (h *Hub) Close() {
	h.mu.Lock()
	h.closed = true
	all := make([]*Client, 0)
	for orgID, clients := range h.rooms {
		for c := range clients {
			all = append(all, c)
		}
		delete(h.rooms, orgID)
	}
	h.mu.Unlock()

	for _, c := range all {
		c.closeSend()
		_ = c.conn.Close()
	}
}

func (c *Client) readPump() {
	defer func() {
		c.hub.unregister(c)
		_ = c.conn.Close()
	}()

	c.conn.SetReadLimit(maxMessageSize)
	_ = c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(pongWait))
	})

	for {
		// Consume client control frames / optional ping payloads until disconnect.
		if _, _, err := c.conn.ReadMessage(); err != nil {
			break
		}
	}
}

func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()

	for {
		select {
		case message, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				_ = c.conn.WriteMessage(gorillaws.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(gorillaws.TextMessage, message); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(gorillaws.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
