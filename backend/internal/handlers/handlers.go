package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
	ws "github.com/mcqueenlink/tunnel/backend/internal/websocket"
)

// APIHandlers exposes REST endpoints and the WebSocket upgrade endpoint.
type APIHandlers struct {
	svc         *services.ControlService
	auth        *middleware.Authenticator
	hub         *ws.Hub
	rateLimiter *middleware.RateLimiter
}

// NewAPIHandlers creates an APIHandlers instance wired to ControlService, Authenticator, and WebSocket Hub.
func NewAPIHandlers(svc *services.ControlService, auth *middleware.Authenticator, hub *ws.Hub, rateLimiter ...*middleware.RateLimiter) *APIHandlers {
	var rl *middleware.RateLimiter
	if len(rateLimiter) > 0 {
		rl = rateLimiter[0]
	}
	return &APIHandlers{svc: svc, auth: auth, hub: hub, rateLimiter: rl}
}

func (h *APIHandlers) wrapOrgScoped(scopes []string, fn http.HandlerFunc) http.Handler {
	handler := http.Handler(fn)
	if len(scopes) > 0 {
		handler = middleware.RequireScope(scopes...)(handler)
	}
	handler = h.auth.WithOrgRateLimit(h.rateLimiter)(handler)
	return h.auth.RequireAuth(true, handler)
}

// RegisterRoutes mounts REST and WebSocket endpoints on a Go 1.22+ ServeMux.
func (h *APIHandlers) RegisterRoutes(mux *http.ServeMux) {
	// Public health checks
	mux.HandleFunc("GET /api/v1/health", h.handleHealth)
	mux.HandleFunc("GET /api/v1/health/components", h.handleHealthComponents)

	// Authenticated user-scoped organization listing
	mux.Handle("GET /api/v1/organizations", h.auth.RequireAuth(false, middleware.RequireScope("org:read")(http.HandlerFunc(h.handleListOrganizations))))

	// Authenticated + organization-scoped tunnel CRUD, lifecycle & events (Phases 2 & 4)
	mux.Handle("GET /api/v1/tunnels", h.wrapOrgScoped([]string{"tunnels:read"}, h.handleListTunnels))
	mux.Handle("POST /api/v1/tunnels", h.wrapOrgScoped([]string{"tunnels:write"}, h.handleCreateTunnel))
	mux.Handle("GET /api/v1/tunnels/{id}", h.wrapOrgScoped([]string{"tunnels:read"}, h.handleGetTunnel))
	mux.Handle("PATCH /api/v1/tunnels/{id}", h.wrapOrgScoped([]string{"tunnels:write"}, h.handleUpdateTunnel))
	mux.Handle("DELETE /api/v1/tunnels/{id}", h.wrapOrgScoped([]string{"tunnels:write"}, h.handleDeleteTunnel))
	mux.Handle("POST /api/v1/tunnels/{id}/start", h.wrapOrgScoped([]string{"tunnels:write"}, h.handleStartTunnel))
	mux.Handle("POST /api/v1/tunnels/{id}/stop", h.wrapOrgScoped([]string{"tunnels:write"}, h.handleStopTunnel))
	mux.Handle("POST /api/v1/tunnels/{id}/restart", h.wrapOrgScoped([]string{"tunnels:write"}, h.handleRestartTunnel))
	mux.Handle("GET /api/v1/tunnels/{id}/events", h.wrapOrgScoped([]string{"tunnels:read"}, h.handleListTunnelEvents))

	// Authenticated + organization-scoped connector management, enrollments, rotation, revocation & events (Phase 5)
	mux.Handle("GET /api/v1/connectors", h.wrapOrgScoped([]string{"connectors:read"}, h.handleListConnectors))
	mux.Handle("POST /api/v1/connectors/enrollments", h.wrapOrgScoped([]string{"connectors:write", "connectors:register"}, h.handleCreateConnectorEnrollment))
	mux.Handle("GET /api/v1/connectors/{id}", h.wrapOrgScoped([]string{"connectors:read"}, h.handleGetConnector))
	mux.Handle("PATCH /api/v1/connectors/{id}", h.wrapOrgScoped([]string{"connectors:write"}, h.handleUpdateConnector))
	mux.Handle("DELETE /api/v1/connectors/{id}", h.wrapOrgScoped([]string{"connectors:write"}, h.handleDeleteConnector))
	mux.Handle("POST /api/v1/connectors/{id}/revoke", h.wrapOrgScoped([]string{"connectors:write"}, h.handleRevokeConnector))
	mux.Handle("POST /api/v1/connectors/{id}/rotate-token", h.wrapOrgScoped([]string{"connectors:write"}, h.handleRotateConnectorToken))
	mux.Handle("GET /api/v1/connectors/{id}/events", h.wrapOrgScoped([]string{"connectors:read"}, h.handleListConnectorEvents))

	// Connector Agent Enrollment, Heartbeat & Config Sync endpoints (authenticated via enrollment/agent token hashes)
	mux.HandleFunc("POST /api/v1/agent/enroll", h.handleAgentEnroll)
	mux.HandleFunc("POST /api/v1/agent/heartbeat", h.handleAgentHeartbeat)
	mux.HandleFunc("GET /api/v1/agent/config", h.handleAgentConfig)

	// Phase 9 Relay Runtime Status endpoint
	mux.HandleFunc("GET /api/v1/relay/status", h.handleRelayStatus)

	// Authenticated + organization-scoped Analytics, Connector Monitoring & Logs Explorer (Phase 8)
	mux.Handle("GET /api/v1/analytics/overview", h.wrapOrgScoped([]string{"logs:read", "analytics:read"}, h.handleOverviewAnalytics))
	mux.Handle("GET /api/v1/analytics/traffic", h.wrapOrgScoped([]string{"logs:read", "analytics:read"}, h.handleTrafficAnalytics))
	mux.Handle("GET /api/v1/analytics/tunnels", h.wrapOrgScoped([]string{"logs:read", "analytics:read"}, h.handleTunnelAnalytics))
	mux.Handle("GET /api/v1/analytics/connectors", h.wrapOrgScoped([]string{"logs:read", "analytics:read", "connectors:read"}, h.handleConnectorMonitoring))
	mux.Handle("GET /api/v1/logs", h.wrapOrgScoped([]string{"logs:read", "analytics:read"}, h.handleListLogs))
	mux.Handle("GET /api/v1/logs/{id}", h.wrapOrgScoped([]string{"logs:read", "analytics:read"}, h.handleGetLogEntry))

	// Authenticated + organization-scoped real-time WebSocket stream
	if h.hub != nil {
		mux.HandleFunc("GET /api/v1/ws", h.hub.ServeWS)
	}
}

func (h *APIHandlers) handleHealth(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	health := h.svc.Health(r.Context())
	statusCode := http.StatusOK
	if health.Status != "healthy" {
		statusCode = http.StatusServiceUnavailable
	}
	apperrors.WriteJSON(w, statusCode, reqID, health, nil, "")
}

func (h *APIHandlers) handleListOrganizations(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	page, pageSize := parsePaginationParams(r)

	orgs, pagination, err := h.svc.ListOrganizations(r.Context(), principal, page, pageSize)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, orgs, &pagination, "")
}

func (h *APIHandlers) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	page, pageSize := parsePaginationParams(r)

	filter := models.TunnelListFilter{
		Search:        r.URL.Query().Get("search"),
		Status:        r.URL.Query().Get("status"),
		DesiredState:  r.URL.Query().Get("desiredState"),
		ObservedState: r.URL.Query().Get("observedState"),
		SortBy:        r.URL.Query().Get("sortBy"),
		SortDir:       r.URL.Query().Get("sortDir"),
		Page:          page,
		PageSize:      pageSize,
	}

	tunnels, pagination, err := h.svc.ListTunnels(r.Context(), orgID, filter)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, tunnels, &pagination, "")
}

func (h *APIHandlers) handleCreateTunnel(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateTunnelRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	created, err := h.svc.CreateTunnel(r.Context(), principal, orgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, created, nil, "Tunnel persisted to PostgreSQL control plane.")
}

func (h *APIHandlers) handleGetTunnel(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	tunnelID := r.PathValue("id")

	tunnel, err := h.svc.GetTunnel(r.Context(), orgID, tunnelID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, tunnel, nil, "")
}

func (h *APIHandlers) handleUpdateTunnel(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tunnelID := r.PathValue("id")

	var req models.UpdateTunnelRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	updated, err := h.svc.UpdateTunnel(r.Context(), principal, orgID, tunnelID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "")
}

func (h *APIHandlers) handleDeleteTunnel(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tunnelID := r.PathValue("id")

	if err := h.svc.DeleteTunnel(r.Context(), principal, orgID, tunnelID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"deleted":  true,
		"tunnelId": tunnelID,
	}, nil, "")
}

func (h *APIHandlers) handleStartTunnel(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tunnelID := r.PathValue("id")

	updated, err := h.svc.StartTunnel(r.Context(), principal, orgID, tunnelID, reqID, h.auth.ClientIP(r))
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Desired state set to running. Actual connection awaits an active connector.")
}

func (h *APIHandlers) handleStopTunnel(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tunnelID := r.PathValue("id")

	updated, err := h.svc.StopTunnel(r.Context(), principal, orgID, tunnelID, reqID, h.auth.ClientIP(r))
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Desired state set to stopped.")
}

func (h *APIHandlers) handleRestartTunnel(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tunnelID := r.PathValue("id")

	updated, err := h.svc.RestartTunnel(r.Context(), principal, orgID, tunnelID, reqID, h.auth.ClientIP(r))
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Restart requested. Actual connection awaits an active connector.")
}

func (h *APIHandlers) handleListTunnelEvents(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	tunnelID := r.PathValue("id")
	page, pageSize := parsePaginationParams(r)

	events, pagination, err := h.svc.ListTunnelEvents(r.Context(), orgID, tunnelID, page, pageSize)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, events, &pagination, "")
}

func (h *APIHandlers) handleListConnectors(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	page, pageSize := parsePaginationParams(r)

	filter := models.ConnectorListFilter{
		Search:   r.URL.Query().Get("search"),
		Status:   r.URL.Query().Get("status"),
		OS:       r.URL.Query().Get("os"),
		Platform: r.URL.Query().Get("platform"),
		SortBy:   r.URL.Query().Get("sortBy"),
		SortDir:  r.URL.Query().Get("sortDir"),
		Page:     page,
		PageSize: pageSize,
	}

	connectors, pagination, err := h.svc.ListConnectors(r.Context(), orgID, filter)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, connectors, &pagination, "")
}

func (h *APIHandlers) handleCreateConnectorEnrollment(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateConnectorEnrollmentRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	res, err := h.svc.CreateConnectorEnrollment(r.Context(), principal, orgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	apperrors.WriteJSON(w, http.StatusCreated, reqID, res, nil, "Single-use enrollment token issued. Copy it now; only its SHA-256 hash is stored.")
}

func (h *APIHandlers) handleGetConnector(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	connectorID := r.PathValue("id")

	connector, err := h.svc.GetConnector(r.Context(), orgID, connectorID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, connector, nil, "")
}

func (h *APIHandlers) handleUpdateConnector(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	connectorID := r.PathValue("id")

	var req models.UpdateConnectorRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	updated, err := h.svc.UpdateConnector(r.Context(), principal, orgID, connectorID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "")
}

func (h *APIHandlers) handleDeleteConnector(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	connectorID := r.PathValue("id")

	if err := h.svc.DeleteConnector(r.Context(), principal, orgID, connectorID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"deleted":     true,
		"connectorId": connectorID,
	}, nil, "")
}

func (h *APIHandlers) handleRevokeConnector(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	connectorID := r.PathValue("id")

	var req models.RevokeConnectorRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeOptionalJSON(r, &req); err != nil {
			apperrors.WriteError(w, reqID, err)
			return
		}
	}

	revoked, err := h.svc.RevokeConnector(r.Context(), principal, orgID, connectorID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, revoked, nil, "Connector revoked and credentials invalidated.")
}

func (h *APIHandlers) handleRotateConnectorToken(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	connectorID := r.PathValue("id")

	res, err := h.svc.RotateConnectorToken(r.Context(), principal, orgID, connectorID, reqID, h.auth.ClientIP(r))
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	apperrors.WriteJSON(w, http.StatusOK, reqID, res, nil, res.Message)
}

func (h *APIHandlers) handleListConnectorEvents(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	connectorID := r.PathValue("id")
	page, pageSize := parsePaginationParams(r)

	events, pagination, err := h.svc.ListConnectorEvents(r.Context(), orgID, connectorID, page, pageSize)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, events, &pagination, "")
}

func (h *APIHandlers) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	var req models.AgentEnrollRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeOptionalJSON(r, &req); err != nil {
			apperrors.WriteError(w, reqID, err)
			return
		}
	}

	bearer := extractBearerHeader(r)
	headerOrgID := strings.TrimSpace(r.Header.Get("X-Organization-ID"))
	res, err := h.svc.AgentEnroll(r.Context(), bearer, headerOrgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	apperrors.WriteJSON(w, http.StatusOK, reqID, res, nil, res.Message)
}

func (h *APIHandlers) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	var req models.AgentHeartbeatRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeOptionalJSON(r, &req); err != nil {
			apperrors.WriteError(w, reqID, err)
			return
		}
	}

	bearer := extractBearerHeader(r)
	headerOrgID := strings.TrimSpace(r.Header.Get("X-Organization-ID"))
	res, err := h.svc.AgentHeartbeat(r.Context(), bearer, headerOrgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	apperrors.WriteJSON(w, http.StatusOK, reqID, res, nil, "")
}

func (h *APIHandlers) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	bearer := extractBearerHeader(r)
	headerOrgID := strings.TrimSpace(r.Header.Get("X-Organization-ID"))
	queryConnectorID := strings.TrimSpace(r.URL.Query().Get("connectorId"))

	res, err := h.svc.GetAgentConfig(r.Context(), bearer, headerOrgID, queryConnectorID, h.auth.ClientIP(r))
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	apperrors.WriteJSON(w, http.StatusOK, reqID, res, nil, "")
}

func (h *APIHandlers) handleRelayStatus(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	status := h.svc.GetRelayStatus()
	apperrors.WriteJSON(w, http.StatusOK, reqID, status, nil, "")
}

func extractBearerHeader(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	return ""
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return apperrors.BadRequest("PAYLOAD_TOO_LARGE", "Request payload exceeds maximum allowed size.", "")
		}
		return apperrors.BadRequest("INVALID_JSON", "Request body contains invalid or unsupported JSON fields.", "")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return apperrors.BadRequest("INVALID_JSON", "Request body must contain a single JSON object.", "")
	}
	return nil
}

// handleListDomains moved to domain_handlers.go

// handleOverviewAnalytics and handleListLogs moved to monitoring_handlers.go


func parsePaginationParams(r *http.Request) (int, int) {
	page := 1
	pageSize := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			page = v
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("pageSize")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			pageSize = v
		}
	}
	return page, pageSize
}

func decodeStrictJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return apperrors.BadRequest("EMPTY_BODY", "Request body must not be empty.", "")
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return apperrors.BadRequest("PAYLOAD_TOO_LARGE", "Request payload exceeds maximum allowed size.", "")
		}
		return apperrors.BadRequest("INVALID_JSON", "Request body contains invalid or unsupported JSON fields.", "")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return apperrors.BadRequest("INVALID_JSON", "Request body must contain a single JSON object.", "")
	}
	return nil
}
