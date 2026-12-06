package handlers

import (
	"net/http"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
)

// SecurityHandlers exposes Phase 7 REST endpoints for Security Overview, Access Policies,
// IP Access Rules, Rate Limit Rules, Scoped API Tokens, Active Sessions, Security Events,
// and Append-Only Audit Logs.
type SecurityHandlers struct {
	secSvc      *services.SecurityService
	auth        *middleware.Authenticator
	rateLimiter *middleware.RateLimiter
}

func NewSecurityHandlers(secSvc *services.SecurityService, auth *middleware.Authenticator, rl *middleware.RateLimiter) *SecurityHandlers {
	return &SecurityHandlers{
		secSvc:      secSvc,
		auth:        auth,
		rateLimiter: rl,
	}
}

func (h *SecurityHandlers) wrapOrg(scopes []string, fn http.HandlerFunc) http.Handler {
	handler := http.Handler(fn)
	if len(scopes) > 0 {
		handler = middleware.RequireScope(scopes...)(handler)
	}
	handler = h.auth.WithOrgRateLimit(h.rateLimiter)(handler)
	return h.auth.RequireAuth(true, handler)
}

func (h *SecurityHandlers) RegisterRoutes(mux *http.ServeMux) {
	// Security Dashboard Overview & Deterministic Policy Evaluation
	mux.Handle("GET /api/v1/security/overview", h.wrapOrg([]string{"security:read"}, h.handleOverview))
	mux.Handle("POST /api/v1/security/policies/evaluate", h.wrapOrg([]string{"security:read"}, h.handleEvaluatePolicy))

	// Access Policies CRUD & Policy Events
	mux.Handle("GET /api/v1/security/policies", h.wrapOrg([]string{"security:read"}, h.handleListPolicies))
	mux.Handle("POST /api/v1/security/policies", h.wrapOrg([]string{"security:write"}, h.handleCreatePolicy))
	mux.Handle("PATCH /api/v1/security/policies/{id}", h.wrapOrg([]string{"security:write"}, h.handleUpdatePolicy))
	mux.Handle("DELETE /api/v1/security/policies/{id}", h.wrapOrg([]string{"security:write"}, h.handleDeletePolicy))
	mux.Handle("GET /api/v1/security/policies/{id}/events", h.wrapOrg([]string{"security:read"}, h.handleListPolicyEvents))

	// IPv4 & IPv6 CIDR Access Rules
	mux.Handle("GET /api/v1/security/ip-rules", h.wrapOrg([]string{"security:read"}, h.handleListIPRules))
	mux.Handle("POST /api/v1/security/ip-rules", h.wrapOrg([]string{"security:write"}, h.handleCreateIPRule))
	mux.Handle("PATCH /api/v1/security/ip-rules/{id}", h.wrapOrg([]string{"security:write"}, h.handleUpdateIPRule))
	mux.Handle("DELETE /api/v1/security/ip-rules/{id}", h.wrapOrg([]string{"security:write"}, h.handleDeleteIPRule))

	// Rate Limit Rules
	mux.Handle("GET /api/v1/security/rate-limits", h.wrapOrg([]string{"security:read"}, h.handleListRateLimits))
	mux.Handle("POST /api/v1/security/rate-limits", h.wrapOrg([]string{"security:write"}, h.handleCreateRateLimit))
	mux.Handle("PATCH /api/v1/security/rate-limits/{id}", h.wrapOrg([]string{"security:write"}, h.handleUpdateRateLimit))
	mux.Handle("DELETE /api/v1/security/rate-limits/{id}", h.wrapOrg([]string{"security:write"}, h.handleDeleteRateLimit))

	// Security Events & Strictly Read-Only Audit Logs (no PATCH/DELETE endpoints)
	mux.Handle("GET /api/v1/security/events", h.wrapOrg([]string{"security:read"}, h.handleListSecurityEvents))
	mux.Handle("GET /api/v1/security/audit-logs", h.wrapOrg([]string{"security:read"}, h.handleListAuditLogs))

	// Session Security (User-scoped active session management)
	mux.Handle("GET /api/v1/security/sessions", h.auth.RequireAuth(false, http.HandlerFunc(h.handleListSessions)))
	mux.Handle("DELETE /api/v1/security/sessions/{id}", h.auth.RequireAuth(false, http.HandlerFunc(h.handleRevokeSession)))
	mux.Handle("POST /api/v1/security/sessions/revoke-others", h.auth.RequireAuth(false, http.HandlerFunc(h.handleRevokeOtherSessions)))

	// Organization-Scoped API Tokens
	mux.Handle("GET /api/v1/api-tokens", h.wrapOrg([]string{"tokens:read", "security:read"}, h.handleListAPITokens))
	mux.Handle("POST /api/v1/api-tokens", h.wrapOrg([]string{"tokens:write", "security:write"}, h.handleCreateAPIToken))
	mux.Handle("DELETE /api/v1/api-tokens/{id}", h.wrapOrg([]string{"tokens:write", "security:write"}, h.handleRevokeAPIToken))
}

func (h *SecurityHandlers) handleOverview(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	overview, err := h.secSvc.GetOverview(r.Context(), principal, orgID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, overview, nil, "")
}

func (h *SecurityHandlers) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	policies, err := h.secSvc.ListAccessPolicies(r.Context(), principal, orgID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, policies, nil, "")
}

func (h *SecurityHandlers) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateAccessPolicyRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	created, err := h.secSvc.CreateAccessPolicy(r.Context(), principal, orgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, created, nil, "Access policy persisted.")
}

func (h *SecurityHandlers) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	policyID := r.PathValue("id")

	var req models.UpdateAccessPolicyRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	updated, err := h.secSvc.UpdateAccessPolicy(r.Context(), principal, orgID, policyID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Access policy updated.")
}

func (h *SecurityHandlers) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	policyID := r.PathValue("id")

	if err := h.secSvc.DeleteAccessPolicy(r.Context(), principal, orgID, policyID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{"deleted": true, "policyId": policyID}, nil, "Access policy deleted.")
}

func (h *SecurityHandlers) handleListPolicyEvents(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	policyID := r.PathValue("id")

	events, err := h.secSvc.ListAccessPolicyEvents(r.Context(), principal, orgID, policyID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, events, nil, "")
}

func (h *SecurityHandlers) handleEvaluatePolicy(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.PolicyEvaluationRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	result, err := h.secSvc.EvaluateAccessPolicy(r.Context(), principal, orgID, req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, result, nil, "")
}

func (h *SecurityHandlers) handleListIPRules(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	rules, err := h.secSvc.ListIPRules(r.Context(), principal, orgID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, rules, nil, "")
}

func (h *SecurityHandlers) handleCreateIPRule(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateIPRuleRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	created, err := h.secSvc.CreateIPRule(r.Context(), principal, orgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, created, nil, "IP access rule persisted.")
}

func (h *SecurityHandlers) handleUpdateIPRule(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	ruleID := r.PathValue("id")

	var req models.UpdateIPRuleRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	updated, err := h.secSvc.UpdateIPRule(r.Context(), principal, orgID, ruleID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "IP rule updated.")
}

func (h *SecurityHandlers) handleDeleteIPRule(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	ruleID := r.PathValue("id")

	if err := h.secSvc.DeleteIPRule(r.Context(), principal, orgID, ruleID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{"deleted": true, "ruleId": ruleID}, nil, "IP rule deleted.")
}

func (h *SecurityHandlers) handleListRateLimits(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	rules, err := h.secSvc.ListRateLimitRules(r.Context(), principal, orgID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, rules, nil, "")
}

func (h *SecurityHandlers) handleCreateRateLimit(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateRateLimitRuleRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	created, err := h.secSvc.CreateRateLimitRule(r.Context(), principal, orgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, created, nil, "Rate limit rule created.")
}

func (h *SecurityHandlers) handleUpdateRateLimit(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	ruleID := r.PathValue("id")

	var req models.UpdateRateLimitRuleRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	updated, err := h.secSvc.UpdateRateLimitRule(r.Context(), principal, orgID, ruleID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Rate limit rule updated.")
}

func (h *SecurityHandlers) handleDeleteRateLimit(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	ruleID := r.PathValue("id")

	if err := h.secSvc.DeleteRateLimitRule(r.Context(), principal, orgID, ruleID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{"deleted": true, "ruleId": ruleID}, nil, "Rate limit rule deleted.")
}

func (h *SecurityHandlers) handleListSecurityEvents(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	page, pageSize := parsePaginationParams(r)

	filter := models.SecurityEventFilter{
		Category: r.URL.Query().Get("category"),
		Severity: r.URL.Query().Get("severity"),
		Search:   r.URL.Query().Get("search"),
		Page:     page,
		PageSize: pageSize,
	}
	events, pagination, err := h.secSvc.ListSecurityEvents(r.Context(), principal, orgID, filter)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, events, &pagination, "")
}

func (h *SecurityHandlers) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	page, pageSize := parsePaginationParams(r)

	filter := models.AuditLogFilter{
		Action:   r.URL.Query().Get("action"),
		Search:   r.URL.Query().Get("search"),
		Page:     page,
		PageSize: pageSize,
	}
	logs, pagination, err := h.secSvc.ListAuditLogs(r.Context(), principal, orgID, filter)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, logs, &pagination, "")
}

func (h *SecurityHandlers) handleListSessions(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	sessions, err := h.secSvc.ListActiveSessions(r.Context(), principal)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, sessions, nil, "")
}

func (h *SecurityHandlers) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	sessionID := r.PathValue("id")

	if err := h.secSvc.RevokeSession(r.Context(), principal, sessionID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{"revoked": true, "sessionId": sessionID}, nil, "Session revoked immediately.")
}

func (h *SecurityHandlers) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	count, err := h.secSvc.RevokeOtherSessions(r.Context(), principal, reqID, h.auth.ClientIP(r))
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{"revokedCount": count}, nil, "Other active sessions signed out.")
}

func (h *SecurityHandlers) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	tokens, err := h.secSvc.ListAPITokens(r.Context(), principal, orgID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, tokens, nil, "")
}

func (h *SecurityHandlers) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateAPITokenRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	created, err := h.secSvc.CreateAPIToken(r.Context(), principal, orgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, created, nil, created.Notice)
}

func (h *SecurityHandlers) handleRevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tokenID := r.PathValue("id")

	revoked, err := h.secSvc.RevokeAPIToken(r.Context(), principal, orgID, tokenID, reqID, h.auth.ClientIP(r))
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, revoked, nil, "API token revoked permanently.")
}
