package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
)

// AuthHandlers wires Phase 2 customer authentication REST endpoints.
type AuthHandlers struct {
	authSvc     *services.AuthService
	auth        *middleware.Authenticator
	rateLimiter *middleware.RateLimiter
	cfg         config.Config
}

// NewAuthHandlers constructs AuthHandlers bound to AuthService, Authenticator, and RateLimiter.
func NewAuthHandlers(authSvc *services.AuthService, auth *middleware.Authenticator, rateLimiter *middleware.RateLimiter, cfg config.Config) *AuthHandlers {
	return &AuthHandlers{
		authSvc:     authSvc,
		auth:        auth,
		rateLimiter: rateLimiter,
		cfg:         cfg,
	}
}

// RegisterRoutes mounts all /api/v1/auth/* endpoints on mux.
func (h *AuthHandlers) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/auth/register", h.rateLimiter.LimitByIP("auth_register", http.HandlerFunc(h.handleRegister)))
	mux.Handle("POST /api/v1/auth/login", h.rateLimiter.LimitByIP("auth_login", http.HandlerFunc(h.handleLogin)))
	mux.Handle("POST /api/v1/auth/refresh",
		h.rateLimiter.LimitByIP("auth_refresh",
			middleware.RequireCSRF(h.cfg.AllowedOrigins, http.HandlerFunc(h.handleRefresh)),
		),
	)
	mux.Handle("POST /api/v1/auth/logout",
		middleware.RequireCSRF(h.cfg.AllowedOrigins, http.HandlerFunc(h.handleLogout)),
	)
	mux.Handle("POST /api/v1/auth/verify-email", h.rateLimiter.LimitByIP("auth_verify", http.HandlerFunc(h.handleVerifyEmail)))
	mux.Handle("POST /api/v1/auth/forgot-password", h.rateLimiter.LimitByIP("auth_forgot", http.HandlerFunc(h.handleForgotPassword)))
	mux.Handle("POST /api/v1/auth/reset-password", h.rateLimiter.LimitByIP("auth_reset", http.HandlerFunc(h.handleResetPassword)))
	mux.Handle("GET /api/v1/auth/me", h.auth.RequireAuth(false, http.HandlerFunc(h.handleMe)))
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func (h *AuthHandlers) handleRegister(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())

	var req models.RegisterRequest
	if appErr := decodeStrictAuthJSON(r, &req); appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	resp, appErr := h.authSvc.Register(r.Context(), req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, resp, nil, "")
}

func (h *AuthHandlers) handleLogin(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())

	var req models.LoginRequest
	if appErr := decodeStrictAuthJSON(r, &req); appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	resp, rawRefresh, appErr := h.authSvc.Login(
		r.Context(),
		req,
		reqID,
		h.auth.ClientIP(r),
		r.UserAgent(),
	)
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	h.setRefreshCookie(w, rawRefresh)
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, "")
}

func (h *AuthHandlers) handleRefresh(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())

	cookie, err := r.Cookie(h.cookieName())
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		h.clearRefreshCookie(w)
		apperrors.WriteError(w, reqID, apperrors.Unauthorized("No active refresh session cookie found."))
		return
	}

	resp, nextRefresh, appErr := h.authSvc.Refresh(
		r.Context(),
		cookie.Value,
		reqID,
		h.auth.ClientIP(r),
		r.UserAgent(),
	)
	if appErr != nil {
		h.clearRefreshCookie(w)
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	h.setRefreshCookie(w, nextRefresh)
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, "")
}

func (h *AuthHandlers) handleLogout(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())

	rawRefresh := ""
	if cookie, err := r.Cookie(h.cookieName()); err == nil {
		rawRefresh = cookie.Value
	}
	_ = h.authSvc.Logout(r.Context(), rawRefresh, reqID, h.auth.ClientIP(r))
	h.clearRefreshCookie(w)

	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"loggedOut": true,
		"message":   "Session revoked and refresh cookie cleared.",
	}, nil, "")
}

func (h *AuthHandlers) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())

	var req models.VerifyEmailRequest
	if appErr := decodeStrictAuthJSON(r, &req); appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	resp, appErr := h.authSvc.VerifyEmail(r.Context(), req.Token, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, "")
}

func (h *AuthHandlers) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())

	var req models.ForgotPasswordRequest
	if appErr := decodeStrictAuthJSON(r, &req); appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	resp, appErr := h.authSvc.ForgotPassword(r.Context(), req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, "")
}

func (h *AuthHandlers) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())

	var req models.ResetPasswordRequest
	if appErr := decodeStrictAuthJSON(r, &req); appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}

	resp, appErr := h.authSvc.ResetPassword(r.Context(), req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	h.clearRefreshCookie(w)
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, "")
}

func (h *AuthHandlers) handleMe(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, ok := middleware.PrincipalFromContext(r.Context())
	if !ok {
		apperrors.WriteError(w, reqID, apperrors.Unauthorized("Authentication required."))
		return
	}

	resp, appErr := h.authSvc.GetMe(r.Context(), principal)
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, "")
}

func (h *AuthHandlers) cookieName() string {
	if strings.TrimSpace(h.cfg.AuthCookieName) != "" {
		return h.cfg.AuthCookieName
	}
	return "mql_refresh_token"
}

func (h *AuthHandlers) cookieSameSite() http.SameSite {
	switch strings.ToLower(strings.TrimSpace(h.cfg.AuthCookieSameSite)) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}

func (h *AuthHandlers) setRefreshCookie(w http.ResponseWriter, rawToken string) {
	maxAge := int(h.cfg.AuthRefreshTTL.Seconds())
	if maxAge <= 0 {
		maxAge = int((14 * 24 * time.Hour).Seconds())
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName(),
		Value:    rawToken,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   h.cfg.AuthCookieSecure,
		SameSite: h.cookieSameSite(),
		MaxAge:   maxAge,
		Expires:  time.Now().UTC().Add(time.Duration(maxAge) * time.Second),
	})
}

func (h *AuthHandlers) clearRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName(),
		Value:    "",
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   h.cfg.AuthCookieSecure,
		SameSite: h.cookieSameSite(),
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}

func decodeStrictAuthJSON(r *http.Request, dst any) *apperrors.AppError {
	if r.Body == nil {
		return apperrors.BadRequest("EMPTY_BODY", "JSON request body is required.", "")
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return apperrors.BadRequest("INVALID_JSON", "Malformed JSON request payload.", "")
	}
	return nil
}
