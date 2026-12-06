package middleware

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/auth"
	"github.com/mcqueenlink/tunnel/backend/internal/config"
	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

type ctxKey string

const (
	ctxKeyRequestID ctxKey = "request_id"
	ctxKeyPrincipal ctxKey = "principal"
	ctxKeyOrgID     ctxKey = "organization_id"
)

// RequestIDFromContext returns the correlation ID attached to ctx.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok && v != "" {
		return v
	}
	return "req_unknown"
}

// PrincipalFromContext extracts the authenticated principal from ctx.
func PrincipalFromContext(ctx context.Context) (models.Principal, bool) {
	p, ok := ctx.Value(ctxKeyPrincipal).(models.Principal)
	return p, ok
}

// OrgIDFromContext extracts the verified organization ID from ctx.
func OrgIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyOrgID).(string)
	return v
}

// RequestID assigns a unique correlation ID to every request and response header.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if reqID == "" || len(reqID) > 64 {
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			reqID = "req_" + hex.EncodeToString(b)
		}
		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}

func (sr *statusRecorder) Flush() {
	if fl, ok := sr.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// Logger logs structured request metadata without ever recording Authorization headers,
// cookies, query tokens, or request bodies.
func Logger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)
			logger.Info("http_request",
				slog.String("request_id", RequestIDFromContext(r.Context())),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", rec.status),
				slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				slog.String("remote_ip", ExtractClientIP(r)),
			)
		})
	}
}

// Recoverer catches panics and returns a clean 500 JSON envelope.
func Recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					reqID := RequestIDFromContext(r.Context())
					logger.Error("http_panic_recovered",
						slog.String("request_id", reqID),
						slog.Any("panic", rec),
					)
					apperrors.WriteError(w, reqID, apperrors.Internal("Internal server error.", nil))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// CORS enforces a strict origin allowlist (wildcard '*' is rejected at config load).
func CORS(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[strings.TrimRight(strings.TrimSpace(o), "/")] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
			if origin != "" {
				if _, ok := allowed[origin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
					w.Header().Set("Access-Control-Allow-Credentials", "true")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Organization-ID, X-Request-ID, X-Requested-With")
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
				}
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireCSRF protects cookie-authenticated mutating endpoints against cross-site request forgery.
// It rejects any request whose Origin header is not in AllowedOrigins, and when Origin is absent
// requires an explicit X-Requested-With header.
func RequireCSRF(allowedOrigins []string, next http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[strings.TrimRight(strings.TrimSpace(o), "/")] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
		if origin != "" {
			if _, ok := allowed[origin]; !ok {
				apperrors.WriteError(w, RequestIDFromContext(r.Context()), apperrors.Forbidden("Request origin is not permitted for cookie-authenticated endpoints."))
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") {
			next.ServeHTTP(w, r)
			return
		}
		apperrors.WriteError(w, RequestIDFromContext(r.Context()), apperrors.Forbidden("Missing CSRF verification header."))
	})
}

// MaxBodyBytes bounds incoming JSON request payload sizes to prevent memory exhaustion.
func MaxBodyBytes(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Authenticator validates Bearer credentials (JWT access tokens, API tokens, or dev-only tokens)
// and enforces server-side organization membership.
type Authenticator struct {
	cfg              config.Config
	store            repositories.Store
	jwtSecret        []byte
	trustedProxyNets []*net.IPNet
}

// NewAuthenticator creates an Authenticator bound to runtime config and Store.
func NewAuthenticator(cfg config.Config, store repositories.Store) *Authenticator {
	trustedNets, _ := models.ParseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs)
	return &Authenticator{
		cfg:              cfg,
		store:            store,
		jwtSecret:        []byte(cfg.AuthJWTSecret),
		trustedProxyNets: trustedNets,
	}
}

// ClientIP returns the caller IP while honoring X-Forwarded-For / X-Real-IP strictly when
// r.RemoteAddr belongs to configured TRUSTED_PROXY_CIDRS.
func (a *Authenticator) ClientIP(r *http.Request) string {
	if a == nil {
		return ExtractClientIP(r)
	}
	return ExtractTrustedClientIP(r, a.trustedProxyNets)
}

// AuthenticateRequest verifies a Bearer token (from Authorization header or optional query param for WebSockets)
// and resolves + authorizes the requested organization ID.
func (a *Authenticator) AuthenticateRequest(r *http.Request, allowQueryToken bool, requireOrg bool) (models.Principal, string, *apperrors.AppError) {
	rawToken := extractBearerToken(r, allowQueryToken)
	if rawToken == "" {
		return models.Principal{}, "", apperrors.Unauthorized("Authentication required. Provide a valid Authorization: Bearer token.")
	}

	principal, appErr := a.verifyToken(r.Context(), rawToken)
	if appErr != nil {
		return models.Principal{}, "", appErr
	}

	requestedOrgID := strings.TrimSpace(r.Header.Get("X-Organization-ID"))
	if requestedOrgID == "" {
		requestedOrgID = strings.TrimSpace(r.URL.Query().Get("organizationId"))
	}
	if requestedOrgID == "" {
		requestedOrgID = principal.DefaultOrgID
	}

	if !requireOrg {
		return principal, requestedOrgID, nil
	}
	if requestedOrgID == "" {
		return models.Principal{}, "", apperrors.BadRequest("MISSING_ORGANIZATION", "X-Organization-ID header is required.", "organizationId")
	}

	// API tokens are pinned to a single organization.
	if principal.AuthMethod == "api-token" {
		if principal.DefaultOrgID != requestedOrgID {
			return models.Principal{}, "", apperrors.Forbidden("API token is not authorized for the requested organization.")
		}
		return principal, requestedOrgID, nil
	}

	// Verify server-side membership in the requested organization (never trust client-supplied org IDs).
	isMember, role, err := a.store.UserBelongsToOrganization(r.Context(), principal.UserID, requestedOrgID)
	if err != nil {
		return models.Principal{}, "", apperrors.Internal("Failed to verify organization membership.", err)
	}
	if !isMember {
		return models.Principal{}, "", apperrors.Forbidden("You do not have access to the requested organization.")
	}
	if role != "" {
		principal.Role = role
	}

	return principal, requestedOrgID, nil
}

// RequireAuth protects REST endpoints and injects Principal and verified OrgID into context.
func (a *Authenticator) RequireAuth(requireOrg bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, orgID, appErr := a.AuthenticateRequest(r, false, requireOrg)
		if appErr != nil {
			apperrors.WriteError(w, RequestIDFromContext(r.Context()), appErr)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyPrincipal, principal)
		ctx = context.WithValue(ctx, ctxKeyOrgID, orgID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireRole enforces explicit server-side RBAC checks after RequireAuth.
func RequireRole(allowedRoles ...string) func(http.Handler) http.Handler {
	roleSet := make(map[string]struct{}, len(allowedRoles))
	for _, r := range allowedRoles {
		roleSet[r] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := PrincipalFromContext(r.Context())
			if !ok {
				apperrors.WriteError(w, RequestIDFromContext(r.Context()), apperrors.Unauthorized("Authentication required."))
				return
			}
			if _, allowed := roleSet[principal.Role]; !allowed {
				apperrors.WriteError(w, RequestIDFromContext(r.Context()), apperrors.Forbidden("Your workspace role does not permit this action."))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireScope enforces API token scope authorization. Interactive user JWTs and dev tokens hold ["*"].
func RequireScope(allowedScopes ...string) func(http.Handler) http.Handler {
	targets := make(map[string]struct{}, len(allowedScopes))
	for _, s := range allowedScopes {
		targets[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := PrincipalFromContext(r.Context())
			if !ok {
				apperrors.WriteError(w, RequestIDFromContext(r.Context()), apperrors.Unauthorized("Authentication required."))
				return
			}
			for _, scope := range principal.Scopes {
				norm := strings.ToLower(strings.TrimSpace(scope))
				if norm == "*" {
					next.ServeHTTP(w, r)
					return
				}
				if _, ok := targets[norm]; ok {
					next.ServeHTTP(w, r)
					return
				}
			}
			apperrors.WriteError(
				w,
				RequestIDFromContext(r.Context()),
				apperrors.Forbidden("API token lacks required scope: "+strings.Join(allowedScopes, " or ")),
			)
		})
	}
}

// WithOrgRateLimit enforces enabled organization per_ip rate_limit_rules and global Control API limits
// after RequireAuth(true) has attached verified OrgID and Principal to context.
func (a *Authenticator) WithOrgRateLimit(rl *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if rl == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqID := RequestIDFromContext(r.Context())
			orgID := OrgIDFromContext(r.Context())
			principal, _ := PrincipalFromContext(r.Context())
			clientIP := a.ClientIP(r)
			now := time.Now().UTC()

			if a.store != nil && orgID != "" {
				rules, err := a.store.ListRateLimitRules(r.Context(), orgID)
				if err == nil {
					for _, rule := range rules {
						if !rule.Enabled || rule.Scope != "per_ip" || rule.TunnelID != "" {
							continue
						}
						if !matchPathPattern(rule.PathPattern, r.URL.Path) {
							continue
						}
						win := time.Duration(rule.WindowSec) * time.Second
						if win <= 0 {
							win = time.Minute
						}
						allowed, retryAfter := rl.AllowDynamic("org_rl:"+orgID+":"+rule.ID+":"+clientIP, rule.RequestsPerMinute, win, now)
						if !allowed {
							severity := "warning"
							if rule.Action == "block_429" {
								severity = "critical"
							}
							evID := randomHexID("sec")
							_ = a.store.CreateSecurityEvent(r.Context(), models.SecurityEvent{
								ID:              evID,
								OrganizationID:  orgID,
								ActorID:         principal.UserID,
								ActorEmail:      principal.Email,
								Category:        "rate_limit",
								Severity:        severity,
								EventType:       "rate_limit.control_api_triggered",
								SourceIP:        clientIP,
								Target:          r.URL.Path,
								Outcome:         rule.Action,
								EnforcementMode: "enforced",
								Message:         "Rate limit rule \"" + rule.Name + "\" threshold reached on Control API.",
								CreatedAt:       now.Format(time.RFC3339),
							})
							_ = a.store.CreateAuditEvent(r.Context(), models.AuditEvent{
								ID:             randomHexID("aud"),
								OrganizationID: orgID,
								ActorID:        principal.UserID,
								ActorEmail:     principal.Email,
								ActorRole:      principal.Role,
								Action:         "security.rate_limit_triggered",
								Target:         r.URL.Path,
								CorrelationID:  reqID,
								SourceIP:       clientIP,
								CreatedAt:      now,
							})
							if rule.Action == "block_429" {
								w.Header().Set("Retry-After", itoa(retryAfter))
								apperrors.WriteError(w, reqID, apperrors.TooManyRequests("Rate limit exceeded for rule \""+rule.Name+"\". Retry after cooldown."))
								return
							}
						}
					}
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

func matchPathPattern(pattern, reqPath string) bool {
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

func randomHexID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func itoa(v int) string {
	if v <= 0 {
		return "1"
	}
	digits := make([]byte, 0, 12)
	for v > 0 {
		digits = append([]byte{byte('0' + (v % 10))}, digits...)
		v /= 10
	}
	return string(digits)
}

func (a *Authenticator) verifyToken(ctx context.Context, rawToken string) (models.Principal, *apperrors.AppError) {
	// 1. Signed HS256 JWT access tokens issued by /api/v1/auth/login or /api/v1/auth/refresh.
	if strings.Count(rawToken, ".") == 2 && len(a.jwtSecret) >= 16 {
		claims, err := auth.VerifyAccessToken(a.jwtSecret, rawToken, time.Now().UTC())
		if err == nil {
			if a.store != nil {
				user, uErr := a.store.FindUserByID(ctx, claims.Sub)
				if uErr != nil {
					if errors.Is(uErr, repositories.ErrNotFound) {
						return models.Principal{}, apperrors.Unauthorized("User account no longer exists.")
					}
					return models.Principal{}, apperrors.Internal("Failed to verify account status.", uErr)
				}
				if user.Status == "Suspended" {
					return models.Principal{}, apperrors.Forbidden("Account has been suspended.")
				}
				if claims.FamilyID != "" || claims.SessionID != "" {
					active, sErr := a.store.IsRefreshSessionActive(ctx, claims.SessionID, claims.FamilyID, time.Now().UTC())
					if sErr != nil {
						return models.Principal{}, apperrors.Internal("Failed to verify active session state.", sErr)
					}
					if !active {
						return models.Principal{}, apperrors.Unauthorized("Session has been revoked or expired. Please sign in again.")
					}
				}
			}
			return models.Principal{
				UserID:       claims.Sub,
				Email:        claims.Email,
				Role:         claims.Role,
				AuthMethod:   "jwt-access",
				DefaultOrgID: claims.DefaultOrgID,
				Scopes:       []string{"*"},
				SessionID:    claims.SessionID,
				FamilyID:     claims.FamilyID,
			}, nil
		}
		if errors.Is(err, auth.ErrExpiredToken) {
			return models.Principal{}, apperrors.Unauthorized("Access token has expired. Refresh your session.")
		}
		return models.Principal{}, apperrors.Unauthorized("Invalid access token.")
	}

	// 2. Explicit development-only stub (strictly blocked outside development/test).
	if a.cfg.DevAuthEnabled && (a.cfg.AppEnv == "development" || a.cfg.AppEnv == "test") && a.cfg.DevAuthToken != "" {
		if subtle.ConstantTimeCompare([]byte(rawToken), []byte(a.cfg.DevAuthToken)) == 1 {
			return models.Principal{
				UserID:       a.cfg.DevUserID,
				Email:        a.cfg.DevUserEmail,
				Role:         a.cfg.DevUserRole,
				AuthMethod:   "dev-token",
				DefaultOrgID: a.cfg.DevOrgID,
				Scopes:       []string{"*"},
			}, nil
		}
	}

	// 3. Scoped API tokens stored as SHA-256 hashes in PostgreSQL.
	if a.store != nil {
		hash := HashToken(rawToken)
		rec, err := a.store.FindAPITokenByHash(ctx, hash)
		if err == nil && rec != nil {
			if rec.RevokedAt != nil {
				return models.Principal{}, apperrors.Unauthorized("API token has been revoked.")
			}
			if !rec.ExpiresAt.IsZero() && time.Now().UTC().After(rec.ExpiresAt) {
				return models.Principal{}, apperrors.Unauthorized("API token has expired.")
			}
			_ = a.store.TouchAPITokenLastUsed(ctx, rec.ID, time.Now().UTC())
			return models.Principal{
				UserID:       rec.UserID,
				Email:        rec.UserEmail,
				Role:         rec.UserRole,
				AuthMethod:   "api-token",
				DefaultOrgID: rec.OrganizationID,
				Scopes:       rec.Scopes,
				APITokenID:   rec.ID,
				APITokenName: rec.Name,
			}, nil
		}
		if err != nil && !errors.Is(err, repositories.ErrNotFound) {
			return models.Principal{}, apperrors.Internal("Authentication lookup failed.", err)
		}
	}

	return models.Principal{}, apperrors.Unauthorized("Invalid or unrecognized bearer token.")
}

// HashToken returns the hex-encoded SHA-256 digest of a raw bearer/API token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func extractBearerToken(r *http.Request, allowQueryToken bool) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	if allowQueryToken {
		return strings.TrimSpace(r.URL.Query().Get("token"))
	}
	return ""
}

// ExtractClientIP returns the direct peer IP from RemoteAddr without trusting unverified proxy headers.
func ExtractClientIP(r *http.Request) string {
	return ExtractTrustedClientIP(r, nil)
}

// ExtractTrustedClientIP resolves the caller's remote IP safely.
// Forwarded headers (X-Forwarded-For, X-Real-IP) are ignored unless r.RemoteAddr belongs to trustedNets.
func ExtractTrustedClientIP(r *http.Request, trustedNets []*net.IPNet) string {
	peerIP := parseRemoteAddrIP(r.RemoteAddr)
	if peerIP == "" {
		return r.RemoteAddr
	}
	if len(trustedNets) == 0 || !ipInNets(peerIP, trustedNets) {
		return peerIP
	}

	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk right-to-left and pick the first valid IP that is NOT itself a trusted proxy hop.
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			parsed := net.ParseIP(cand)
			if parsed == nil {
				continue
			}
			if !ipInNets(parsed.String(), trustedNets) {
				return parsed.String()
			}
		}
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if parsed := net.ParseIP(xri); parsed != nil {
			return parsed.String()
		}
	}
	return peerIP
}

func parseRemoteAddrIP(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err == nil && host != "" {
		if parsed := net.ParseIP(host); parsed != nil {
			return parsed.String()
		}
		return host
	}
	if parsed := net.ParseIP(trimmed); parsed != nil {
		return parsed.String()
	}
	return trimmed
}

func ipInNets(rawIP string, nets []*net.IPNet) bool {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}
