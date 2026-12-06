package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	"github.com/mcqueenlink/tunnel/backend/internal/handlers"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
	ws "github.com/mcqueenlink/tunnel/backend/internal/websocket"
)

const Version = "1.0.0-phase10"

// Server wraps the HTTP server, WebSocket Hub, ControlService, AuthService, OrganizationService, and SecurityService.
type Server struct {
	HTTPServer      *http.Server
	Handler         http.Handler
	Hub             *ws.Hub
	Service         *services.ControlService
	AuthService     *services.AuthService
	OrgService      *services.OrganizationService
	SecurityService *services.SecurityService
	logger          *slog.Logger
}

// New constructs a fully wired MCQUEENLINK HTTP + WebSocket control server.
func New(cfg config.Config, store repositories.Store, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}

	// Ensure safe auth defaults when tests construct config.Config directly.
	if cfg.AuthJWTSecret == "" && (cfg.AppEnv == "" || cfg.AppEnv == "development" || cfg.AppEnv == "test") {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		cfg.AuthJWTSecret = hex.EncodeToString(buf)
	}
	if cfg.AuthAccessTTL <= 0 {
		cfg.AuthAccessTTL = 15 * time.Minute
	}
	if cfg.AuthRefreshTTL <= 0 {
		cfg.AuthRefreshTTL = 14 * 24 * time.Hour
	}
	if cfg.AuthEmailVerifyTTL <= 0 {
		cfg.AuthEmailVerifyTTL = 24 * time.Hour
	}
	if cfg.AuthPasswordResetTTL <= 0 {
		cfg.AuthPasswordResetTTL = 30 * time.Minute
	}
	if cfg.AuthCookieName == "" {
		cfg.AuthCookieName = "mql_refresh_token"
	}
	if cfg.AuthCookieSameSite == "" {
		cfg.AuthCookieSameSite = "lax"
	}
	if cfg.AuthRateLimitPerMin <= 0 {
		cfg.AuthRateLimitPerMin = 20
	}
	if cfg.SecurityControlAPIRateLimitPerMin <= 0 {
		cfg.SecurityControlAPIRateLimitPerMin = 120
	}

	authMW := middleware.NewAuthenticator(cfg, store)
	trustedNets, _ := models.ParseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs)
	hub := ws.NewHub(authMW, cfg.AllowedOrigins, logger)
	svc := services.NewControlService(store, hub, Version, cfg.AppEnv)
	svc.ConfigurePhase6Providers(cfg)
	svc.SetRedisURL(cfg.RedisURL)
	authSvc := services.NewAuthService(store, cfg, logger)
	orgSvc := services.NewOrganizationService(store, cfg, logger)
	secSvc := services.NewSecurityService(store, cfg, logger)
	secSvc.SetBroadcaster(hub)

	rateLimiter := middleware.NewRateLimiter(cfg.AuthRateLimitPerMin, time.Minute)
	rateLimiter.SetTrustedProxyNets(trustedNets)

	controlRateLimiter := middleware.NewRateLimiter(cfg.SecurityControlAPIRateLimitPerMin, time.Minute)
	controlRateLimiter.SetTrustedProxyNets(trustedNets)

	api := handlers.NewAPIHandlers(svc, authMW, hub, controlRateLimiter)
	authHandlers := handlers.NewAuthHandlers(authSvc, authMW, rateLimiter, cfg)
	orgHandlers := handlers.NewOrganizationHandlers(orgSvc, authMW, rateLimiter)
	domainHandlers := handlers.NewDomainHandlers(svc, authMW)
	secHandlers := handlers.NewSecurityHandlers(secSvc, authMW, controlRateLimiter)

	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	authHandlers.RegisterRoutes(mux)
	orgHandlers.RegisterRoutes(mux)
	domainHandlers.RegisterRoutes(mux)
	secHandlers.RegisterRoutes(mux)

	var handler http.Handler = mux
	handler = middleware.MaxBodyBytes(cfg.MaxBodyBytes)(handler)
	handler = middleware.CORS(cfg.AllowedOrigins)(handler)
	handler = middleware.Logger(logger)(handler)
	handler = middleware.Recoverer(logger)(handler)
	handler = middleware.RequestID(handler)

	httpSrv := &http.Server{
		Addr:         cfg.HTTPAddr,
		Handler:      handler,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
		IdleTimeout:  cfg.IdleTimeout,
	}

	return &Server{
		HTTPServer:      httpSrv,
		Handler:         handler,
		Hub:             hub,
		Service:         svc,
		AuthService:     authSvc,
		OrgService:      orgSvc,
		SecurityService: secSvc,
		logger:          logger,
	}
}

// Start begins listening for HTTP and WebSocket connections.
func (s *Server) Start() error {
	s.logger.Info("mcqueenlink_server_starting",
		slog.String("addr", s.HTTPServer.Addr),
		slog.String("version", Version),
	)
	return s.HTTPServer.ListenAndServe()
}

// Shutdown gracefully drains WebSocket sessions and active HTTP requests.
func (s *Server) Shutdown(ctx context.Context) error {
	s.logger.Info("mcqueenlink_server_shutting_down")
	s.Hub.Close()
	return s.HTTPServer.Shutdown(ctx)
}
