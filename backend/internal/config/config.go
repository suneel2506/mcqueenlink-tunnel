package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds validated runtime configuration for the MCQUEENLINK control server.
type Config struct {
	AppEnv          string
	HTTPAddr        string
	DatabaseURL     string
	RedisURL        string
	AllowedOrigins  []string
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
	MaxBodyBytes    int64

	// Customer authentication & session security (Phase 2)
	AuthJWTSecret                string
	AuthAccessTTL                time.Duration
	AuthRefreshTTL               time.Duration
	AuthEmailVerifyTTL           time.Duration
	AuthPasswordResetTTL         time.Duration
	AuthCookieName               string
	AuthCookieSecure             bool
	AuthCookieSameSite           string // "lax", "strict", or "none"
	AuthRequireEmailVerification bool
	AuthRateLimitPerMin          int

	// DevAuthEnabled is strictly restricted to APP_ENV=development or test.
	// It refuses to activate in staging or production environments.
	DevAuthEnabled bool
	DevAuthToken   string
	DevUserID      string
	DevUserEmail   string
	DevUserRole    string
	DevOrgID       string

	// Phase 6 Domain, DNS & TLS Provider Configuration (strictly server-side)
	DNSProviderMode             string
	DNSProviderEndpoint         string
	ACMEDirectoryURL            string
	ACMEContactEmail            string
	DomainVerifyChallengeTTL    time.Duration
	DomainVerifyRateLimitPerMin int
	CertKeyStorageBackend       string

	// Phase 7 Security & Access Policy Configuration (strictly server-side)
	TrustedProxyCIDRs               []string
	IdentityProviderMode            string
	IdentityProviderIssuer          string
	SecurityControlAPIRateLimitPerMin int

	AutoMigrate bool
}

// Load reads configuration from environment variables and validates all invariants.
func Load() (Config, error) {
	appEnv := envOrDefault("APP_ENV", "development")
	cookieSecureDefault := appEnv == "production" || appEnv == "staging"

	cfg := Config{
		AppEnv:          appEnv,
		HTTPAddr:        envOrDefault("BACKEND_HTTP_ADDR", ":8080"),
		DatabaseURL:     strings.TrimSpace(os.Getenv("DATABASE_URL")),
		RedisURL:        strings.TrimSpace(os.Getenv("REDIS_URL")),
		AllowedOrigins:  parseCSV(envOrDefault("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")),
		ReadTimeout:     durationSeconds("HTTP_READ_TIMEOUT_SEC", 15),
		WriteTimeout:    durationSeconds("HTTP_WRITE_TIMEOUT_SEC", 30),
		IdleTimeout:     durationSeconds("HTTP_IDLE_TIMEOUT_SEC", 60),
		ShutdownTimeout: durationSeconds("HTTP_SHUTDOWN_TIMEOUT_SEC", 15),
		MaxBodyBytes:    int64OrDefault("HTTP_MAX_BODY_BYTES", 1<<20), // 1 MiB

		AuthJWTSecret:                strings.TrimSpace(os.Getenv("AUTH_JWT_SECRET")),
		AuthAccessTTL:                durationMinutes("AUTH_ACCESS_TTL_MIN", 15),
		AuthRefreshTTL:               durationHours("AUTH_REFRESH_TTL_HOURS", 24*14),
		AuthEmailVerifyTTL:           durationHours("AUTH_EMAIL_VERIFY_TTL_HOURS", 24),
		AuthPasswordResetTTL:         durationMinutes("AUTH_PASSWORD_RESET_TTL_MIN", 30),
		AuthCookieName:               envOrDefault("AUTH_COOKIE_NAME", "mql_refresh_token"),
		AuthCookieSecure:             boolOrDefault("AUTH_COOKIE_SECURE", cookieSecureDefault),
		AuthCookieSameSite:           strings.ToLower(envOrDefault("AUTH_COOKIE_SAMESITE", "lax")),
		AuthRequireEmailVerification: boolOrDefault("AUTH_REQUIRE_EMAIL_VERIFICATION", true),
		AuthRateLimitPerMin:          intOrDefault("AUTH_RATE_LIMIT_PER_MIN", 20),

		DevAuthEnabled: boolOrDefault("DEV_AUTH_ENABLED", false),
		DevAuthToken:   strings.TrimSpace(os.Getenv("DEV_AUTH_TOKEN")),
		DevUserID:      envOrDefault("DEV_AUTH_USER_ID", "usr_01"),
		DevUserEmail:   envOrDefault("DEV_AUTH_USER_EMAIL", "sanjay@mcqueenlink.local"),
		DevUserRole:    envOrDefault("DEV_AUTH_USER_ROLE", "Super Admin"),
		DevOrgID:       envOrDefault("DEV_AUTH_ORG_ID", "org_mcqueen_homelab"),

		DNSProviderMode:             strings.ToLower(envOrDefault("DNS_PROVIDER_MODE", "manual")),
		DNSProviderEndpoint:         strings.TrimSpace(os.Getenv("DNS_PROVIDER_ENDPOINT")),
		ACMEDirectoryURL:            strings.TrimSpace(os.Getenv("ACME_DIRECTORY_URL")),
		ACMEContactEmail:            strings.TrimSpace(os.Getenv("ACME_CONTACT_EMAIL")),
		DomainVerifyChallengeTTL:    durationHours("DOMAIN_VERIFY_CHALLENGE_TTL_HOURS", 24),
		DomainVerifyRateLimitPerMin: intOrDefault("DOMAIN_VERIFY_RATE_LIMIT_PER_MIN", 10),
		CertKeyStorageBackend:       envOrDefault("CERT_KEY_STORAGE_BACKEND", "external-kms-unconfigured"),

		TrustedProxyCIDRs:                 parseCSV(strings.TrimSpace(os.Getenv("TRUSTED_PROXY_CIDRS"))),
		IdentityProviderMode:              strings.ToLower(envOrDefault("IDP_PROVIDER_MODE", "unconfigured")),
		IdentityProviderIssuer:            strings.TrimSpace(os.Getenv("IDP_OIDC_ISSUER")),
		SecurityControlAPIRateLimitPerMin: intOrDefault("SECURITY_CONTROL_API_RATE_LIMIT_PER_MIN", 120),

		AutoMigrate: boolOrDefault("DB_AUTO_MIGRATE", false),
	}

	// Generate an ephemeral CSPRNG signing secret in development/test if unset.
	if cfg.AuthJWTSecret == "" && (cfg.AppEnv == "development" || cfg.AppEnv == "test") {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err == nil {
			cfg.AuthJWTSecret = hex.EncodeToString(buf)
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces strict safety boundaries before the server starts listening.
func (c Config) Validate() error {
	switch c.AppEnv {
	case "development", "test", "staging", "production":
	default:
		return fmt.Errorf("invalid APP_ENV %q: must be development, test, staging, or production", c.AppEnv)
	}

	if strings.TrimSpace(c.HTTPAddr) == "" {
		return errors.New("BACKEND_HTTP_ADDR must not be empty")
	}

	if c.AppEnv != "test" && c.DatabaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}

	if c.MaxBodyBytes <= 0 || c.MaxBodyBytes > 16<<20 {
		return errors.New("HTTP_MAX_BODY_BYTES must be between 1 and 16777216 bytes")
	}

	if (c.AppEnv == "staging" || c.AppEnv == "production") && len(c.AuthJWTSecret) < 32 {
		return errors.New("AUTH_JWT_SECRET must be at least 32 characters in staging and production")
	}

	switch c.AuthCookieSameSite {
	case "", "lax", "strict", "none":
	default:
		return fmt.Errorf("invalid AUTH_COOKIE_SAMESITE %q: must be lax, strict, or none", c.AuthCookieSameSite)
	}
	if c.AuthCookieSameSite == "none" && !c.AuthCookieSecure {
		return errors.New("AUTH_COOKIE_SECURE must be true when AUTH_COOKIE_SAMESITE=none")
	}

	// Hard guard: never permit the development auth stub outside development/test.
	if c.DevAuthEnabled {
		if c.AppEnv != "development" && c.AppEnv != "test" {
			return errors.New("DEV_AUTH_ENABLED=true is forbidden when APP_ENV is not development or test")
		}
		if len(c.DevAuthToken) < 16 {
			return errors.New("DEV_AUTH_TOKEN must be at least 16 characters when DEV_AUTH_ENABLED=true")
		}
	}

	for _, origin := range c.AllowedOrigins {
		if origin == "*" {
			return errors.New("wildcard '*' is forbidden in CORS_ALLOWED_ORIGINS for authenticated endpoints")
		}
	}

	for _, rawCIDR := range c.TrustedProxyCIDRs {
		if _, _, err := net.ParseCIDR(rawCIDR); err != nil {
			return fmt.Errorf("invalid TRUSTED_PROXY_CIDRS entry %q: %w", rawCIDR, err)
		}
	}

	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func boolOrDefault(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return parsed
}

func intOrDefault(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(v)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func int64OrDefault(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func durationSeconds(key string, fallbackSec int) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return time.Duration(fallbackSec) * time.Second
	}
	sec, err := strconv.Atoi(v)
	if err != nil || sec <= 0 {
		return time.Duration(fallbackSec) * time.Second
	}
	return time.Duration(sec) * time.Second
}

func durationMinutes(key string, fallbackMin int) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return time.Duration(fallbackMin) * time.Minute
	}
	mins, err := strconv.Atoi(v)
	if err != nil || mins <= 0 {
		return time.Duration(fallbackMin) * time.Minute
	}
	return time.Duration(mins) * time.Minute
}

func durationHours(key string, fallbackHours int) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return time.Duration(fallbackHours) * time.Hour
	}
	hrs, err := strconv.Atoi(v)
	if err != nil || hrs <= 0 {
		return time.Duration(fallbackHours) * time.Hour
	}
	return time.Duration(hrs) * time.Hour
}

func parseCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
