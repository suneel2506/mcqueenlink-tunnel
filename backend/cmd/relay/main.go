package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	"github.com/mcqueenlink/tunnel/backend/internal/database"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/relay"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
	"github.com/mcqueenlink/tunnel/backend/internal/transport"
	"github.com/mcqueenlink/tunnel/backend/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "Print version, commit, and build timestamp and exit")
	httpAddr := flag.String("http-addr", envOrDefault("RELAY_HTTP_ADDR", "127.0.0.1:8088"), "Public HTTP ingress listen address")
	httpsAddr := flag.String("https-addr", envOrDefault("RELAY_HTTPS_ADDR", "127.0.0.1:8443"), "Public TLS 1.3 HTTPS ingress listen address")
	agentAddr := flag.String("agent-addr", envOrDefault("RELAY_AGENT_ADDR", "127.0.0.1:9443"), "TLS 1.3 Connector Agent listen address")
	relayID := flag.String("relay-id", envOrDefault("RELAY_ID", "rly_local_dev"), "Unique Public Relay identifier")
	tlsCertFile := flag.String("tls-cert-file", envOrDefault("RELAY_TLS_CERT_FILE", ""), "Path to PEM TLS certificate for production agent/SNI listener")
	tlsKeyFile := flag.String("tls-key-file", envOrDefault("RELAY_TLS_KEY_FILE", ""), "Path to PEM TLS private key for production agent/SNI listener")
	devEphemeral := flag.Bool("dev-ephemeral-tls", envOrDefault("RELAY_DEV_EPHEMERAL_TLS", "true") == "true", "Generate ephemeral ECDSA P-256 TLS 1.3 certificates for local development")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Summary("mcqueenlink-relay"))
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var store repositories.Store
	if strings.TrimSpace(cfg.DatabaseURL) != "" {
		pool, dbErr := database.NewPool(ctx, cfg.DatabaseURL)
		if dbErr != nil {
			logger.Error("failed to connect to PostgreSQL", "error", dbErr)
			os.Exit(1)
		}
		defer pool.Close()
		store = repositories.NewPostgresStore(pool)
	} else {
		store = repositories.NewMemoryStore(false)
	}

	var serverCert tls.Certificate
	isDevEphemeral := *devEphemeral
	if strings.TrimSpace(*tlsCertFile) != "" && strings.TrimSpace(*tlsKeyFile) != "" {
		loadedCert, loadErr := tls.LoadX509KeyPair(strings.TrimSpace(*tlsCertFile), strings.TrimSpace(*tlsKeyFile))
		if loadErr != nil {
			logger.Error("failed to load production TLS certificate keypair", "error", loadErr)
			os.Exit(1)
		}
		if len(loadedCert.Certificate) > 0 {
			if leaf, pErr := x509.ParseCertificate(loadedCert.Certificate[0]); pErr == nil {
				loadedCert.Leaf = leaf
			}
		}
		serverCert = loadedCert
		isDevEphemeral = false
	} else if *devEphemeral {
		if cfg.AppEnv == "production" {
			logger.Error("refusing to use dev-ephemeral-tls when APP_ENV=production; supply -tls-cert-file and -tls-key-file")
			os.Exit(1)
		}
		bundle, bErr := transport.GenerateDevEphemeralTLSBundle([]string{"localhost", "127.0.0.1", "::1", "mcqueenlink-dev-relay.local"}, 24*time.Hour)
		if bErr != nil {
			logger.Error("failed to generate dev ephemeral TLS 1.3 bundle", "error", bErr)
			os.Exit(1)
		}
		serverCert = bundle.Certificate
		isDevEphemeral = true
	} else {
		logger.Error("TLS certificate required: provide -tls-cert-file and -tls-key-file or enable -dev-ephemeral-tls in development")
		os.Exit(1)
	}

	trustedNets, _ := models.ParseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs)
	secSvc := services.NewSecurityService(store, cfg, logger)
	relaySrv := relay.NewServer(relay.Config{
		RelayID:              *relayID,
		HTTPListenAddr:       *httpAddr,
		HTTPSListenAddr:      *httpsAddr,
		AgentListenAddr:      *agentAddr,
		DefaultSNICert:       &serverCert,
		AllowDevEphemeralSNI: isDevEphemeral,
		AgentTLSConfig: transport.TLS13Config{
			ServerCert:       serverCert,
			DevEphemeralCert: isDevEphemeral,
		},
		TrustedProxyCIDRs: trustedNets,
		JWTSecret:         cfg.AuthJWTSecret,
		Logger:            logger,
	}, store, secSvc)

	if err := relaySrv.Start(ctx); err != nil {
		logger.Error("failed to start public relay server", "error", err)
		os.Exit(1)
	}

	logger.Info("mcqueenlink-relay listening",
		"version", version.Version,
		"gitCommit", version.GitCommit,
		"relayId", *relayID,
		"httpAddr", relaySrv.HTTPAddr(),
		"httpsAddr", relaySrv.HTTPSAddr(),
		"agentTls13Addr", relaySrv.AgentAddr(),
		"transportMode", transport.ModeTLS13Framed,
		"devEphemeralTls", isDevEphemeral,
	)

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = relaySrv.Shutdown(shutdownCtx)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
