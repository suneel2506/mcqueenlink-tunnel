package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/agentauth"
	"github.com/mcqueenlink/tunnel/backend/internal/connector"
	"github.com/mcqueenlink/tunnel/backend/internal/transport"
	"github.com/mcqueenlink/tunnel/backend/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "Print version, commit, and build timestamp and exit")
	orgID := flag.String("org-id", envOrDefault("MQL_ORG_ID", ""), "Organization ID")
	connectorID := flag.String("connector-id", envOrDefault("MQL_CONNECTOR_ID", ""), "Connector ID")
	enrollToken := flag.String("enroll-token", envOrDefault("MQL_ENROLL_TOKEN", ""), "Single-use enrollment token (mql_enr_...)")
	agentToken := flag.String("token", envOrDefault("MQL_AGENT_TOKEN", ""), "Persistent agent credential token (mql_agt_...)")
	credsFile := flag.String("credentials-file", envOrDefault("MQL_CREDENTIALS_FILE", agentauth.DefaultCredentialFilePath("")), "Path to 0600 agent credentials file")
	controlURL := flag.String("control-url", envOrDefault("MQL_CONTROL_URL", "http://127.0.0.1:8080"), "Control-plane API base URL")
	relayAddr := flag.String("relay-addr", envOrDefault("MQL_RELAY_ADDR", "127.0.0.1:9443"), "Public Relay TLS 1.3 connector address")
	healthAddr := flag.String("health-addr", envOrDefault("MQL_HEALTH_ADDR", ""), "Optional local HTTP health listener (e.g. 127.0.0.1:9091)")
	serverName := flag.String("tls-server-name", envOrDefault("MQL_TLS_SERVER_NAME", "localhost"), "Expected TLS 1.3 ServerName on Relay")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Summary("mcqueenlink-agent"))
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	agent := connector.NewAgent(connector.Config{
		OrganizationID:      *orgID,
		ConnectorID:         *connectorID,
		EnrollmentToken:     *enrollToken,
		AgentToken:          *agentToken,
		CredentialsFilePath: *credsFile,
		ControlAPIURL:       *controlURL,
		RelayAddr:           *relayAddr,
		HealthListenAddr:    *healthAddr,
		AgentVersion:        version.Version,
		TLSConfig: transport.TLS13Config{
			ServerName: *serverName,
		},
		HeartbeatInterval: 25 * time.Second,
		Logger:            logger,
	})

	logger.Info("mcqueenlink-agent starting",
		"version", version.Version,
		"gitCommit", version.GitCommit,
		"connectorId", *connectorID,
		"organizationId", *orgID,
		"relayAddr", *relayAddr,
		"healthAddr", *healthAddr,
		"transportMode", transport.ModeTLS13Framed,
	)

	if err := agent.Run(ctx); err != nil {
		logger.Error("mcqueenlink-agent exited with error", "error", err)
		_ = agent.Shutdown()
		os.Exit(1)
	}
	_ = agent.Shutdown()
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
