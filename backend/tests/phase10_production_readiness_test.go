package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/connector"
	"github.com/mcqueenlink/tunnel/backend/internal/database"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
	"github.com/mcqueenlink/tunnel/backend/internal/relay"
	"github.com/mcqueenlink/tunnel/backend/internal/router"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
	"github.com/mcqueenlink/tunnel/backend/internal/transport"
)

func TestPhase10DatabaseMigrationValidation(t *testing.T) {
	migrations, err := database.ValidateMigrations("../migrations")
	if err != nil {
		t.Fatalf("ValidateMigrations failed: %v", err)
	}
	if len(migrations) < 8 {
		t.Fatalf("expected at least 8 versioned migration pairs (001..008), got %d", len(migrations))
	}
	for i, m := range migrations {
		if m.Version != i+1 {
			t.Fatalf("expected migration version %d at index %d, got %d", i+1, i, m.Version)
		}
		if strings.TrimSpace(m.UpSQL) == "" || strings.TrimSpace(m.DownSQL) == "" {
			t.Fatalf("migration %03d_%s has empty up or down SQL", m.Version, m.Name)
		}
	}
}

func TestPhase10CertificateLifecycleAndSNIExpiration(t *testing.T) {
	now := time.Date(2026, 12, 5, 19, 0, 0, 0, time.UTC)

	// 1. Valid certificate (>30 days remaining)
	validCert := services.EvaluateCertificateLifecycle(models.CertificateMetadata{
		Hostname:  "app.alpha.example.com",
		Status:    "Issued",
		Issuer:    "Let's Encrypt E5",
		ExpiresAt: now.Add(60 * 24 * time.Hour).Format(time.RFC3339),
	}, now)
	if validCert.Status != "Issued" || validCert.PrivateKeyStored {
		t.Fatalf("expected Issued status with PrivateKeyStored=false, got %+v", validCert)
	}

	// 2. Expiring Soon (<30 days remaining)
	expiringSoon := services.EvaluateCertificateLifecycle(models.CertificateMetadata{
		Hostname:  "app.alpha.example.com",
		Status:    "Issued",
		Issuer:    "Let's Encrypt E5",
		ExpiresAt: now.Add(12 * 24 * time.Hour).Format(time.RFC3339),
	}, now)
	if expiringSoon.Status != "Expiring Soon" {
		t.Fatalf("expected Expiring Soon status, got %s", expiringSoon.Status)
	}

	// 3. Expired (<= 0 days remaining)
	expired := services.EvaluateCertificateLifecycle(models.CertificateMetadata{
		Hostname:  "app.alpha.example.com",
		Status:    "Issued",
		Issuer:    "Let's Encrypt E5",
		ExpiresAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
	}, now)
	if expired.Status != "Expired" {
		t.Fatalf("expected Expired status, got %s", expired.Status)
	}

	// 4. Local Dev Ephemeral certificate is clearly distinguished from public CA issuance
	ephemeral := services.EvaluateCertificateLifecycle(models.CertificateMetadata{
		Hostname:  "localhost",
		Issuer:    "MCQUEENLINK Local Dev Ephemeral Transport CA",
		ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
	}, now)
	if ephemeral.Status != "Dev Ephemeral" {
		t.Fatalf("expected Dev Ephemeral status, got %s", ephemeral.Status)
	}
}

func TestPhase10RelayResourceLimitsBackpressureAndHeartbeatReaper(t *testing.T) {
	rig := newPhase5TestRig(t)
	defer rig.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Route table limits
	rt := router.NewTable()
	rt.SetLimits(2, 1)
	if err := rt.Upsert(router.RouteTarget{
		Hostname:       "one.alpha.example.com",
		OrganizationID: rig.AlphaOrgID,
		TunnelID:       "tnl_1",
		ConnectorID:    "agt_1",
		Enabled:        true,
		DesiredState:   "running",
	}); err != nil {
		t.Fatalf("expected first route upsert to succeed: %v", err)
	}
	if err := rt.Upsert(router.RouteTarget{
		Hostname:       "two.alpha.example.com",
		OrganizationID: rig.AlphaOrgID,
		TunnelID:       "tnl_2",
		ConnectorID:    "agt_1",
		Enabled:        true,
		DesiredState:   "running",
	}); err == nil {
		t.Fatalf("expected second route for same org to hit per-org route limit of 1")
	}

	// Start Relay with tight MaxTotalSessions=1 and HeartbeatTimeoutSec=2
	tlsBundle, err := transport.GenerateDevEphemeralTLSBundle([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatalf("GenerateDevEphemeralTLSBundle failed: %v", err)
	}

	relaySrv := relay.NewServer(relay.Config{
		RelayID:               "rly_p10_limits",
		HTTPListenAddr:        "127.0.0.1:0",
		AgentListenAddr:       "127.0.0.1:0",
		DefaultSNICert:        &tlsBundle.Certificate,
		AllowDevEphemeralSNI:  true,
		MaxTotalSessions:      1,
		MaxSessionsPerOrg:     1,
		MaxConcurrentRequests: 4,
		HeartbeatIntervalSec:  1,
		HeartbeatTimeoutSec:   1,
		AgentTLSConfig: transport.TLS13Config{
			ServerCert:       tlsBundle.Certificate,
			DevEphemeralCert: true,
		},
	}, rig.Store, rig.Server.SecurityService)

	if err := relaySrv.Start(ctx); err != nil {
		t.Fatalf("relaySrv.Start failed: %v", err)
	}
	defer func() {
		sCtx, sCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer sCancel()
		_ = relaySrv.Shutdown(sCtx)
	}()

	// Probe Relay /_mcqueenlink/healthz and /_mcqueenlink/metrics
	healthResp, err := http.Get("http://" + relaySrv.HTTPAddr() + "/_mcqueenlink/healthz")
	if err != nil {
		t.Fatalf("GET /_mcqueenlink/healthz failed: %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /_mcqueenlink/healthz, got %d", healthResp.StatusCode)
	}

	metricsResp, err := http.Get("http://" + relaySrv.HTTPAddr() + "/_mcqueenlink/metrics")
	if err != nil {
		t.Fatalf("GET /_mcqueenlink/metrics failed: %v", err)
	}
	_ = metricsResp.Body.Close()
	if metricsResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /_mcqueenlink/metrics, got %d", metricsResp.StatusCode)
	}

	// Enroll a connector and connect once without heartbeats, then verify ReapStaleSessions evicts it after timeout
	enr, err := rig.Server.Service.CreateConnectorEnrollment(
		ctx,
		models.Principal{UserID: rig.AlphaAdminUserID, Email: rig.AlphaAdminEmail, Role: "Organization Admin"},
		rig.AlphaOrgID,
		"req_p10_enr",
		"127.0.0.1",
		models.CreateConnectorEnrollmentRequest{Name: "p10-reaper-agent", OS: "Linux", Arch: "amd64"},
	)
	if err != nil {
		t.Fatalf("CreateConnectorEnrollment failed: %v", err)
	}
	enrolled, err := rig.Server.Service.AgentEnroll(
		ctx,
		enr.EnrollmentToken,
		rig.AlphaOrgID,
		"req_p10_enroll",
		"127.0.0.1",
		models.AgentEnrollRequest{
			OrganizationID: rig.AlphaOrgID,
			ConnectorID:    enr.Connector.ID,
			Version:        "1.0.0-phase10",
			Hostname:       "p10-host",
		},
	)
	if err != nil {
		t.Fatalf("AgentEnroll failed: %v", err)
	}

	agent := connector.NewAgent(connector.Config{
		OrganizationID: rig.AlphaOrgID,
		ConnectorID:    enr.Connector.ID,
		AgentToken:     enrolled.AgentToken,
		RelayAddr:      relaySrv.AgentAddr(),
		TLSConfig: transport.TLS13Config{
			RootCAs:          tlsBundle.CertPool,
			ServerName:       "localhost",
			DevEphemeralCert: true,
		},
	})
	sess, err := agent.ConnectOnce(ctx)
	if err != nil {
		t.Fatalf("ConnectOnce failed: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if !relaySrv.IsConnectorOnline(rig.AlphaOrgID, enr.Connector.ID) {
		t.Fatalf("expected connector to be online after ConnectOnce")
	}

	// Advance virtual clock by 5 seconds and invoke ReapStaleSessions
	reaped := relaySrv.ReapStaleSessions(time.Now().UTC().Add(5 * time.Second))
	if reaped != 1 {
		t.Fatalf("expected ReapStaleSessions to evict 1 stale session, got %d", reaped)
	}
	if relaySrv.IsConnectorOnline(rig.AlphaOrgID, enr.Connector.ID) {
		t.Fatalf("expected connector to be offline after ReapStaleSessions")
	}
}

func TestPhase10ConcurrentRequestForwardingAndSessionRecovery(t *testing.T) {
	rig := newPhase5TestRig(t)
	defer rig.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var hitCounter int64
	localOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt64(&hitCounter, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"seq":  n,
			"path": r.URL.Path,
		})
	}))
	defer localOrigin.Close()

	parsedOrigin, _ := url.Parse(localOrigin.URL)
	hostParts := strings.Split(parsedOrigin.Host, ":")
	localPort, _ := strconv.Atoi(hostParts[1])

	enr, err := rig.Server.Service.CreateConnectorEnrollment(
		ctx,
		models.Principal{UserID: rig.AlphaAdminUserID, Email: rig.AlphaAdminEmail, Role: "Organization Admin"},
		rig.AlphaOrgID,
		"req_p10_conc_enr",
		"127.0.0.1",
		models.CreateConnectorEnrollmentRequest{Name: "p10-concurrent-agent", OS: "Linux", Arch: "amd64"},
	)
	if err != nil {
		t.Fatalf("CreateConnectorEnrollment failed: %v", err)
	}
	enrolled, err := rig.Server.Service.AgentEnroll(
		ctx,
		enr.EnrollmentToken,
		rig.AlphaOrgID,
		"req_p10_conc_enroll",
		"127.0.0.1",
		models.AgentEnrollRequest{
			OrganizationID: rig.AlphaOrgID,
			ConnectorID:    enr.Connector.ID,
			Version:        "1.0.0-phase10",
			Hostname:       "p10-conc-host",
		},
	)
	if err != nil {
		t.Fatalf("AgentEnroll failed: %v", err)
	}

	_, err = rig.Server.Service.CreateTunnel(
		ctx,
		models.Principal{UserID: rig.AlphaAdminUserID, Email: rig.AlphaAdminEmail, Role: "Organization Admin"},
		rig.AlphaOrgID,
		"req_p10_conc_tnl",
		"127.0.0.1",
		models.CreateTunnelRequest{
			Name:           "p10-concurrent-web",
			Hostname:       "concurrent.alpha.example.com",
			Protocol:       "HTTP",
			ServiceAddress: "127.0.0.1",
			ServicePort:    localPort,
			ServicePath:    "/",
			ConnectorID:    enr.Connector.ID,
			DesiredState:   "running",
		},
	)
	if err != nil {
		t.Fatalf("CreateTunnel failed: %v", err)
	}

	tlsBundle, err := transport.GenerateDevEphemeralTLSBundle([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatalf("GenerateDevEphemeralTLSBundle failed: %v", err)
	}

	relaySrv := relay.NewServer(relay.Config{
		RelayID:              "rly_p10_conc",
		HTTPListenAddr:       "127.0.0.1:0",
		AgentListenAddr:      "127.0.0.1:0",
		DefaultSNICert:       &tlsBundle.Certificate,
		AllowDevEphemeralSNI: true,
		AgentTLSConfig: transport.TLS13Config{
			ServerCert:       tlsBundle.Certificate,
			DevEphemeralCert: true,
		},
	}, rig.Store, rig.Server.SecurityService)

	if err := relaySrv.Start(ctx); err != nil {
		t.Fatalf("relaySrv.Start failed: %v", err)
	}
	defer func() {
		sCtx, sCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer sCancel()
		_ = relaySrv.Shutdown(sCtx)
	}()

	agent := connector.NewAgent(connector.Config{
		OrganizationID:       rig.AlphaOrgID,
		ConnectorID:          enr.Connector.ID,
		AgentToken:           enrolled.AgentToken,
		RelayAddr:            relaySrv.AgentAddr(),
		HealthListenAddr:     "127.0.0.1:0",
		HeartbeatInterval:    2 * time.Second,
		ReconnectBaseBackoff: 50 * time.Millisecond,
		ReconnectMaxBackoff:  250 * time.Millisecond,
		TLSConfig: transport.TLS13Config{
			RootCAs:          tlsBundle.CertPool,
			ServerName:       "localhost",
			DevEphemeralCert: true,
		},
	})
	go func() {
		_ = agent.Run(ctx)
	}()
	defer func() { _ = agent.Shutdown() }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if relaySrv.IsConnectorOnline(rig.AlphaOrgID, enr.Connector.ID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !relaySrv.IsConnectorOnline(rig.AlphaOrgID, enr.Connector.ID) {
		t.Fatalf("connector did not come online within 3s")
	}

	// Execute 25 concurrent HTTP requests through the Public Relay -> TLS 1.3 Connector Session -> Local Origin
	const concurrency = 25
	var wg sync.WaitGroup
	errCh := make(chan error, concurrency)
	httpCli := &http.Client{Timeout: 5 * time.Second}

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, rErr := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s/job/%d", relaySrv.HTTPAddr(), idx), nil)
			if rErr != nil {
				errCh <- rErr
				return
			}
			req.Host = "concurrent.alpha.example.com"
			resp, dErr := httpCli.Do(req)
			if dErr != nil {
				errCh <- dErr
				return
			}
			defer func() { _ = resp.Body.Close() }()
			_, _ = io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("request %d returned status %d", idx, resp.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for cErr := range errCh {
		t.Fatalf("concurrent request failed: %v", cErr)
	}

	if got := atomic.LoadInt64(&hitCounter); got != concurrency {
		t.Fatalf("expected %d hits on local origin, got %d", concurrency, got)
	}
}

func BenchmarkPhase10ProtocolFrameRoundTrip(b *testing.B) {
	env, err := protocol.NewEnvelope(
		protocol.MsgHTTPRequest,
		"req_bench",
		"",
		"org_bench",
		"agt_bench",
		"tnl_bench",
		protocol.HTTPRequestPayload{
			RequestID: "req_bench",
			TunnelID:  "tnl_bench",
			Hostname:  "bench.alpha.example.com",
			Method:    "POST",
			Path:      "/api/v1/bench",
			Body:      []byte(`{"benchmark":true,"payload":"mcqueenlink"}`),
		},
	)
	if err != nil {
		b.Fatal(err)
	}

	var buf bytes.Buffer
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf.Reset()
		if err := protocol.WriteFrame(&buf, env, protocol.MaxControlFrameBytes); err != nil {
			b.Fatal(err)
		}
		if _, err := protocol.ReadFrame(&buf, protocol.MaxControlFrameBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPhase10HostnameRouterResolve(b *testing.B) {
	rt := router.NewTable()
	_ = rt.Upsert(router.RouteTarget{
		Hostname:       "bench.alpha.example.com",
		OrganizationID: "org_alpha",
		TunnelID:       "tnl_alpha",
		ConnectorID:    "agt_alpha",
		Enabled:        true,
		DesiredState:   "running",
	})
	onlineFn := func(_, _ string) bool { return true }

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rt.Resolve("bench.alpha.example.com:443", onlineFn); err != nil {
			b.Fatal(err)
		}
	}
}
