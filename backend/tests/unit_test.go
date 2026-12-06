package tests

import (
	"context"
	"testing"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
)

func TestConfigValidation_SecurityInvariants(t *testing.T) {
	base := config.Config{
		AppEnv:         "production",
		HTTPAddr:       ":8080",
		DatabaseURL:    "postgres://user:pass@127.0.0.1:5432/mcqueenlink?sslmode=disable",
		AllowedOrigins: []string{"https://panel.example.com"},
		MaxBodyBytes:   1 << 20,
		DevAuthEnabled: false,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid production config, got error: %v", err)
	}

	// 1. DEV_AUTH_ENABLED must be forbidden outside development/test
	badProd := base
	badProd.DevAuthEnabled = true
	badProd.DevAuthToken = "super-long-dev-token-123456"
	if err := badProd.Validate(); err == nil {
		t.Fatal("expected error when DEV_AUTH_ENABLED=true in production")
	}

	// 2. Short DEV_AUTH_TOKEN must be rejected even in development
	shortDev := base
	shortDev.AppEnv = "development"
	shortDev.DevAuthEnabled = true
	shortDev.DevAuthToken = "too-short"
	if err := shortDev.Validate(); err == nil {
		t.Fatal("expected error when DEV_AUTH_TOKEN is shorter than 16 chars")
	}

	// 3. Wildcard CORS origin must be rejected
	wildcard := base
	wildcard.AllowedOrigins = []string{"*"}
	if err := wildcard.Validate(); err == nil {
		t.Fatal("expected error when CORS_ALLOWED_ORIGINS contains '*'")
	}
}

func TestModelValidators(t *testing.T) {
	if _, err := models.ValidateTunnelName("ab"); err == nil {
		t.Error("expected short tunnel name to fail")
	}
	if got, err := models.ValidateTunnelName("home-grafana-prod"); err != nil || got != "home-grafana-prod" {
		t.Errorf("expected valid tunnel name, got %q err=%v", got, err)
	}

	if _, err := models.ValidateHostname("http://bad.example.com"); err == nil {
		t.Error("expected hostname with scheme to fail")
	}
	if got, err := models.ValidateHostname("  Grafana.Home.Example.COM "); err != nil || got != "grafana.home.example.com" {
		t.Errorf("expected normalized hostname, got %q err=%v", got, err)
	}

	if _, err := models.ValidateLocalOrigin("ftp://127.0.0.1:21"); err == nil {
		t.Error("expected unsupported origin scheme to fail")
	}
	if _, err := models.ValidateLocalOrigin("http://127.0.0.1:3001"); err != nil {
		t.Errorf("expected valid http origin, got err=%v", err)
	}
	if _, err := models.ValidateLocalOrigin("tcp://127.0.0.1:2222"); err != nil {
		t.Errorf("expected valid tcp origin, got err=%v", err)
	}

	if _, err := models.ValidateTunnelID("invalid_id"); err == nil {
		t.Error("expected tunnel ID without tnl_ prefix to fail")
	}
	if _, err := models.ValidateTunnelID("tnl_a1b2c3d4"); err != nil {
		t.Errorf("expected valid tunnel ID, got err=%v", err)
	}
}

func TestControlService_TunnelCRUDAndPagination(t *testing.T) {
	store := repositories.NewMemoryStore()
	store.Orgs["org_1"] = models.Organization{ID: "org_1", Name: "Homelab", Slug: "homelab", Status: "Active"}
	store.Connectors["agt_1"] = models.Connector{ID: "agt_1", OrganizationID: "org_1", Name: "debian-node-01", Status: "Online"}
	svc := services.NewControlService(store, nil, "0.2.0-test", "test")
	admin := models.Principal{UserID: "usr_1", Email: "admin@example.local", Role: "Organization Admin"}

	enabled := true
	for i := 0; i < 3; i++ {
		host := []string{"app1.example.com", "app2.example.com", "app3.example.com"}[i]
		name := []string{"app-one", "app-two", "app-three"}[i]
		created, err := svc.CreateTunnel(context.Background(), admin, "org_1", "req_unit", "127.0.0.1", models.CreateTunnelRequest{
			Name:        name,
			ConnectorID: "agt_1",
			Hostname:    host,
			LocalOrigin: "http://127.0.0.1:8080",
			Protocol:    "HTTP/HTTPS",
			Enabled:     &enabled,
		})
		if err != nil {
			t.Fatalf("CreateTunnel %d failed: %v", i, err)
		}
		if created.ConnectorName != "debian-node-01" {
			t.Errorf("expected connectorName debian-node-01, got %q", created.ConnectorName)
		}
	}

	page1, meta1, err := svc.ListTunnels(context.Background(), "org_1", models.TunnelListFilter{
		Page:     1,
		PageSize: 2,
		SortBy:   "name",
		SortDir:  "asc",
	})
	if err != nil {
		t.Fatalf("ListTunnels failed: %v", err)
	}
	if len(page1) != 2 || meta1.Total != 3 || meta1.TotalPages != 2 {
		t.Fatalf("unexpected pagination result: len=%d meta=%+v", len(page1), meta1)
	}

	// Update & Delete
	disabled := false
	updated, err := svc.UpdateTunnel(context.Background(), admin, "org_1", page1[0].ID, "req_patch", "127.0.0.1", models.UpdateTunnelRequest{
		Enabled: &disabled,
	})
	if err != nil {
		t.Fatalf("UpdateTunnel failed: %v", err)
	}
	if updated.Enabled || updated.Status != "Disabled" {
		t.Errorf("expected disabled tunnel, got enabled=%v status=%s", updated.Enabled, updated.Status)
	}

	if err := svc.DeleteTunnel(context.Background(), admin, "org_1", page1[0].ID, "req_del", "127.0.0.1"); err != nil {
		t.Fatalf("DeleteTunnel failed: %v", err)
	}
	if _, err := svc.GetTunnel(context.Background(), "org_1", page1[0].ID); err == nil {
		t.Fatal("expected deleted tunnel lookup to fail")
	}
}
