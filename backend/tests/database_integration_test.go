package tests

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/database"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

// TestPostgresMigrationsAndTenantIsolation runs against a real PostgreSQL instance
// when TEST_DATABASE_URL is configured (e.g. on the Debian Linux host or CI).
func TestPostgresMigrationsAndTenantIsolation(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; run against local PostgreSQL on Debian to execute DB & migration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := database.NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer pool.Close()

	migrationsDir := filepath.Join("..", "migrations")

	// 1. Apply up migrations
	if _, err := database.MigrateUp(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("MigrateUp failed: %v", err)
	}

	// 2. Seed two isolated test tenants and clean them up afterwards
	suffix := time.Now().UTC().Format("20060102150405")
	orgA := "org_it_a_" + suffix
	orgB := "org_it_b_" + suffix
	userA := "usr_it_a_" + suffix
	tunnelA := "tnl_ita_" + suffix
	tunnelB := "tnl_itb_" + suffix

	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		_, _ = pool.Exec(cleanCtx, "DELETE FROM organizations WHERE id IN ($1, $2)", orgA, orgB)
		_, _ = pool.Exec(cleanCtx, "DELETE FROM users WHERE id = $1", userA)
	})

	if _, err := pool.Exec(ctx, `INSERT INTO users (id, name, email, password_hash) VALUES ($1, 'IT Admin', $2, 'argon2id-test-placeholder')`, userA, "it_"+suffix+"@example.local"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, name, slug) VALUES ($1, 'IT Org A', $2), ($3, 'IT Org B', $4)`, orgA, "it-a-"+suffix, orgB, "it-b-"+suffix); err != nil {
		t.Fatalf("seed orgs: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO memberships (id, user_id, organization_id, role) VALUES ($1, $2, $3, 'Organization Admin')`, "mem_"+suffix, userA, orgA); err != nil {
		t.Fatalf("seed membership: %v", err)
	}

	store := repositories.NewPostgresStore(pool)

	// 3. Verify membership enforcement
	okA, roleA, err := store.UserBelongsToOrganization(ctx, userA, orgA)
	if err != nil || !okA || roleA != "Organization Admin" {
		t.Fatalf("expected userA member of orgA, got ok=%v role=%q err=%v", okA, roleA, err)
	}
	okB, _, err := store.UserBelongsToOrganization(ctx, userA, orgB)
	if err != nil || okB {
		t.Fatalf("expected userA NOT member of orgB, got ok=%v err=%v", okB, err)
	}

	// 4. Create tunnels in Org A and Org B and assert strict tenant isolation
	_, err = store.CreateTunnel(ctx, models.Tunnel{
		ID: tunnelA, OrganizationID: orgA, Name: "it-tunnel-a",
		Hostname: "a-" + suffix + ".example.com", LocalOrigin: "http://127.0.0.1:8081",
		Protocol: "HTTP/HTTPS", Status: "Connecting", Enabled: true,
		Routes: []models.TunnelRoute{{ID: "rt_a_" + suffix, Hostname: "a-" + suffix + ".example.com", PathPrefix: "/", OriginAddress: "http://127.0.0.1:8081", Enabled: true}},
	})
	if err != nil {
		t.Fatalf("CreateTunnel orgA failed: %v", err)
	}
	_, err = store.CreateTunnel(ctx, models.Tunnel{
		ID: tunnelB, OrganizationID: orgB, Name: "it-tunnel-b",
		Hostname: "b-" + suffix + ".example.com", LocalOrigin: "http://127.0.0.1:8082",
		Protocol: "HTTP/HTTPS", Status: "Connecting", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateTunnel orgB failed: %v", err)
	}

	// Org A cannot read Org B's tunnel
	if _, err := store.GetTunnel(ctx, orgA, tunnelB); err != repositories.ErrNotFound {
		t.Fatalf("expected ErrNotFound reading orgB tunnel from orgA scope, got %v", err)
	}

	// Org A list returns only Org A tunnel
	listA, totalA, err := store.ListTunnels(ctx, orgA, models.TunnelListFilter{Page: 1, PageSize: 20})
	if err != nil || totalA != 1 || len(listA) != 1 || listA[0].ID != tunnelA {
		t.Fatalf("unexpected orgA tunnels: total=%d list=%+v err=%v", totalA, listA, err)
	}

	// Overview analytics computes cleanly
	stats, err := store.GetOverviewAnalytics(ctx, orgA)
	if err != nil || stats.TotalTunnels != 1 {
		t.Fatalf("unexpected overview analytics: %+v err=%v", stats, err)
	}

	// 5. Verify rollback and re-apply when TEST_ALLOW_MIGRATION_ROLLBACK=true (protects shared DBs)
	if os.Getenv("TEST_ALLOW_MIGRATION_ROLLBACK") == "true" {
		if _, err := database.MigrateDown(ctx, pool, migrationsDir, 1); err != nil {
			t.Fatalf("MigrateDown failed: %v", err)
		}
		if _, err := database.MigrateUp(ctx, pool, migrationsDir); err != nil {
			t.Fatalf("re-MigrateUp after rollback failed: %v", err)
		}
	}
}
