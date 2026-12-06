package database

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Migration represents a versioned SQL up/down migration pair.
type Migration struct {
	Version int
	Name    string
	UpSQL   string
	DownSQL string
}

// LoadMigrations reads *.up.sql and *.down.sql pairs from migrationsDir in version order.
func LoadMigrations(migrationsDir string) ([]Migration, error) {
	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("read migrations directory %q: %w", migrationsDir, err)
	}

	byVersion := make(map[int]*Migration)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		isUp := strings.HasSuffix(name, ".up.sql")
		isDown := strings.HasSuffix(name, ".down.sql")
		if !isUp && !isDown {
			continue
		}

		parts := strings.SplitN(name, "_", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid migration filename %q: expected NNN_name.(up|down).sql", name)
		}
		ver, err := strconv.Atoi(parts[0])
		if err != nil || ver <= 0 {
			return nil, fmt.Errorf("invalid migration version prefix in %q", name)
		}

		content, err := os.ReadFile(filepath.Join(migrationsDir, name))
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", name, err)
		}

		m, ok := byVersion[ver]
		if !ok {
			base := strings.TrimSuffix(strings.TrimSuffix(parts[1], ".up.sql"), ".down.sql")
			m = &Migration{Version: ver, Name: base}
			byVersion[ver] = m
		}
		if isUp {
			m.UpSQL = string(content)
		} else {
			m.DownSQL = string(content)
		}
	}

	versions := make([]int, 0, len(byVersion))
	for v := range byVersion {
		versions = append(versions, v)
	}
	sort.Ints(versions)

	out := make([]Migration, 0, len(versions))
	for _, v := range versions {
		m := byVersion[v]
		if strings.TrimSpace(m.UpSQL) == "" || strings.TrimSpace(m.DownSQL) == "" {
			return nil, fmt.Errorf("migration %03d_%s must provide both .up.sql and .down.sql files", m.Version, m.Name)
		}
		out = append(out, *m)
	}
	return out, nil
}

// EnsureMigrationsTable creates the schema_migrations tracking table if it does not exist.
func EnsureMigrationsTable(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`)
	return err
}

// MigrateUp applies all pending migrations inside individual transactions.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool, migrationsDir string) (int, error) {
	if err := EnsureMigrationsTable(ctx, pool); err != nil {
		return 0, fmt.Errorf("ensure schema_migrations: %w", err)
	}

	migrations, err := LoadMigrations(migrationsDir)
	if err != nil {
		return 0, err
	}

	applied := 0
	for _, m := range migrations {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)`, m.Version).Scan(&exists); err != nil {
			return applied, fmt.Errorf("check migration %03d: %w", m.Version, err)
		}
		if exists {
			continue
		}

		tx, err := pool.Begin(ctx)
		if err != nil {
			return applied, fmt.Errorf("begin tx for migration %03d: %w", m.Version, err)
		}
		if _, err := tx.Exec(ctx, m.UpSQL); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("apply up migration %03d_%s: %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.Version, m.Name); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("record migration %03d: %w", m.Version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return applied, fmt.Errorf("commit migration %03d: %w", m.Version, err)
		}
		applied++
	}

	return applied, nil
}

// MigrateDown rolls back the most recently applied N migrations (steps <= 0 rolls back 1 step).
func MigrateDown(ctx context.Context, pool *pgxpool.Pool, migrationsDir string, steps int) (int, error) {
	if steps <= 0 {
		steps = 1
	}
	if err := EnsureMigrationsTable(ctx, pool); err != nil {
		return 0, fmt.Errorf("ensure schema_migrations: %w", err)
	}

	migrations, err := LoadMigrations(migrationsDir)
	if err != nil {
		return 0, err
	}
	byVersion := make(map[int]Migration, len(migrations))
	for _, m := range migrations {
		byVersion[m.Version] = m
	}

	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version DESC LIMIT $1`, steps)
	if err != nil {
		return 0, fmt.Errorf("query applied migrations: %w", err)
	}
	var toRevert []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return 0, err
		}
		toRevert = append(toRevert, v)
	}
	rows.Close()

	reverted := 0
	for _, v := range toRevert {
		m, ok := byVersion[v]
		if !ok {
			return reverted, fmt.Errorf("missing down migration file for version %03d", v)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			return reverted, fmt.Errorf("begin rollback tx %03d: %w", v, err)
		}
		if _, err := tx.Exec(ctx, m.DownSQL); err != nil {
			_ = tx.Rollback(ctx)
			return reverted, fmt.Errorf("apply down migration %03d_%s: %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM schema_migrations WHERE version = $1`, m.Version); err != nil {
			_ = tx.Rollback(ctx)
			return reverted, fmt.Errorf("delete migration record %03d: %w", m.Version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return reverted, fmt.Errorf("commit rollback %03d: %w", v, err)
		}
		reverted++
	}

	return reverted, nil
}

// ValidateMigrations verifies offline that migrationsDir contains a non-empty, strictly contiguous
// sequence of versioned .up.sql and .down.sql migration pairs starting at version 1, with no destructive
// unguarded DROP DATABASE commands.
func ValidateMigrations(migrationsDir string) ([]Migration, error) {
	migrations, err := LoadMigrations(migrationsDir)
	if err != nil {
		return nil, err
	}
	if len(migrations) == 0 {
		return nil, fmt.Errorf("no migrations found in %q", migrationsDir)
	}
	for idx, m := range migrations {
		expectedVer := idx + 1
		if m.Version != expectedVer {
			return nil, fmt.Errorf("non-contiguous migration sequence: expected version %03d, found %03d_%s", expectedVer, m.Version, m.Name)
		}
		upperUp := strings.ToUpper(m.UpSQL)
		upperDown := strings.ToUpper(m.DownSQL)
		if strings.Contains(upperUp, "DROP DATABASE") || strings.Contains(upperDown, "DROP DATABASE") {
			return nil, fmt.Errorf("migration %03d_%s contains forbidden DROP DATABASE statement", m.Version, m.Name)
		}
	}
	return migrations, nil
}

// PruneExpiredRecords removes expired authentication tokens, expired connector enrollment tokens,
// and telemetry/log rows older than retentionDays inside a single atomic PostgreSQL transaction.
func PruneExpiredRecords(ctx context.Context, pool *pgxpool.Pool, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		retentionDays = 90
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin retention prune transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	queries := []struct {
		sql  string
		args []any
	}{
		{
			sql:  `DELETE FROM auth_sessions WHERE expires_at < NOW() - INTERVAL '7 days'`,
			args: nil,
		},
		{
			sql:  `DELETE FROM email_verification_tokens WHERE expires_at < NOW() - INTERVAL '7 days'`,
			args: nil,
		},
		{
			sql:  `DELETE FROM password_reset_tokens WHERE expires_at < NOW() - INTERVAL '7 days'`,
			args: nil,
		},
		{
			sql:  `DELETE FROM connector_enrollment_tokens WHERE expires_at < NOW() - INTERVAL '7 days'`,
			args: nil,
		},
		{
			sql:  `DELETE FROM traffic_measurements WHERE bucket_start < NOW() - ($1::int * INTERVAL '1 day')`,
			args: []any{retentionDays},
		},
		{
			sql:  `DELETE FROM connector_heartbeats WHERE recorded_at < NOW() - ($1::int * INTERVAL '1 day')`,
			args: []any{retentionDays},
		},
		{
			sql:  `DELETE FROM log_entries WHERE created_at < NOW() - ($1::int * INTERVAL '1 day')`,
			args: []any{retentionDays},
		},
	}

	var totalDeleted int64
	for _, q := range queries {
		tag, execErr := tx.Exec(ctx, q.sql, q.args...)
		if execErr != nil {
			return totalDeleted, fmt.Errorf("retention prune query failed: %w", execErr)
		}
		totalDeleted += tag.RowsAffected()
	}

	if err := tx.Commit(ctx); err != nil {
		return totalDeleted, fmt.Errorf("commit retention prune transaction: %w", err)
	}
	return totalDeleted, nil
}

