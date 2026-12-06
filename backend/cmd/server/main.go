package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/config"
	"github.com/mcqueenlink/tunnel/backend/internal/database"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
	"github.com/mcqueenlink/tunnel/backend/internal/server"
	"github.com/mcqueenlink/tunnel/backend/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "Print version, commit, and build timestamp and exit")
	validateMigrations := flag.Bool("validate-migrations", false, "Validate SQL migration pair numbering and syntax offline and exit")
	migrateUp := flag.Bool("migrate-up", false, "Apply all pending PostgreSQL up migrations and exit")
	migrateDown := flag.Int("migrate-down", 0, "Roll back the last N applied PostgreSQL migrations and exit")
	pruneRetentionDays := flag.Int("prune-retention-days", 0, "Prune expired tokens/sessions and telemetry older than N days and exit")
	migrationsDir := flag.String("migrations-dir", "./migrations", "Directory containing versioned .up.sql and .down.sql files")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Summary("mcqueenlink-server"))
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	if *validateMigrations {
		migrations, err := database.ValidateMigrations(*migrationsDir)
		if err != nil {
			logger.Error("migration_validation_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("migration_validation_passed", slog.Int("migration_count", len(migrations)))
		return
	}

	cfg, err := config.Load()
	if err != nil {
		logger.Error("config_load_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := database.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("postgres_connect_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer pool.Close()

	if *migrateUp {
		applied, mErr := database.MigrateUp(ctx, pool, *migrationsDir)
		if mErr != nil {
			logger.Error("migration_up_failed", slog.String("error", mErr.Error()))
			os.Exit(1)
		}
		logger.Info("migration_up_completed", slog.Int("applied_count", applied))
		return
	}

	if *migrateDown > 0 {
		rolledBack, mErr := database.MigrateDown(ctx, pool, *migrationsDir, *migrateDown)
		if mErr != nil {
			logger.Error("migration_down_failed", slog.String("error", mErr.Error()))
			os.Exit(1)
		}
		logger.Info("migration_down_completed", slog.Int("rolled_back_count", rolledBack))
		return
	}

	if *pruneRetentionDays > 0 {
		pruned, pErr := database.PruneExpiredRecords(ctx, pool, *pruneRetentionDays)
		if pErr != nil {
			logger.Error("retention_prune_failed", slog.String("error", pErr.Error()))
			os.Exit(1)
		}
		logger.Info("retention_prune_completed", slog.Int64("pruned_rows", pruned), slog.Int("retention_days", *pruneRetentionDays))
		return
	}

	if cfg.AutoMigrate {
		applied, mErr := database.MigrateUp(ctx, pool, *migrationsDir)
		if mErr != nil {
			logger.Error("auto_migrate_failed", slog.String("error", mErr.Error()))
			os.Exit(1)
		}
		logger.Info("auto_migrate_completed", slog.Int("applied_count", applied))
	}

	if cfg.DevAuthEnabled {
		logger.Warn("dev_auth_stub_active",
			slog.String("app_env", cfg.AppEnv),
			slog.String("notice", "Phase 2 development authentication stub is active; disabled automatically outside development/test."),
		)
	}

	store := repositories.NewPostgresStore(pool)
	srv := server.New(cfg, store, logger)

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful_shutdown_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("mcqueenlink_server_stopped_cleanly")
	case srvErr := <-errCh:
		if srvErr != nil {
			fmt.Fprintf(os.Stderr, "server error: %v\n", srvErr)
			time.Sleep(50 * time.Millisecond)
			os.Exit(1)
		}
	}
}
