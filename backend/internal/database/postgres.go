package database

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PoolConfig defines configurable connection pool boundaries for PostgreSQL.
type PoolConfig struct {
	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
}

// DefaultPoolConfigFromEnv loads bounded PostgreSQL connection pool parameters from environment variables.
func DefaultPoolConfigFromEnv() PoolConfig {
	maxConns := int32(envInt("DB_MAX_CONNS", 20))
	minConns := int32(envInt("DB_MIN_CONNS", 2))
	if maxConns < 2 {
		maxConns = 15
	}
	if maxConns > 200 {
		maxConns = 200
	}
	if minConns < 0 || minConns > maxConns {
		minConns = 2
	}
	return PoolConfig{
		MaxConns:          maxConns,
		MinConns:          minConns,
		MaxConnLifetime:   time.Duration(envInt("DB_MAX_CONN_LIFETIME_MIN", 30)) * time.Minute,
		MaxConnIdleTime:   time.Duration(envInt("DB_MAX_CONN_IDLE_MIN", 5)) * time.Minute,
		HealthCheckPeriod: time.Duration(envInt("DB_HEALTH_CHECK_SEC", 30)) * time.Second,
	}
}

// NewPool initializes a validated pgxpool.Pool with configurable connection limits and timeouts.
func NewPool(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return NewPoolWithConfig(ctx, databaseURL, DefaultPoolConfigFromEnv())
}

// NewPoolWithConfig initializes a validated pgxpool.Pool using the provided PoolConfig.
func NewPoolWithConfig(ctx context.Context, databaseURL string, pcfg PoolConfig) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}

	if pcfg.MaxConns <= 0 {
		pcfg.MaxConns = 15
	}
	if pcfg.MinConns < 0 {
		pcfg.MinConns = 2
	}
	if pcfg.MaxConnLifetime <= 0 {
		pcfg.MaxConnLifetime = 30 * time.Minute
	}
	if pcfg.MaxConnIdleTime <= 0 {
		pcfg.MaxConnIdleTime = 5 * time.Minute
	}
	if pcfg.HealthCheckPeriod <= 0 {
		pcfg.HealthCheckPeriod = 30 * time.Second
	}

	cfg.MaxConns = pcfg.MaxConns
	cfg.MinConns = pcfg.MinConns
	cfg.MaxConnLifetime = pcfg.MaxConnLifetime
	cfg.MaxConnIdleTime = pcfg.MaxConnIdleTime
	cfg.HealthCheckPeriod = pcfg.HealthCheckPeriod

	connectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	pool, err := pgxpool.NewWithConfig(connectCtx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}

	if err := pool.Ping(connectCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgresql: %w", err)
	}

	return pool, nil
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
