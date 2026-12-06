package repositories

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

// PostgresStore implements Store using parameterized pgx/v5 queries and strict organization_id filtering.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore creates a PostgreSQL-backed Store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func formatNullableTime(t *time.Time, fallback string) string {
	if t == nil {
		return fallback
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *PostgresStore) FindAPITokenByHash(ctx context.Context, tokenHash string) (*models.APITokenRecord, error) {
	const query = `
		SELECT
			t.id, t.name, t.token_prefix, t.user_id, u.email, COALESCE(m.role, 'Viewer'),
			COALESCE(t.created_by_email, u.email), t.organization_id,
			t.scopes, t.expires_at, t.last_used_at, t.revoked_at, t.created_at
		FROM api_tokens t
		JOIN users u ON u.id = t.user_id
		LEFT JOIN memberships m ON m.user_id = t.user_id AND m.organization_id = t.organization_id
		WHERE t.token_hash = $1
		LIMIT 1
	`
	var rec models.APITokenRecord
	err := s.pool.QueryRow(ctx, query, tokenHash).Scan(
		&rec.ID,
		&rec.Name,
		&rec.TokenPrefix,
		&rec.UserID,
		&rec.UserEmail,
		&rec.UserRole,
		&rec.CreatedByEmail,
		&rec.OrganizationID,
		&rec.Scopes,
		&rec.ExpiresAt,
		&rec.LastUsedAt,
		&rec.RevokedAt,
		&rec.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *PostgresStore) UserBelongsToOrganization(ctx context.Context, userID, orgID string) (bool, string, error) {
	const query = `
		SELECT role
		FROM memberships
		WHERE user_id = $1 AND organization_id = $2 AND status = 'Active'
		LIMIT 1
	`
	var role string
	err := s.pool.QueryRow(ctx, query, userID, orgID).Scan(&role)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, "", nil
		}
		return false, "", err
	}
	return true, role, nil
}

func (s *PostgresStore) ListOrganizationsForUser(ctx context.Context, userID string, page, pageSize int) ([]models.Organization, int, error) {
	const countQuery = `
		SELECT COUNT(*)
		FROM organizations o
		JOIN memberships m ON m.organization_id = o.id
		WHERE m.user_id = $1 AND m.status = 'Active'
	`
	var total int
	if err := s.pool.QueryRow(ctx, countQuery, userID).Scan(&total); err != nil {
		return nil, 0, err
	}

	const listQuery = `
		SELECT
			o.id, o.name, o.slug, COALESCE(o.description, ''), COALESCE(o.avatar_url, ''),
			o.plan, o.region, o.status, o.is_personal, COALESCE(o.owner_user_id, ''),
			m.role, o.created_at,
			(SELECT COUNT(*) FROM memberships mc WHERE mc.organization_id = o.id AND mc.status = 'Active') AS member_count
		FROM organizations o
		JOIN memberships m ON m.organization_id = o.id
		WHERE m.user_id = $1 AND m.status = 'Active'
		ORDER BY o.is_personal DESC, o.created_at ASC
		LIMIT $2 OFFSET $3
	`
	offset := (page - 1) * pageSize
	rows, err := s.pool.Query(ctx, listQuery, userID, pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	orgs := make([]models.Organization, 0)
	for rows.Next() {
		var o models.Organization
		var createdAt time.Time
		if err := rows.Scan(
			&o.ID, &o.Name, &o.Slug, &o.Description, &o.AvatarURL,
			&o.Plan, &o.Region, &o.Status, &o.IsPersonal, &o.OwnerUserID,
			&o.CallerRole, &createdAt, &o.MemberCount,
		); err != nil {
			return nil, 0, err
		}
		o.CreatedAt = createdAt.UTC().Format("2006-01-02")
		orgs = append(orgs, o)
	}
	return orgs, total, rows.Err()
}

func formatOptionalISO(ts *time.Time) string {
	if ts == nil {
		return ""
	}
	return ts.UTC().Format(time.RFC3339)
}

func (s *PostgresStore) ListTunnels(ctx context.Context, orgID string, filter models.TunnelListFilter) ([]models.Tunnel, int, error) {
	where := []string{"t.organization_id = $1"}
	args := []any{orgID}
	argIdx := 2

	if filter.Status != "" && filter.Status != "All" {
		where = append(where, fmt.Sprintf("(t.observed_state = $%d OR t.status = $%d)", argIdx, argIdx))
		args = append(args, filter.Status)
		argIdx++
	}
	if filter.DesiredState != "" && filter.DesiredState != "All" {
		where = append(where, fmt.Sprintf("t.desired_state = $%d", argIdx))
		args = append(args, filter.DesiredState)
		argIdx++
	}
	if filter.ObservedState != "" && filter.ObservedState != "All" {
		where = append(where, fmt.Sprintf("t.observed_state = $%d", argIdx))
		args = append(args, filter.ObservedState)
		argIdx++
	}
	if strings.TrimSpace(filter.Search) != "" {
		pattern := "%" + strings.ToLower(strings.TrimSpace(filter.Search)) + "%"
		where = append(where, fmt.Sprintf("(LOWER(t.name) LIKE $%d OR LOWER(t.hostname) LIKE $%d OR LOWER(t.id) LIKE $%d OR LOWER(t.service_address) LIKE $%d OR LOWER(t.description) LIKE $%d)", argIdx, argIdx, argIdx, argIdx, argIdx))
		args = append(args, pattern)
		argIdx++
	}

	whereClause := strings.Join(where, " AND ")

	var total int
	countSQL := "SELECT COUNT(*) FROM tunnels t WHERE " + whereClause
	if err := s.pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	orderCol := "t.created_at"
	switch filter.SortBy {
	case "name":
		orderCol = "LOWER(t.name)"
	case "requests24h":
		orderCol = "t.requests_24h"
	case "latencyMs":
		orderCol = "t.latency_ms"
	case "status", "observedState":
		orderCol = "t.observed_state"
	case "createdAt":
		orderCol = "t.created_at"
	}
	orderDir := "DESC"
	if strings.EqualFold(filter.SortDir, "asc") {
		orderDir = "ASC"
	}

	offset := (filter.Page - 1) * filter.PageSize
	listArgs := append(append([]any{}, args...), filter.PageSize, offset)
	listSQL := fmt.Sprintf(`
		SELECT
			t.id, t.organization_id, COALESCE(t.connector_id, ''), COALESCE(c.name, 'No connector assigned'),
			t.name, COALESCE(t.description, ''), t.hostname, COALESCE(t.domain_id, ''), COALESCE(t.subdomain, ''),
			COALESCE(t.dns_readiness_status, 'Pending DNS'),
			t.local_origin, COALESCE(t.service_address, '127.0.0.1'), COALESCE(t.service_port, 80), COALESCE(t.service_path, '/'),
			t.protocol, t.status, COALESCE(t.desired_state, 'running'), COALESCE(t.observed_state, 'Configured'), t.enabled,
			t.requests_24h, t.bandwidth_gb, t.error_rate, t.latency_ms,
			t.last_heartbeat_at, t.last_connected_at, t.started_at, t.stopped_at, t.restarted_at,
			t.created_at, t.updated_at
		FROM tunnels t
		LEFT JOIN connectors c ON c.id = t.connector_id AND c.organization_id = t.organization_id
		WHERE %s
		ORDER BY %s %s
		LIMIT $%d OFFSET $%d
	`, whereClause, orderCol, orderDir, argIdx, argIdx+1)

	rows, err := s.pool.Query(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	tunnels := make([]models.Tunnel, 0)
	for rows.Next() {
		var t models.Tunnel
		var lastHB, lastConn, startedAt, stoppedAt, restartedAt *time.Time
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&t.ID, &t.OrganizationID, &t.ConnectorID, &t.ConnectorName,
			&t.Name, &t.Description, &t.Hostname, &t.DomainID, &t.Subdomain,
			&t.DNSReadinessStatus,
			&t.LocalOrigin, &t.ServiceAddress, &t.ServicePort, &t.ServicePath,
			&t.Protocol, &t.Status, &t.DesiredState, &t.ObservedState, &t.Enabled,
			&t.Requests24h, &t.BandwidthGb, &t.ErrorRate, &t.LatencyMs,
			&lastHB, &lastConn, &startedAt, &stoppedAt, &restartedAt,
			&createdAt, &updatedAt,
		); err != nil {
			return nil, 0, err
		}
		t.LastHeartbeat = formatNullableTime(lastHB, "Never connected")
		t.LastConnectedAt = formatOptionalISO(lastConn)
		t.StartedAt = formatOptionalISO(startedAt)
		t.StoppedAt = formatOptionalISO(stoppedAt)
		t.RestartedAt = formatOptionalISO(restartedAt)
		t.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		t.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		t.Routes = []models.TunnelRoute{}
		tunnels = append(tunnels, t)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	for i := range tunnels {
		routes, err := s.listRoutesForTunnel(ctx, orgID, tunnels[i].ID)
		if err != nil {
			return nil, 0, err
		}
		tunnels[i].Routes = routes
	}

	return tunnels, total, nil
}

func (s *PostgresStore) listRoutesForTunnel(ctx context.Context, orgID, tunnelID string) ([]models.TunnelRoute, error) {
	const query = `
		SELECT id, hostname, path_prefix, origin_address, enabled
		FROM routes
		WHERE organization_id = $1 AND tunnel_id = $2
		ORDER BY created_at ASC
	`
	rows, err := s.pool.Query(ctx, query, orgID, tunnelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	routes := make([]models.TunnelRoute, 0)
	for rows.Next() {
		var r models.TunnelRoute
		if err := rows.Scan(&r.ID, &r.Hostname, &r.PathPrefix, &r.OriginAddress, &r.Enabled); err != nil {
			return nil, err
		}
		routes = append(routes, r)
	}
	return routes, rows.Err()
}

func (s *PostgresStore) GetTunnel(ctx context.Context, orgID, tunnelID string) (*models.Tunnel, error) {
	const query = `
		SELECT
			t.id, t.organization_id, COALESCE(t.connector_id, ''), COALESCE(c.name, 'No connector assigned'),
			t.name, COALESCE(t.description, ''), t.hostname, COALESCE(t.domain_id, ''), COALESCE(t.subdomain, ''),
			COALESCE(t.dns_readiness_status, 'Pending DNS'),
			t.local_origin, COALESCE(t.service_address, '127.0.0.1'), COALESCE(t.service_port, 80), COALESCE(t.service_path, '/'),
			t.protocol, t.status, COALESCE(t.desired_state, 'running'), COALESCE(t.observed_state, 'Configured'), t.enabled,
			t.requests_24h, t.bandwidth_gb, t.error_rate, t.latency_ms,
			t.last_heartbeat_at, t.last_connected_at, t.started_at, t.stopped_at, t.restarted_at,
			t.created_at, t.updated_at
		FROM tunnels t
		LEFT JOIN connectors c ON c.id = t.connector_id AND c.organization_id = t.organization_id
		WHERE t.organization_id = $1 AND t.id = $2
		LIMIT 1
	`
	var t models.Tunnel
	var lastHB, lastConn, startedAt, stoppedAt, restartedAt *time.Time
	var createdAt, updatedAt time.Time
	err := s.pool.QueryRow(ctx, query, orgID, tunnelID).Scan(
		&t.ID, &t.OrganizationID, &t.ConnectorID, &t.ConnectorName,
		&t.Name, &t.Description, &t.Hostname, &t.DomainID, &t.Subdomain,
		&t.DNSReadinessStatus,
		&t.LocalOrigin, &t.ServiceAddress, &t.ServicePort, &t.ServicePath,
		&t.Protocol, &t.Status, &t.DesiredState, &t.ObservedState, &t.Enabled,
		&t.Requests24h, &t.BandwidthGb, &t.ErrorRate, &t.LatencyMs,
		&lastHB, &lastConn, &startedAt, &stoppedAt, &restartedAt,
		&createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.LastHeartbeat = formatNullableTime(lastHB, "Never connected")
	t.LastConnectedAt = formatOptionalISO(lastConn)
	t.StartedAt = formatOptionalISO(startedAt)
	t.StoppedAt = formatOptionalISO(stoppedAt)
	t.RestartedAt = formatOptionalISO(restartedAt)
	t.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	t.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	routes, err := s.listRoutesForTunnel(ctx, orgID, t.ID)
	if err != nil {
		return nil, err
	}
	t.Routes = routes
	return &t, nil
}

func (s *PostgresStore) CreateTunnel(ctx context.Context, tunnel models.Tunnel) (*models.Tunnel, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var connectorArg any
	if strings.TrimSpace(tunnel.ConnectorID) != "" {
		connectorArg = tunnel.ConnectorID
	}
	var domainArg any
	if strings.TrimSpace(tunnel.DomainID) != "" {
		domainArg = tunnel.DomainID
	}
	var startedArg any
	if tunnel.DesiredState == "running" {
		now := time.Now().UTC()
		startedArg = now
	}

	const insertTunnel = `
		INSERT INTO tunnels (
			id, organization_id, connector_id, name, description, hostname, domain_id, subdomain,
			dns_readiness_status, local_origin, service_address, service_port, service_path,
			protocol, status, desired_state, observed_state, enabled, started_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
		RETURNING created_at, updated_at
	`
	var createdAt, updatedAt time.Time
	if err := tx.QueryRow(
		ctx,
		insertTunnel,
		tunnel.ID,
		tunnel.OrganizationID,
		connectorArg,
		tunnel.Name,
		tunnel.Description,
		tunnel.Hostname,
		domainArg,
		tunnel.Subdomain,
		tunnel.DNSReadinessStatus,
		tunnel.LocalOrigin,
		tunnel.ServiceAddress,
		tunnel.ServicePort,
		tunnel.ServicePath,
		tunnel.Protocol,
		tunnel.Status,
		tunnel.DesiredState,
		tunnel.ObservedState,
		tunnel.Enabled,
		startedArg,
	).Scan(&createdAt, &updatedAt); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}

	for _, r := range tunnel.Routes {
		const insertRoute = `
			INSERT INTO routes (id, organization_id, tunnel_id, hostname, path_prefix, origin_address, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`
		if _, err := tx.Exec(ctx, insertRoute, r.ID, tunnel.OrganizationID, tunnel.ID, r.Hostname, r.PathPrefix, r.OriginAddress, r.Enabled); err != nil {
			if isUniqueViolation(err) {
				return nil, ErrConflict
			}
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	tunnel.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	tunnel.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	return &tunnel, nil
}

func (s *PostgresStore) UpdateTunnel(ctx context.Context, orgID, tunnelID string, req models.UpdateTunnelRequest) (*models.Tunnel, error) {
	existing, err := s.GetTunnel(ctx, orgID, tunnelID)
	if err != nil {
		return nil, err
	}

	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.Description != nil {
		existing.Description = *req.Description
	}
	if req.ConnectorID != nil {
		existing.ConnectorID = *req.ConnectorID
	}
	if req.Hostname != nil {
		existing.Hostname = *req.Hostname
	}
	if req.DomainID != nil {
		existing.DomainID = *req.DomainID
	}
	if req.Subdomain != nil {
		existing.Subdomain = *req.Subdomain
	}
	if req.DNSReadinessStatus != nil {
		existing.DNSReadinessStatus = *req.DNSReadinessStatus
	}
	if req.LocalOrigin != nil {
		existing.LocalOrigin = *req.LocalOrigin
	}
	if req.ServiceAddress != nil {
		existing.ServiceAddress = *req.ServiceAddress
	}
	if req.ServicePort != nil {
		existing.ServicePort = *req.ServicePort
	}
	if req.ServicePath != nil {
		existing.ServicePath = *req.ServicePath
	}
	if req.Protocol != nil {
		existing.Protocol = *req.Protocol
	}
	if req.DesiredState != nil {
		existing.DesiredState = *req.DesiredState
		existing.Enabled = (*req.DesiredState == "running")
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
		if req.DesiredState == nil {
			if *req.Enabled {
				existing.DesiredState = "running"
			} else {
				existing.DesiredState = "stopped"
			}
		}
	}
	if req.ObservedState != nil {
		existing.ObservedState = *req.ObservedState
	}
	if req.Status != nil {
		existing.Status = *req.Status
	}

	var connectorArg any
	if strings.TrimSpace(existing.ConnectorID) != "" {
		connectorArg = existing.ConnectorID
	}
	var domainArg any
	if strings.TrimSpace(existing.DomainID) != "" {
		domainArg = existing.DomainID
	}

	const updateSQL = `
		UPDATE tunnels
		SET
			name = $1,
			description = $2,
			connector_id = $3,
			hostname = $4,
			domain_id = $5,
			subdomain = $6,
			dns_readiness_status = $7,
			local_origin = $8,
			service_address = $9,
			service_port = $10,
			service_path = $11,
			protocol = $12,
			status = $13,
			desired_state = $14,
			observed_state = $15,
			enabled = $16,
			updated_at = NOW()
		WHERE organization_id = $17 AND id = $18
	`
	tag, err := s.pool.Exec(
		ctx,
		updateSQL,
		existing.Name,
		existing.Description,
		connectorArg,
		existing.Hostname,
		domainArg,
		existing.Subdomain,
		existing.DNSReadinessStatus,
		existing.LocalOrigin,
		existing.ServiceAddress,
		existing.ServicePort,
		existing.ServicePath,
		existing.Protocol,
		existing.Status,
		existing.DesiredState,
		existing.ObservedState,
		existing.Enabled,
		orgID,
		tunnelID,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetTunnel(ctx, orgID, tunnelID)
}

func (s *PostgresStore) UpdateTunnelLifecycle(
	ctx context.Context,
	orgID, tunnelID, desiredState, observedState, status string,
	enabled bool,
	action string,
	at time.Time,
) (*models.Tunnel, error) {
	ts := at.UTC()
	var query string
	switch action {
	case "start":
		query = `
			UPDATE tunnels
			SET desired_state = $1, observed_state = $2, status = $3, enabled = $4, started_at = $5, updated_at = $5
			WHERE organization_id = $6 AND id = $7
		`
	case "stop":
		query = `
			UPDATE tunnels
			SET desired_state = $1, observed_state = $2, status = $3, enabled = $4, stopped_at = $5, updated_at = $5
			WHERE organization_id = $6 AND id = $7
		`
	case "restart":
		query = `
			UPDATE tunnels
			SET desired_state = $1, observed_state = $2, status = $3, enabled = $4, restarted_at = $5, started_at = $5, updated_at = $5
			WHERE organization_id = $6 AND id = $7
		`
	default:
		query = `
			UPDATE tunnels
			SET desired_state = $1, observed_state = $2, status = $3, enabled = $4, updated_at = $5
			WHERE organization_id = $6 AND id = $7
		`
	}

	tag, err := s.pool.Exec(ctx, query, desiredState, observedState, status, enabled, ts, orgID, tunnelID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetTunnel(ctx, orgID, tunnelID)
}

func (s *PostgresStore) DeleteTunnel(ctx context.Context, orgID, tunnelID string) error {
	const query = `DELETE FROM tunnels WHERE organization_id = $1 AND id = $2`
	tag, err := s.pool.Exec(ctx, query, orgID, tunnelID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) CreateTunnelEvent(ctx context.Context, event models.TunnelEvent) error {
	metaBytes := []byte("{}")
	if len(event.Metadata) > 0 {
		if encoded, err := json.Marshal(event.Metadata); err == nil {
			metaBytes = encoded
		}
	}
	var actorArg any
	if strings.TrimSpace(event.ActorID) != "" {
		actorArg = event.ActorID
	}
	createdAt := time.Now().UTC()
	if parsed, err := time.Parse(time.RFC3339, event.CreatedAt); err == nil {
		createdAt = parsed.UTC()
	}

	const insertSQL = `
		INSERT INTO tunnel_events (
			id, organization_id, tunnel_id, actor_id, actor_email, actor_role,
			event_type, desired_state, observed_state, message, metadata, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err := s.pool.Exec(
		ctx,
		insertSQL,
		event.ID,
		event.OrganizationID,
		event.TunnelID,
		actorArg,
		event.ActorEmail,
		event.ActorRole,
		event.EventType,
		event.DesiredState,
		event.ObservedState,
		event.Message,
		metaBytes,
		createdAt,
	)
	return err
}

func (s *PostgresStore) ListTunnelEvents(ctx context.Context, orgID, tunnelID string, page, pageSize int) ([]models.TunnelEvent, int, error) {
	var total int
	const countSQL = `SELECT COUNT(*) FROM tunnel_events WHERE organization_id = $1 AND tunnel_id = $2`
	if err := s.pool.QueryRow(ctx, countSQL, orgID, tunnelID).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	const listSQL = `
		SELECT
			id, organization_id, tunnel_id, COALESCE(actor_id, ''), actor_email, actor_role,
			event_type, desired_state, observed_state, message, metadata, created_at
		FROM tunnel_events
		WHERE organization_id = $1 AND tunnel_id = $2
		ORDER BY created_at DESC
		LIMIT $3 OFFSET $4
	`
	rows, err := s.pool.Query(ctx, listSQL, orgID, tunnelID, pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	events := make([]models.TunnelEvent, 0)
	for rows.Next() {
		var e models.TunnelEvent
		var metaBytes []byte
		var createdAt time.Time
		if err := rows.Scan(
			&e.ID, &e.OrganizationID, &e.TunnelID, &e.ActorID, &e.ActorEmail, &e.ActorRole,
			&e.EventType, &e.DesiredState, &e.ObservedState, &e.Message, &metaBytes, &createdAt,
		); err != nil {
			return nil, 0, err
		}
		if len(metaBytes) > 0 {
			_ = json.Unmarshal(metaBytes, &e.Metadata)
		}
		e.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		events = append(events, e)
	}
	return events, total, rows.Err()
}

func (s *PostgresStore) ListConnectors(ctx context.Context, orgID string, filter models.ConnectorListFilter) ([]models.Connector, int, error) {
	where := []string{"c.organization_id = $1"}
	args := []any{orgID}
	argIdx := 2

	if filter.Status != "" && filter.Status != "All" {
		where = append(where, fmt.Sprintf("c.status = $%d", argIdx))
		args = append(args, filter.Status)
		argIdx++
	}
	if filter.OS != "" && filter.OS != "All" {
		where = append(where, fmt.Sprintf("(LOWER(c.os) = LOWER($%d) OR LOWER(c.platform) LIKE LOWER($%d) || '%%')", argIdx, argIdx))
		args = append(args, filter.OS)
		argIdx++
	}
	if filter.Platform != "" && filter.Platform != "All" {
		where = append(where, fmt.Sprintf("LOWER(c.platform) = LOWER($%d)", argIdx))
		args = append(args, filter.Platform)
		argIdx++
	}
	if strings.TrimSpace(filter.Search) != "" {
		pattern := "%" + strings.ToLower(strings.TrimSpace(filter.Search)) + "%"
		where = append(where, fmt.Sprintf("(LOWER(c.name) LIKE $%d OR LOWER(c.id) LIKE $%d OR LOWER(c.hostname) LIKE $%d OR LOWER(c.platform) LIKE $%d OR LOWER(c.description) LIKE $%d)", argIdx, argIdx, argIdx, argIdx, argIdx))
		args = append(args, pattern)
		argIdx++
	}

	whereClause := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM connectors c WHERE "+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	orderCol := "c.created_at"
	switch filter.SortBy {
	case "name":
		orderCol = "LOWER(c.name)"
	case "status":
		orderCol = "c.status"
	case "lastSeenAt", "lastSeen", "lastHeartbeatAt":
		orderCol = "COALESCE(c.last_heartbeat_at, c.last_seen_at, c.created_at)"
	case "createdAt", "registeredAt":
		orderCol = "c.created_at"
	}
	orderDir := "DESC"
	if strings.EqualFold(filter.SortDir, "asc") {
		orderDir = "ASC"
	}

	offset := (filter.Page - 1) * filter.PageSize
	listArgs := append(append([]any{}, args...), filter.PageSize, offset)
	listSQL := fmt.Sprintf(`
		SELECT
			c.id, c.organization_id, c.name, COALESCE(c.description, ''),
			COALESCE(c.os, 'Linux'), COALESCE(c.arch, 'amd64'), c.platform, COALESCE(c.hostname, ''),
			c.version, c.transport, c.status, c.ip_address, c.public_key_id, COALESCE(c.token_prefix, ''), COALESCE(c.credential_hash, ''),
			(SELECT COUNT(*) FROM tunnels t WHERE t.connector_id = c.id AND t.organization_id = c.organization_id) AS assigned_tunnels,
			c.last_seen_at, c.last_heartbeat_at, c.registered_at,
			c.credential_issued_at, c.credential_rotated_at, c.revoked_at, COALESCE(c.revoked_reason, ''),
			c.created_at, c.updated_at, c.cpu_percent, c.memory_mb, c.uptime_label
		FROM connectors c
		WHERE %s
		ORDER BY %s %s
		LIMIT $%d OFFSET $%d
	`, whereClause, orderCol, orderDir, argIdx, argIdx+1)

	rows, err := s.pool.Query(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]models.Connector, 0)
	for rows.Next() {
		c, scanErr := scanConnectorRow(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

func (s *PostgresStore) GetConnector(ctx context.Context, orgID, connectorID string) (*models.Connector, error) {
	const query = `
		SELECT
			c.id, c.organization_id, c.name, COALESCE(c.description, ''),
			COALESCE(c.os, 'Linux'), COALESCE(c.arch, 'amd64'), c.platform, COALESCE(c.hostname, ''),
			c.version, c.transport, c.status, c.ip_address, c.public_key_id, COALESCE(c.token_prefix, ''), COALESCE(c.credential_hash, ''),
			(SELECT COUNT(*) FROM tunnels t WHERE t.connector_id = c.id AND t.organization_id = c.organization_id) AS assigned_tunnels,
			c.last_seen_at, c.last_heartbeat_at, c.registered_at,
			c.credential_issued_at, c.credential_rotated_at, c.revoked_at, COALESCE(c.revoked_reason, ''),
			c.created_at, c.updated_at, c.cpu_percent, c.memory_mb, c.uptime_label
		FROM connectors c
		WHERE c.organization_id = $1 AND c.id = $2
		LIMIT 1
	`
	row := s.pool.QueryRow(ctx, query, orgID, connectorID)
	c, err := scanConnectorRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &c, nil
}

// Phase 6 Domain, DNS, Hostname & TLS PostgreSQL repository methods live in postgres_domain_repo.go.
// Phase 8 Analytics, Logs Explorer & Heartbeat History PostgreSQL repository methods live in postgres_monitoring_repo.go.


func (s *PostgresStore) CreateAuditEvent(ctx context.Context, event models.AuditEvent) error {
	var actorArg any
	if strings.TrimSpace(event.ActorID) != "" {
		actorArg = event.ActorID
	}
	metaBytes := []byte("{}")
	if event.Metadata != nil {
		if encoded, err := json.Marshal(event.Metadata); err == nil {
			metaBytes = encoded
		}
	}
	const query = `
		INSERT INTO audit_events (
			id, organization_id, actor_id, actor_email, actor_role,
			action, target, correlation_id, source_ip, metadata
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	_, err := s.pool.Exec(
		ctx,
		query,
		event.ID,
		event.OrganizationID,
		actorArg,
		event.ActorEmail,
		event.ActorRole,
		event.Action,
		event.Target,
		event.CorrelationID,
		event.SourceIP,
		metaBytes,
	)
	return err
}

// ============================================================================
// Phase 2 Customer Auth, Sessions & Token Implementations (PostgresStore)
// ============================================================================

func (s *PostgresStore) RegisterUserWithWorkspace(ctx context.Context, user models.UserRecord, org models.Organization, role string, verifyToken *models.OneTimeToken) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const insertUser = `
		INSERT INTO users (id, name, email, password_hash, status, mfa_enabled, email_verified_at, terms_accepted_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	if _, err := tx.Exec(
		ctx,
		insertUser,
		user.ID,
		user.Name,
		models.NormalizeEmail(user.Email),
		user.PasswordHash,
		user.Status,
		user.MFAEnabled,
		user.EmailVerifiedAt,
		user.TermsAcceptedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}

	const insertOrg = `
		INSERT INTO organizations (id, name, slug, description, avatar_url, plan, region, status, is_personal, owner_user_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	if _, err := tx.Exec(
		ctx,
		insertOrg,
		org.ID, org.Name, org.Slug, org.Description, org.AvatarURL,
		org.Plan, org.Region, org.Status, org.IsPersonal, user.ID,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}

	const insertMembership = `
		INSERT INTO memberships (id, user_id, organization_id, role, status, joined_at)
		VALUES ($1, $2, $3, $4, 'Active', NOW())
	`
	membershipID := "mem_" + user.ID + "_" + org.ID
	if len(membershipID) > 64 {
		membershipID = membershipID[:64]
	}
	if _, err := tx.Exec(ctx, insertMembership, membershipID, user.ID, org.ID, role); err != nil {
		return err
	}

	if verifyToken != nil {
		const insertVerify = `
			INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at)
			VALUES ($1, $2, $3, $4)
		`
		if _, err := tx.Exec(ctx, insertVerify, verifyToken.ID, verifyToken.UserID, verifyToken.TokenHash, verifyToken.ExpiresAt); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) FindUserByEmail(ctx context.Context, normalizedEmail string) (*models.UserRecord, error) {
	const query = `
		SELECT id, name, email, password_hash, status, mfa_enabled, email_verified_at, terms_accepted_at, last_active_at, created_at
		FROM users
		WHERE LOWER(email) = LOWER($1)
		LIMIT 1
	`
	var u models.UserRecord
	err := s.pool.QueryRow(ctx, query, models.NormalizeEmail(normalizedEmail)).Scan(
		&u.ID, &u.Name, &u.Email, &u.PasswordHash, &u.Status, &u.MFAEnabled,
		&u.EmailVerifiedAt, &u.TermsAcceptedAt, &u.LastActiveAt, &u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (s *PostgresStore) FindUserByID(ctx context.Context, userID string) (*models.UserRecord, error) {
	const query = `
		SELECT id, name, email, password_hash, status, mfa_enabled, email_verified_at, terms_accepted_at, last_active_at, created_at
		FROM users
		WHERE id = $1
		LIMIT 1
	`
	var u models.UserRecord
	err := s.pool.QueryRow(ctx, query, userID).Scan(
		&u.ID, &u.Name, &u.Email, &u.PasswordHash, &u.Status, &u.MFAEnabled,
		&u.EmailVerifiedAt, &u.TermsAcceptedAt, &u.LastActiveAt, &u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (s *PostgresStore) MarkUserEmailVerified(ctx context.Context, userID string, verifiedAt time.Time) error {
	const query = `UPDATE users SET email_verified_at = COALESCE(email_verified_at, $1), updated_at = NOW() WHERE id = $2`
	tag, err := s.pool.Exec(ctx, query, verifiedAt.UTC(), userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) UpdateUserPasswordHash(ctx context.Context, userID, passwordHash string) error {
	const query = `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`
	tag, err := s.pool.Exec(ctx, query, passwordHash, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) UpdateUserLastActive(ctx context.Context, userID string, at time.Time) error {
	const query = `UPDATE users SET last_active_at = $1, updated_at = NOW() WHERE id = $2`
	_, err := s.pool.Exec(ctx, query, at.UTC(), userID)
	return err
}

func (s *PostgresStore) ListMembershipsForUser(ctx context.Context, userID string) ([]models.MembershipSummary, error) {
	const query = `
		SELECT o.id, o.name, o.slug, m.role, o.plan
		FROM memberships m
		JOIN organizations o ON o.id = m.organization_id
		WHERE m.user_id = $1
		ORDER BY o.created_at ASC
	`
	rows, err := s.pool.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.MembershipSummary, 0)
	for rows.Next() {
		var ms models.MembershipSummary
		if err := rows.Scan(&ms.OrganizationID, &ms.OrganizationName, &ms.Slug, &ms.Role, &ms.Plan); err != nil {
			return nil, err
		}
		out = append(out, ms)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateRefreshSession(ctx context.Context, session models.RefreshSession) error {
	const query = `
		INSERT INTO refresh_sessions (id, user_id, family_id, token_hash, user_agent, ip_address, expires_at, last_used_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
	`
	_, err := s.pool.Exec(
		ctx,
		query,
		session.ID,
		session.UserID,
		session.FamilyID,
		session.TokenHash,
		session.UserAgent,
		session.IPAddress,
		session.ExpiresAt.UTC(),
	)
	if err != nil && isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

func (s *PostgresStore) FindRefreshSessionByHash(ctx context.Context, tokenHash string) (*models.RefreshSession, error) {
	const query = `
		SELECT id, user_id, family_id, token_hash, user_agent, ip_address, expires_at, last_used_at, rotated_at, revoked_at, created_at
		FROM refresh_sessions
		WHERE token_hash = $1
		LIMIT 1
	`
	var sess models.RefreshSession
	err := s.pool.QueryRow(ctx, query, tokenHash).Scan(
		&sess.ID, &sess.UserID, &sess.FamilyID, &sess.TokenHash, &sess.UserAgent,
		&sess.IPAddress, &sess.ExpiresAt, &sess.LastUsedAt, &sess.RotatedAt, &sess.RevokedAt, &sess.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sess, nil
}

func (s *PostgresStore) RotateRefreshSession(ctx context.Context, oldSessionID string, newSession models.RefreshSession, rotatedAt time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(
		ctx,
		`UPDATE refresh_sessions SET rotated_at = $1, last_used_at = $1 WHERE id = $2 AND rotated_at IS NULL AND revoked_at IS NULL`,
		rotatedAt.UTC(),
		oldSessionID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}

	const insertNew = `
		INSERT INTO refresh_sessions (id, user_id, family_id, token_hash, user_agent, ip_address, expires_at, last_used_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	if _, err := tx.Exec(
		ctx,
		insertNew,
		newSession.ID,
		newSession.UserID,
		newSession.FamilyID,
		newSession.TokenHash,
		newSession.UserAgent,
		newSession.IPAddress,
		newSession.ExpiresAt.UTC(),
		rotatedAt.UTC(),
	); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) RevokeRefreshSessionByHash(ctx context.Context, tokenHash string, revokedAt time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE refresh_sessions SET revoked_at = COALESCE(revoked_at, $1) WHERE token_hash = $2`, revokedAt.UTC(), tokenHash)
	return err
}

func (s *PostgresStore) RevokeRefreshFamily(ctx context.Context, familyID string, revokedAt time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE refresh_sessions SET revoked_at = COALESCE(revoked_at, $1) WHERE family_id = $2`, revokedAt.UTC(), familyID)
	return err
}

func (s *PostgresStore) RevokeAllUserRefreshSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE refresh_sessions SET revoked_at = COALESCE(revoked_at, $1) WHERE user_id = $2`, revokedAt.UTC(), userID)
	return err
}

func (s *PostgresStore) CreateEmailVerificationToken(ctx context.Context, token models.OneTimeToken) error {
	const query = `
		INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)
	`
	_, err := s.pool.Exec(ctx, query, token.ID, token.UserID, token.TokenHash, token.ExpiresAt.UTC())
	return err
}

func (s *PostgresStore) ConsumeEmailVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*models.OneTimeToken, error) {
	return s.consumeOneTimeToken(ctx, "email_verification_tokens", tokenHash, now)
}

func (s *PostgresStore) CreatePasswordResetToken(ctx context.Context, token models.OneTimeToken) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Invalidate prior unused reset tokens for the same user.
	if _, err := tx.Exec(ctx, `UPDATE password_reset_tokens SET used_at = NOW() WHERE user_id = $1 AND used_at IS NULL`, token.UserID); err != nil {
		return err
	}
	const insertSQL = `
		INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)
	`
	if _, err := tx.Exec(ctx, insertSQL, token.ID, token.UserID, token.TokenHash, token.ExpiresAt.UTC()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) ConsumePasswordResetToken(ctx context.Context, tokenHash string, now time.Time) (*models.OneTimeToken, error) {
	return s.consumeOneTimeToken(ctx, "password_reset_tokens", tokenHash, now)
}

func (s *PostgresStore) consumeOneTimeToken(ctx context.Context, table, tokenHash string, now time.Time) (*models.OneTimeToken, error) {
	if table != "email_verification_tokens" && table != "password_reset_tokens" {
		return nil, fmt.Errorf("invalid token table %q", table)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	selectSQL := fmt.Sprintf(`SELECT id, user_id, token_hash, expires_at, used_at, created_at FROM %s WHERE token_hash = $1 FOR UPDATE`, table)
	var tok models.OneTimeToken
	if err := tx.QueryRow(ctx, selectSQL, tokenHash).Scan(&tok.ID, &tok.UserID, &tok.TokenHash, &tok.ExpiresAt, &tok.UsedAt, &tok.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if tok.UsedAt != nil {
		return nil, ErrTokenUsed
	}
	if now.UTC().After(tok.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	ts := now.UTC()
	updateSQL := fmt.Sprintf(`UPDATE %s SET used_at = $1 WHERE id = $2`, table)
	if _, err := tx.Exec(ctx, updateSQL, ts, tok.ID); err != nil {
		return nil, err
	}
	tok.UsedAt = &ts
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &tok, nil
}
