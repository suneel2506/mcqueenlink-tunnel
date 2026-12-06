package repositories

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

type connectorRowScanner interface {
	Scan(dest ...any) error
}

func scanConnectorRow(row connectorRowScanner) (models.Connector, error) {
	var c models.Connector
	var lastSeen, lastHB, credIssued, credRotated, revokedAt *time.Time
	var registeredAt, createdAt, updatedAt time.Time
	if err := row.Scan(
		&c.ID,
		&c.OrganizationID,
		&c.Name,
		&c.Description,
		&c.OS,
		&c.Arch,
		&c.Platform,
		&c.Hostname,
		&c.Version,
		&c.Transport,
		&c.Status,
		&c.IPAddress,
		&c.PublicKeyID,
		&c.TokenPrefix,
		&c.CredentialHash,
		&c.AssignedTunnels,
		&lastSeen,
		&lastHB,
		&registeredAt,
		&credIssued,
		&credRotated,
		&revokedAt,
		&c.RevokedReason,
		&createdAt,
		&updatedAt,
		&c.CPUPercent,
		&c.MemoryMb,
		&c.Uptime,
	); err != nil {
		return models.Connector{}, err
	}
	c.LastSeen = formatNullableTime(lastSeen, "Not seen yet")
	c.LastSeenAt = formatOptionalISO(lastSeen)
	c.LastHeartbeatAt = formatOptionalISO(lastHB)
	c.RegisteredAt = registeredAt.UTC().Format(time.RFC3339)
	c.CredentialIssuedAt = formatOptionalISO(credIssued)
	c.CredentialRotatedAt = formatOptionalISO(credRotated)
	c.RevokedAt = formatOptionalISO(revokedAt)
	c.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	c.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	return c, nil
}

func (s *PostgresStore) CreateConnectorWithEnrollment(
	ctx context.Context,
	connector models.Connector,
	enrollment models.ConnectorEnrollmentRecord,
) (*models.Connector, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const insertConnector = `
		INSERT INTO connectors (
			id, organization_id, name, description, os, arch, platform, hostname,
			version, transport, status, ip_address, public_key_id, token_prefix,
			credential_hash, cpu_percent, memory_mb, uptime_label, registered_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8,
			$9, $10, $11, $12, $13, $14,
			'', 0, 0, $15, NOW()
		)
	`
	if _, err := tx.Exec(
		ctx,
		insertConnector,
		connector.ID,
		connector.OrganizationID,
		connector.Name,
		connector.Description,
		connector.OS,
		connector.Arch,
		connector.Platform,
		connector.Hostname,
		connector.Version,
		connector.Transport,
		connector.Status,
		connector.IPAddress,
		connector.PublicKeyID,
		connector.TokenPrefix,
		connector.Uptime,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}

	var creatorArg any
	if strings.TrimSpace(enrollment.CreatedByUserID) != "" {
		creatorArg = enrollment.CreatedByUserID
	}
	const insertEnrollment = `
		INSERT INTO connector_enrollments (
			id, organization_id, connector_id, token_prefix, token_hash,
			expires_at, created_by_user_id, created_by_email, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	if _, err := tx.Exec(
		ctx,
		insertEnrollment,
		enrollment.ID,
		enrollment.OrganizationID,
		enrollment.ConnectorID,
		enrollment.TokenPrefix,
		enrollment.TokenHash,
		enrollment.ExpiresAt.UTC(),
		creatorArg,
		enrollment.CreatedByEmail,
		enrollment.CreatedAt.UTC(),
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetConnector(ctx, connector.OrganizationID, connector.ID)
}

func (s *PostgresStore) UpdateConnector(
	ctx context.Context,
	orgID, connectorID string,
	req models.UpdateConnectorRequest,
) (*models.Connector, error) {
	existing, err := s.GetConnector(ctx, orgID, connectorID)
	if err != nil {
		return nil, err
	}
	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.Description != nil {
		existing.Description = *req.Description
	}

	const updateSQL = `
		UPDATE connectors
		SET name = $1, description = $2, updated_at = NOW()
		WHERE organization_id = $3 AND id = $4
	`
	tag, err := s.pool.Exec(ctx, updateSQL, existing.Name, existing.Description, orgID, connectorID)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetConnector(ctx, orgID, connectorID)
}

func (s *PostgresStore) RevokeConnector(
	ctx context.Context,
	orgID, connectorID, reason string,
	at time.Time,
) (*models.Connector, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ts := at.UTC()
	const revokeConnectorSQL = `
		UPDATE connectors
		SET
			status = 'Revoked',
			revoked_at = COALESCE(revoked_at, $1),
			revoked_reason = $2,
			credential_hash = '',
			uptime_label = 'Revoked',
			updated_at = $1
		WHERE organization_id = $3 AND id = $4
	`
	tag, err := tx.Exec(ctx, revokeConnectorSQL, ts, reason, orgID, connectorID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}

	const revokeEnrollmentsSQL = `
		UPDATE connector_enrollments
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE organization_id = $2 AND connector_id = $3
	`
	if _, err := tx.Exec(ctx, revokeEnrollmentsSQL, ts, orgID, connectorID); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetConnector(ctx, orgID, connectorID)
}

func (s *PostgresStore) RotateConnectorToken(
	ctx context.Context,
	orgID, connectorID, tokenPrefix, credentialHash string,
	at time.Time,
) (*models.Connector, error) {
	existing, err := s.GetConnector(ctx, orgID, connectorID)
	if err != nil {
		return nil, err
	}
	if existing.Status == "Revoked" || existing.RevokedAt != "" {
		return nil, ErrConnectorRevoked
	}

	ts := at.UTC()
	const rotateSQL = `
		UPDATE connectors
		SET
			token_prefix = $1,
			credential_hash = $2,
			credential_issued_at = COALESCE(credential_issued_at, $3),
			credential_rotated_at = $3,
			updated_at = $3
		WHERE organization_id = $4 AND id = $5 AND status <> 'Revoked'
	`
	tag, err := s.pool.Exec(ctx, rotateSQL, tokenPrefix, credentialHash, ts, orgID, connectorID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrConnectorRevoked
	}
	return s.GetConnector(ctx, orgID, connectorID)
}

func (s *PostgresStore) DeleteConnector(ctx context.Context, orgID, connectorID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Safely unbind any organization tunnels assigned to this connector
	const unbindTunnels = `
		UPDATE tunnels
		SET
			connector_id = NULL,
			observed_state = CASE WHEN desired_state = 'stopped' THEN 'Offline' ELSE 'Waiting for connector' END,
			updated_at = NOW()
		WHERE organization_id = $1 AND connector_id = $2
	`
	if _, err := tx.Exec(ctx, unbindTunnels, orgID, connectorID); err != nil {
		return err
	}

	const deleteConnector = `DELETE FROM connectors WHERE organization_id = $1 AND id = $2`
	tag, err := tx.Exec(ctx, deleteConnector, orgID, connectorID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) ConsumeEnrollmentAndIssueCredential(
	ctx context.Context,
	enrollmentTokenHash, claimedOrgID, claimedConnectorID, agentTokenPrefix, agentCredentialHash, version, hostname, publicKeyID, sourceIP string,
	now time.Time,
) (*models.Connector, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const selectEnrollment = `
		SELECT id, organization_id, connector_id, expires_at, used_at, revoked_at
		FROM connector_enrollments
		WHERE token_hash = $1
		FOR UPDATE
	`
	var enrID, orgID, connectorID string
	var expiresAt time.Time
	var usedAt, revokedAt *time.Time
	if err := tx.QueryRow(ctx, selectEnrollment, enrollmentTokenHash).Scan(
		&enrID, &orgID, &connectorID, &expiresAt, &usedAt, &revokedAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	if revokedAt != nil {
		return nil, ErrTokenRevoked
	}
	if usedAt != nil {
		return nil, ErrTokenUsed
	}
	if now.UTC().After(expiresAt) {
		return nil, ErrTokenExpired
	}
	if strings.TrimSpace(claimedOrgID) != "" && strings.TrimSpace(claimedOrgID) != orgID {
		return nil, ErrCrossOrgAccess
	}
	if strings.TrimSpace(claimedConnectorID) != "" && strings.TrimSpace(claimedConnectorID) != connectorID {
		return nil, ErrCrossOrgAccess
	}

	var currentStatus string
	var connRevokedAt *time.Time
	if err := tx.QueryRow(
		ctx,
		`SELECT status, revoked_at FROM connectors WHERE organization_id = $1 AND id = $2 FOR UPDATE`,
		orgID, connectorID,
	).Scan(&currentStatus, &connRevokedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if currentStatus == "Revoked" || connRevokedAt != nil {
		return nil, ErrConnectorRevoked
	}

	ts := now.UTC()
	if _, err := tx.Exec(ctx, `UPDATE connector_enrollments SET used_at = $1 WHERE id = $2`, ts, enrID); err != nil {
		return nil, err
	}

	const updateConnector = `
		UPDATE connectors
		SET
			token_prefix = $1,
			credential_hash = $2,
			credential_issued_at = $3,
			version = CASE WHEN $4 <> '' THEN $4 ELSE version END,
			hostname = CASE WHEN $5 <> '' THEN $5 ELSE hostname END,
			public_key_id = CASE WHEN $6 <> '' THEN $6 ELSE public_key_id END,
			ip_address = CASE WHEN $7 <> '' THEN $7 ELSE ip_address END,
			uptime_label = 'Enrolled (awaiting heartbeat)',
			updated_at = $3
		WHERE organization_id = $8 AND id = $9
	`
	if _, err := tx.Exec(
		ctx,
		updateConnector,
		agentTokenPrefix,
		agentCredentialHash,
		ts,
		strings.TrimSpace(version),
		strings.TrimSpace(hostname),
		strings.TrimSpace(publicKeyID),
		strings.TrimSpace(sourceIP),
		orgID,
		connectorID,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetConnector(ctx, orgID, connectorID)
}

func (s *PostgresStore) RecordAgentHeartbeat(
	ctx context.Context,
	agentCredentialHash, claimedOrgID, claimedConnectorID, version, hostname, osLabel, archLabel, platformLabel, sourceIP string,
	now time.Time,
) (*models.Connector, error) {
	if strings.TrimSpace(agentCredentialHash) == "" {
		return nil, ErrNotFound
	}

	var orgID, connectorID, status string
	var revokedAt *time.Time
	const findSQL = `
		SELECT organization_id, id, status, revoked_at
		FROM connectors
		WHERE credential_hash = $1 AND credential_hash <> ''
		LIMIT 1
	`
	if err := s.pool.QueryRow(ctx, findSQL, agentCredentialHash).Scan(&orgID, &connectorID, &status, &revokedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if status == "Revoked" || revokedAt != nil {
		return nil, ErrConnectorRevoked
	}
	if strings.TrimSpace(claimedOrgID) != "" && strings.TrimSpace(claimedOrgID) != orgID {
		return nil, ErrCrossOrgAccess
	}
	if strings.TrimSpace(claimedConnectorID) != "" && strings.TrimSpace(claimedConnectorID) != connectorID {
		return nil, ErrCrossOrgAccess
	}

	ts := now.UTC()
	const updateSQL = `
		UPDATE connectors
		SET
			status = 'Online',
			last_heartbeat_at = $1,
			last_seen_at = $1,
			version = CASE WHEN $2 <> '' THEN $2 ELSE version END,
			hostname = CASE WHEN $3 <> '' THEN $3 ELSE hostname END,
			os = CASE WHEN $4 <> '' THEN $4 ELSE os END,
			arch = CASE WHEN $5 <> '' THEN $5 ELSE arch END,
			platform = CASE WHEN $6 <> '' THEN $6 ELSE platform END,
			ip_address = CASE WHEN $7 <> '' THEN $7 ELSE ip_address END,
			uptime_label = 'Active heartbeat',
			updated_at = $1
		WHERE organization_id = $8 AND id = $9
	`
	if _, err := s.pool.Exec(
		ctx,
		updateSQL,
		ts,
		strings.TrimSpace(version),
		strings.TrimSpace(hostname),
		strings.TrimSpace(osLabel),
		strings.TrimSpace(archLabel),
		strings.TrimSpace(platformLabel),
		strings.TrimSpace(sourceIP),
		orgID,
		connectorID,
	); err != nil {
		return nil, err
	}

	_, _ = s.pool.Exec(
		ctx,
		`UPDATE tunnels SET last_heartbeat_at = $1, updated_at = $1 WHERE organization_id = $2 AND connector_id = $3`,
		ts, orgID, connectorID,
	)

	return s.GetConnector(ctx, orgID, connectorID)
}

func (s *PostgresStore) CreateConnectorEvent(ctx context.Context, event models.ConnectorEvent) error {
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
		INSERT INTO connector_events (
			id, organization_id, connector_id, actor_id, actor_email, actor_role,
			event_type, status, message, metadata, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := s.pool.Exec(
		ctx,
		insertSQL,
		event.ID,
		event.OrganizationID,
		event.ConnectorID,
		actorArg,
		event.ActorEmail,
		event.ActorRole,
		event.EventType,
		event.Status,
		event.Message,
		metaBytes,
		createdAt,
	)
	return err
}

func (s *PostgresStore) ListConnectorEvents(ctx context.Context, orgID, connectorID string, page, pageSize int) ([]models.ConnectorEvent, int, error) {
	var total int
	const countSQL = `SELECT COUNT(*) FROM connector_events WHERE organization_id = $1 AND connector_id = $2`
	if err := s.pool.QueryRow(ctx, countSQL, orgID, connectorID).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	const listSQL = `
		SELECT
			id, organization_id, connector_id, COALESCE(actor_id, ''), actor_email, actor_role,
			event_type, status, message, metadata, created_at
		FROM connector_events
		WHERE organization_id = $1 AND connector_id = $2
		ORDER BY created_at DESC
		LIMIT $3 OFFSET $4
	`
	rows, err := s.pool.Query(ctx, listSQL, orgID, connectorID, pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	events := make([]models.ConnectorEvent, 0)
	for rows.Next() {
		var e models.ConnectorEvent
		var metaBytes []byte
		var createdAt time.Time
		if err := rows.Scan(
			&e.ID, &e.OrganizationID, &e.ConnectorID, &e.ActorID, &e.ActorEmail, &e.ActorRole,
			&e.EventType, &e.Status, &e.Message, &metaBytes, &createdAt,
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
