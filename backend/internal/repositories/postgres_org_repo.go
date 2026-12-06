package repositories

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func (s *PostgresStore) GetOrganization(ctx context.Context, orgID string) (*models.Organization, error) {
	const query = `
		SELECT
			o.id, o.name, o.slug, COALESCE(o.description, ''), COALESCE(o.avatar_url, ''),
			o.plan, o.region, o.status, o.is_personal, COALESCE(o.owner_user_id, ''),
			o.created_at,
			(SELECT COUNT(*) FROM memberships mc WHERE mc.organization_id = o.id AND mc.status = 'Active') AS member_count
		FROM organizations o
		WHERE o.id = $1
		LIMIT 1
	`
	var o models.Organization
	var createdAt time.Time
	err := s.pool.QueryRow(ctx, query, orgID).Scan(
		&o.ID, &o.Name, &o.Slug, &o.Description, &o.AvatarURL,
		&o.Plan, &o.Region, &o.Status, &o.IsPersonal, &o.OwnerUserID,
		&createdAt, &o.MemberCount,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	o.CreatedAt = createdAt.UTC().Format("2006-01-02")
	return &o, nil
}

func (s *PostgresStore) CreateOrganization(ctx context.Context, org models.Organization, creatorUserID, role string) (*models.Organization, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const insertOrg = `
		INSERT INTO organizations (id, name, slug, description, avatar_url, plan, region, status, is_personal, owner_user_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	if _, err := tx.Exec(
		ctx, insertOrg,
		org.ID, org.Name, org.Slug, org.Description, org.AvatarURL,
		org.Plan, org.Region, org.Status, org.IsPersonal, creatorUserID,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}

	const insertMember = `
		INSERT INTO memberships (id, user_id, organization_id, role, status, joined_at)
		VALUES ($1, $2, $3, $4, 'Active', NOW())
	`
	memID := "mem_" + creatorUserID + "_" + org.ID
	if len(memID) > 64 {
		memID = memID[:64]
	}
	if _, err := tx.Exec(ctx, insertMember, memID, creatorUserID, org.ID, role); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	created, err := s.GetOrganization(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	created.CallerRole = role
	return created, nil
}

func (s *PostgresStore) UpdateOrganization(ctx context.Context, orgID string, req models.UpdateOrganizationRequest) (*models.Organization, error) {
	sets := make([]string, 0, 5)
	args := make([]any, 0, 6)
	idx := 1

	if req.Name != nil {
		sets = append(sets, fmt.Sprintf("name = $%d", idx))
		args = append(args, *req.Name)
		idx++
	}
	if req.Description != nil {
		sets = append(sets, fmt.Sprintf("description = $%d", idx))
		args = append(args, *req.Description)
		idx++
	}
	if req.AvatarURL != nil {
		sets = append(sets, fmt.Sprintf("avatar_url = $%d", idx))
		args = append(args, *req.AvatarURL)
		idx++
	}
	if req.Region != nil {
		sets = append(sets, fmt.Sprintf("region = $%d", idx))
		args = append(args, *req.Region)
		idx++
	}
	if len(sets) == 0 {
		return s.GetOrganization(ctx, orgID)
	}
	sets = append(sets, "updated_at = NOW()")
	args = append(args, orgID)

	query := fmt.Sprintf("UPDATE organizations SET %s WHERE id = $%d", strings.Join(sets, ", "), idx)
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetOrganization(ctx, orgID)
}

func (s *PostgresStore) DeleteOrganization(ctx context.Context, orgID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) TransferOrganizationOwnership(ctx context.Context, orgID, targetUserID string) (*models.Organization, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Verify target is an active member inside this organization with a row lock.
	var currentRole string
	err = tx.QueryRow(ctx, `
		SELECT role FROM memberships
		WHERE organization_id = $1 AND user_id = $2 AND status = 'Active'
		FOR UPDATE
	`, orgID, targetUserID).Scan(&currentRole)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	tag, err := tx.Exec(ctx, `UPDATE organizations SET owner_user_id = $1, updated_at = NOW() WHERE id = $2`, targetUserID, orgID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}

	if currentRole != "Super Admin" && currentRole != "Organization Admin" {
		if _, err := tx.Exec(ctx, `
			UPDATE memberships SET role = 'Organization Admin', updated_at = NOW()
			WHERE organization_id = $1 AND user_id = $2
		`, orgID, targetUserID); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetOrganization(ctx, orgID)
}

func (s *PostgresStore) GetOrganizationDetailCounts(ctx context.Context, orgID string) (int, int, int, int, error) {
	const query = `
		SELECT
			(SELECT COUNT(*) FROM tunnels WHERE organization_id = $1),
			(SELECT COUNT(*) FROM connectors WHERE organization_id = $1),
			(SELECT COUNT(*) FROM domains WHERE organization_id = $1),
			(SELECT COUNT(*) FROM organization_invitations WHERE organization_id = $1 AND status = 'Pending' AND expires_at > NOW())
	`
	var t, c, d, inv int
	if err := s.pool.QueryRow(ctx, query, orgID).Scan(&t, &c, &d, &inv); err != nil {
		return 0, 0, 0, 0, err
	}
	return t, c, d, inv, nil
}

func (s *PostgresStore) ListOrganizationMembers(ctx context.Context, orgID string) ([]models.OrganizationMember, error) {
	const query = `
		SELECT
			m.id, m.user_id, m.organization_id, u.name, u.email, m.role, m.status,
			(o.owner_user_id IS NOT NULL AND o.owner_user_id = m.user_id) AS is_owner,
			u.mfa_enabled, m.joined_at, u.last_active_at
		FROM memberships m
		JOIN users u ON u.id = m.user_id
		JOIN organizations o ON o.id = m.organization_id
		WHERE m.organization_id = $1
		ORDER BY is_owner DESC, m.joined_at ASC
	`
	rows, err := s.pool.Query(ctx, query, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	members := make([]models.OrganizationMember, 0)
	for rows.Next() {
		var mem models.OrganizationMember
		var joinedAt time.Time
		var lastActive *time.Time
		if err := rows.Scan(
			&mem.ID, &mem.UserID, &mem.OrganizationID, &mem.Name, &mem.Email,
			&mem.Role, &mem.Status, &mem.IsOwner, &mem.MFAEnabled, &joinedAt, &lastActive,
		); err != nil {
			return nil, err
		}
		mem.JoinedAt = joinedAt.UTC().Format("2006-01-02")
		mem.LastActive = formatNullableTime(lastActive, "Never")
		members = append(members, mem)
	}
	return members, rows.Err()
}

func (s *PostgresStore) GetOrganizationMember(ctx context.Context, orgID, userID string) (*models.OrganizationMember, error) {
	const query = `
		SELECT
			m.id, m.user_id, m.organization_id, u.name, u.email, m.role, m.status,
			(o.owner_user_id IS NOT NULL AND o.owner_user_id = m.user_id) AS is_owner,
			u.mfa_enabled, m.joined_at, u.last_active_at
		FROM memberships m
		JOIN users u ON u.id = m.user_id
		JOIN organizations o ON o.id = m.organization_id
		WHERE m.organization_id = $1 AND m.user_id = $2
		LIMIT 1
	`
	var mem models.OrganizationMember
	var joinedAt time.Time
	var lastActive *time.Time
	err := s.pool.QueryRow(ctx, query, orgID, userID).Scan(
		&mem.ID, &mem.UserID, &mem.OrganizationID, &mem.Name, &mem.Email,
		&mem.Role, &mem.Status, &mem.IsOwner, &mem.MFAEnabled, &joinedAt, &lastActive,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	mem.JoinedAt = joinedAt.UTC().Format("2006-01-02")
	mem.LastActive = formatNullableTime(lastActive, "Never")
	return &mem, nil
}

func (s *PostgresStore) CountOrganizationAdmins(ctx context.Context, orgID string) (int, error) {
	const query = `
		SELECT COUNT(*)
		FROM memberships
		WHERE organization_id = $1 AND status = 'Active' AND role IN ('Organization Admin', 'Super Admin')
	`
	var count int
	if err := s.pool.QueryRow(ctx, query, orgID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *PostgresStore) UpdateOrganizationMemberRole(ctx context.Context, orgID, userID, role string) (*models.OrganizationMember, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE memberships SET role = $1, updated_at = NOW()
		WHERE organization_id = $2 AND user_id = $3
	`, role, orgID, userID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetOrganizationMember(ctx, orgID, userID)
}

func (s *PostgresStore) RemoveOrganizationMember(ctx context.Context, orgID, userID string) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM memberships
		WHERE organization_id = $1 AND user_id = $2
	`, orgID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListOrganizationInvitations(ctx context.Context, orgID string) ([]models.InvitationRecord, error) {
	const query = `
		SELECT
			i.id, i.organization_id, o.name, i.email, i.role, i.status, i.token_hash,
			COALESCE(i.invited_by_user_id, ''), i.invited_by_email,
			i.expires_at, COALESCE(i.accepted_by_user_id, ''), i.responded_at, i.revoked_at,
			i.created_at, i.updated_at
		FROM organization_invitations i
		JOIN organizations o ON o.id = i.organization_id
		WHERE i.organization_id = $1
		ORDER BY i.created_at DESC
	`
	rows, err := s.pool.Query(ctx, query, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	out := make([]models.InvitationRecord, 0)
	for rows.Next() {
		var rec models.InvitationRecord
		if err := rows.Scan(
			&rec.ID, &rec.OrganizationID, &rec.OrganizationName, &rec.Email, &rec.Role, &rec.Status, &rec.TokenHash,
			&rec.InvitedByUserID, &rec.InvitedByEmail,
			&rec.ExpiresAt, &rec.AcceptedByUserID, &rec.RespondedAt, &rec.RevokedAt,
			&rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if rec.Status == "Pending" && now.After(rec.ExpiresAt) {
			rec.Status = "Expired"
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListPendingInvitationsForEmail(ctx context.Context, normalizedEmail string) ([]models.InvitationRecord, error) {
	const query = `
		SELECT
			i.id, i.organization_id, o.name, i.email, i.role, i.status, i.token_hash,
			COALESCE(i.invited_by_user_id, ''), i.invited_by_email,
			i.expires_at, COALESCE(i.accepted_by_user_id, ''), i.responded_at, i.revoked_at,
			i.created_at, i.updated_at
		FROM organization_invitations i
		JOIN organizations o ON o.id = i.organization_id
		WHERE LOWER(i.email) = LOWER($1) AND i.status = 'Pending' AND i.expires_at > NOW()
		ORDER BY i.created_at DESC
	`
	rows, err := s.pool.Query(ctx, query, models.NormalizeEmail(normalizedEmail))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.InvitationRecord, 0)
	for rows.Next() {
		var rec models.InvitationRecord
		if err := rows.Scan(
			&rec.ID, &rec.OrganizationID, &rec.OrganizationName, &rec.Email, &rec.Role, &rec.Status, &rec.TokenHash,
			&rec.InvitedByUserID, &rec.InvitedByEmail,
			&rec.ExpiresAt, &rec.AcceptedByUserID, &rec.RespondedAt, &rec.RevokedAt,
			&rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetOrganizationInvitation(ctx context.Context, orgID, invitationID string) (*models.InvitationRecord, error) {
	const query = `
		SELECT
			i.id, i.organization_id, o.name, i.email, i.role, i.status, i.token_hash,
			COALESCE(i.invited_by_user_id, ''), i.invited_by_email,
			i.expires_at, COALESCE(i.accepted_by_user_id, ''), i.responded_at, i.revoked_at,
			i.created_at, i.updated_at
		FROM organization_invitations i
		JOIN organizations o ON o.id = i.organization_id
		WHERE i.organization_id = $1 AND i.id = $2
		LIMIT 1
	`
	var rec models.InvitationRecord
	err := s.pool.QueryRow(ctx, query, orgID, invitationID).Scan(
		&rec.ID, &rec.OrganizationID, &rec.OrganizationName, &rec.Email, &rec.Role, &rec.Status, &rec.TokenHash,
		&rec.InvitedByUserID, &rec.InvitedByEmail,
		&rec.ExpiresAt, &rec.AcceptedByUserID, &rec.RespondedAt, &rec.RevokedAt,
		&rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *PostgresStore) CreateOrganizationInvitation(ctx context.Context, inv models.InvitationRecord) (*models.InvitationRecord, error) {
	// Mark any expired pending invitations for this email as Expired first so a clean re-invite works.
	_, _ = s.pool.Exec(ctx, `
		UPDATE organization_invitations
		SET status = 'Expired', updated_at = NOW()
		WHERE organization_id = $1 AND LOWER(email) = LOWER($2) AND status = 'Pending' AND expires_at <= NOW()
	`, inv.OrganizationID, inv.Email)

	const query = `
		INSERT INTO organization_invitations (
			id, organization_id, email, role, status, token_hash,
			invited_by_user_id, invited_by_email, expires_at
		) VALUES ($1, $2, $3, $4, 'Pending', $5, NULLIF($6, ''), $7, $8)
	`
	if _, err := s.pool.Exec(
		ctx, query,
		inv.ID, inv.OrganizationID, models.NormalizeEmail(inv.Email), inv.Role,
		inv.TokenHash, inv.InvitedByUserID, inv.InvitedByEmail, inv.ExpiresAt.UTC(),
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return s.GetOrganizationInvitation(ctx, inv.OrganizationID, inv.ID)
}

func (s *PostgresStore) ResendOrganizationInvitation(ctx context.Context, orgID, invitationID, newTokenHash string, newExpiresAt, now time.Time) (*models.InvitationRecord, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE organization_invitations
		SET token_hash = $1, status = 'Pending', expires_at = $2, updated_at = $3
		WHERE organization_id = $4 AND id = $5 AND status IN ('Pending', 'Expired')
	`, newTokenHash, newExpiresAt.UTC(), now.UTC(), orgID, invitationID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, gErr := s.GetOrganizationInvitation(ctx, orgID, invitationID); gErr != nil {
			return nil, ErrNotFound
		}
		return nil, ErrInvitationNotPending
	}
	return s.GetOrganizationInvitation(ctx, orgID, invitationID)
}

func (s *PostgresStore) RevokeOrganizationInvitation(ctx context.Context, orgID, invitationID string, now time.Time) (*models.InvitationRecord, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE organization_invitations
		SET status = 'Revoked', revoked_at = $1, updated_at = $1
		WHERE organization_id = $2 AND id = $3 AND status = 'Pending'
	`, now.UTC(), orgID, invitationID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, gErr := s.GetOrganizationInvitation(ctx, orgID, invitationID); gErr != nil {
			return nil, ErrNotFound
		}
		return nil, ErrInvitationNotPending
	}
	return s.GetOrganizationInvitation(ctx, orgID, invitationID)
}

func (s *PostgresStore) ConsumeInvitationForAccept(ctx context.Context, tokenHash, userID, normalizedEmail string, now time.Time) (*models.InvitationRecord, *models.Organization, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const selectSQL = `
		SELECT
			i.id, i.organization_id, o.name, i.email, i.role, i.status, i.token_hash,
			COALESCE(i.invited_by_user_id, ''), i.invited_by_email,
			i.expires_at, COALESCE(i.accepted_by_user_id, ''), i.responded_at, i.revoked_at,
			i.created_at, i.updated_at
		FROM organization_invitations i
		JOIN organizations o ON o.id = i.organization_id
		WHERE i.token_hash = $1
		FOR UPDATE OF i
	`
	var rec models.InvitationRecord
	err = tx.QueryRow(ctx, selectSQL, tokenHash).Scan(
		&rec.ID, &rec.OrganizationID, &rec.OrganizationName, &rec.Email, &rec.Role, &rec.Status, &rec.TokenHash,
		&rec.InvitedByUserID, &rec.InvitedByEmail,
		&rec.ExpiresAt, &rec.AcceptedByUserID, &rec.RespondedAt, &rec.RevokedAt,
		&rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	if rec.Status != "Pending" {
		return nil, nil, ErrInvitationNotPending
	}
	if now.UTC().After(rec.ExpiresAt) {
		_, _ = tx.Exec(ctx, `UPDATE organization_invitations SET status = 'Expired', updated_at = $1 WHERE id = $2`, now.UTC(), rec.ID)
		_ = tx.Commit(ctx)
		return nil, nil, ErrTokenExpired
	}
	if models.NormalizeEmail(rec.Email) != models.NormalizeEmail(normalizedEmail) {
		return nil, nil, ErrInvitationEmailMismatch
	}

	ts := now.UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE organization_invitations
		SET status = 'Accepted', accepted_by_user_id = $1, responded_at = $2, updated_at = $2
		WHERE id = $3
	`, userID, ts, rec.ID); err != nil {
		return nil, nil, err
	}

	memID := "mem_" + userID + "_" + rec.OrganizationID
	if len(memID) > 64 {
		memID = memID[:64]
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO memberships (id, user_id, organization_id, role, status, joined_at)
		VALUES ($1, $2, $3, $4, 'Active', $5)
		ON CONFLICT (user_id, organization_id) DO UPDATE
		SET status = 'Active', updated_at = NOW()
	`, memID, userID, rec.OrganizationID, rec.Role, ts); err != nil {
		return nil, nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}

	rec.Status = "Accepted"
	rec.AcceptedByUserID = userID
	rec.RespondedAt = &ts
	rec.UpdatedAt = ts

	org, err := s.GetOrganization(ctx, rec.OrganizationID)
	if err != nil {
		return &rec, nil, err
	}
	org.CallerRole = rec.Role
	return &rec, org, nil
}

func (s *PostgresStore) ConsumeInvitationForReject(ctx context.Context, tokenHash, normalizedEmail string, now time.Time) (*models.InvitationRecord, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const selectSQL = `
		SELECT
			i.id, i.organization_id, o.name, i.email, i.role, i.status, i.token_hash,
			COALESCE(i.invited_by_user_id, ''), i.invited_by_email,
			i.expires_at, COALESCE(i.accepted_by_user_id, ''), i.responded_at, i.revoked_at,
			i.created_at, i.updated_at
		FROM organization_invitations i
		JOIN organizations o ON o.id = i.organization_id
		WHERE i.token_hash = $1
		FOR UPDATE OF i
	`
	var rec models.InvitationRecord
	err = tx.QueryRow(ctx, selectSQL, tokenHash).Scan(
		&rec.ID, &rec.OrganizationID, &rec.OrganizationName, &rec.Email, &rec.Role, &rec.Status, &rec.TokenHash,
		&rec.InvitedByUserID, &rec.InvitedByEmail,
		&rec.ExpiresAt, &rec.AcceptedByUserID, &rec.RespondedAt, &rec.RevokedAt,
		&rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if rec.Status != "Pending" {
		return nil, ErrInvitationNotPending
	}
	if now.UTC().After(rec.ExpiresAt) {
		_, _ = tx.Exec(ctx, `UPDATE organization_invitations SET status = 'Expired', updated_at = $1 WHERE id = $2`, now.UTC(), rec.ID)
		_ = tx.Commit(ctx)
		return nil, ErrTokenExpired
	}
	if models.NormalizeEmail(rec.Email) != models.NormalizeEmail(normalizedEmail) {
		return nil, ErrInvitationEmailMismatch
	}

	ts := now.UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE organization_invitations
		SET status = 'Rejected', responded_at = $1, updated_at = $1
		WHERE id = $2
	`, ts, rec.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	rec.Status = "Rejected"
	rec.RespondedAt = &ts
	rec.UpdatedAt = ts
	return &rec, nil
}

func (s *PostgresStore) ListRecentAuditEvents(ctx context.Context, orgID string, limit int) ([]models.AuditEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	const query = `
		SELECT id, organization_id, COALESCE(actor_id, ''), actor_email, actor_role, action, target, correlation_id, source_ip, metadata, created_at
		FROM audit_events
		WHERE organization_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`
	rows, err := s.pool.Query(ctx, query, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.AuditEvent, 0)
	for rows.Next() {
		var ev models.AuditEvent
		var rawMeta []byte
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.ActorID, &ev.ActorEmail, &ev.ActorRole,
			&ev.Action, &ev.Target, &ev.CorrelationID, &ev.SourceIP, &rawMeta, &ev.CreatedAt,
		); err != nil {
			return nil, err
		}
		if len(rawMeta) > 0 {
			_ = json.Unmarshal(rawMeta, &ev.Metadata)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
