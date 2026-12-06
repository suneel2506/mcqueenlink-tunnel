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

func (s *PostgresStore) TouchAPITokenLastUsed(ctx context.Context, tokenID string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = $1 WHERE id = $2`, at.UTC(), tokenID)
	return err
}

func (s *PostgresStore) ListAPITokens(ctx context.Context, orgID string, now time.Time) ([]models.APITokenSummary, error) {
	const query = `
		SELECT
			t.id, t.organization_id, t.user_id, t.name, t.token_prefix,
			t.scopes, COALESCE(t.created_by_email, u.email),
			t.expires_at, t.last_used_at, t.revoked_at, t.created_at
		FROM api_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.organization_id = $1
		ORDER BY t.created_at DESC
	`
	rows, err := s.pool.Query(ctx, query, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.APITokenSummary, 0)
	for rows.Next() {
		var rec models.APITokenRecord
		if err := rows.Scan(
			&rec.ID, &rec.OrganizationID, &rec.UserID, &rec.Name, &rec.TokenPrefix,
			&rec.Scopes, &rec.CreatedByEmail, &rec.ExpiresAt, &rec.LastUsedAt, &rec.RevokedAt, &rec.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, buildAPITokenSummary(rec, now))
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateAPIToken(ctx context.Context, rec models.APITokenRecord) (*models.APITokenSummary, error) {
	const query = `
		INSERT INTO api_tokens (
			id, user_id, organization_id, name, token_prefix, token_hash,
			scopes, created_by_email, expires_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	if _, err := s.pool.Exec(
		ctx, query,
		rec.ID, rec.UserID, rec.OrganizationID, rec.Name, rec.TokenPrefix, rec.TokenHash,
		rec.Scopes, rec.CreatedByEmail, rec.ExpiresAt.UTC(), createdAt,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	rec.CreatedAt = createdAt
	summary := buildAPITokenSummary(rec, createdAt)
	return &summary, nil
}

func (s *PostgresStore) RevokeAPIToken(ctx context.Context, orgID, tokenID string, revokedAt time.Time) (*models.APITokenSummary, error) {
	const query = `
		UPDATE api_tokens
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE organization_id = $2 AND id = $3
		RETURNING id, organization_id, user_id, name, token_prefix, scopes, COALESCE(created_by_email, ''), expires_at, last_used_at, revoked_at, created_at
	`
	var rec models.APITokenRecord
	err := s.pool.QueryRow(ctx, query, revokedAt.UTC(), orgID, tokenID).Scan(
		&rec.ID, &rec.OrganizationID, &rec.UserID, &rec.Name, &rec.TokenPrefix,
		&rec.Scopes, &rec.CreatedByEmail, &rec.ExpiresAt, &rec.LastUsedAt, &rec.RevokedAt, &rec.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	summary := buildAPITokenSummary(rec, revokedAt)
	return &summary, nil
}

func (s *PostgresStore) IsRefreshSessionActive(ctx context.Context, sessionID, familyID string, now time.Time) (bool, error) {
	var exists bool
	var err error
	if familyID != "" {
		err = s.pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM refresh_sessions
				WHERE family_id = $1 AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > $2
			)
		`, familyID, now.UTC()).Scan(&exists)
	} else {
		err = s.pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM refresh_sessions
				WHERE id = $1 AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > $2
			)
		`, sessionID, now.UTC()).Scan(&exists)
	}
	return exists, err
}

func (s *PostgresStore) ListActiveRefreshSessions(ctx context.Context, userID, currentSessionID, currentFamilyID string, now time.Time) ([]models.ActiveSessionInfo, error) {
	const query = `
		SELECT id, family_id, ip_address, user_agent, expires_at, last_used_at, created_at
		FROM refresh_sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > $2
		ORDER BY created_at DESC
	`
	rows, err := s.pool.Query(ctx, query, userID, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.ActiveSessionInfo, 0)
	for rows.Next() {
		var id, fam, ipAddr, ua string
		var expiresAt, createdAt time.Time
		var lastUsedAt *time.Time
		if err := rows.Scan(&id, &fam, &ipAddr, &ua, &expiresAt, &lastUsedAt, &createdAt); err != nil {
			return nil, err
		}
		isCurrent := (currentSessionID != "" && id == currentSessionID) || (currentFamilyID != "" && fam == currentFamilyID)
		lastUsed := formatOptionalISO(lastUsedAt)
		if lastUsed == "" {
			lastUsed = createdAt.UTC().Format(time.RFC3339)
		}
		out = append(out, models.ActiveSessionInfo{
			ID:         id,
			FamilyID:   fam,
			IPAddress:  ipAddr,
			UserAgent:  ua,
			IsCurrent:  isCurrent,
			Status:     "Active",
			CreatedAt:  createdAt.UTC().Format(time.RFC3339),
			LastUsedAt: lastUsed,
			ExpiresAt:  expiresAt.UTC().Format(time.RFC3339),
		})
	}
	return out, rows.Err()
}

func (s *PostgresStore) RevokeRefreshSessionByID(ctx context.Context, userID, sessionID string, revokedAt time.Time) (string, error) {
	var fam string
	err := s.pool.QueryRow(ctx, `
		SELECT family_id FROM refresh_sessions WHERE user_id = $1 AND id = $2 LIMIT 1
	`, userID, sessionID).Scan(&fam)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE refresh_sessions
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE user_id = $2 AND (id = $3 OR family_id = $4)
	`, revokedAt.UTC(), userID, sessionID, fam); err != nil {
		return "", err
	}
	return fam, nil
}

func (s *PostgresStore) RevokeOtherRefreshSessions(ctx context.Context, userID, currentSessionID, currentFamilyID string, revokedAt time.Time) (int, error) {
	var query string
	var args []any
	if currentFamilyID != "" {
		query = `
			UPDATE refresh_sessions
			SET revoked_at = COALESCE(revoked_at, $1)
			WHERE user_id = $2 AND family_id <> $3 AND revoked_at IS NULL
		`
		args = []any{revokedAt.UTC(), userID, currentFamilyID}
	} else {
		query = `
			UPDATE refresh_sessions
			SET revoked_at = COALESCE(revoked_at, $1)
			WHERE user_id = $2 AND id <> $3 AND revoked_at IS NULL
		`
		args = []any{revokedAt.UTC(), userID, currentSessionID}
	}
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (s *PostgresStore) ListAccessPolicies(ctx context.Context, orgID string) ([]models.AccessPolicy, error) {
	const query = `
		SELECT
			p.id, p.organization_id, COALESCE(p.tunnel_id, ''), COALESCE(t.name, ''),
			p.name, p.description, p.target_hostname, p.auth_mode, p.action,
			p.allowed_identities, p.require_org_membership, p.ip_allow_cidrs, p.ip_deny_cidrs,
			p.priority, p.enabled, COALESCE(p.created_by_user_id, ''), p.created_by_email,
			p.created_at, p.updated_at
		FROM access_policies p
		LEFT JOIN tunnels t ON t.id = p.tunnel_id AND t.organization_id = p.organization_id
		WHERE p.organization_id = $1
		ORDER BY p.priority ASC, LOWER(p.name) ASC
	`
	rows, err := s.pool.Query(ctx, query, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.AccessPolicy, 0)
	for rows.Next() {
		var p models.AccessPolicy
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&p.ID, &p.OrganizationID, &p.TunnelID, &p.TunnelName,
			&p.Name, &p.Description, &p.TargetHostname, &p.AuthMode, &p.Action,
			&p.AllowedIdentities, &p.RequireOrgMembership, &p.IPAllowCIDRs, &p.IPDenyCIDRs,
			&p.Priority, &p.Enabled, &p.CreatedByUserID, &p.CreatedByEmail,
			&createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		p.EnforcementStatus = enforcementStatusForPolicy(p.AuthMode)
		p.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		p.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetAccessPolicy(ctx context.Context, orgID, policyID string) (*models.AccessPolicy, error) {
	const query = `
		SELECT
			p.id, p.organization_id, COALESCE(p.tunnel_id, ''), COALESCE(t.name, ''),
			p.name, p.description, p.target_hostname, p.auth_mode, p.action,
			p.allowed_identities, p.require_org_membership, p.ip_allow_cidrs, p.ip_deny_cidrs,
			p.priority, p.enabled, COALESCE(p.created_by_user_id, ''), p.created_by_email,
			p.created_at, p.updated_at
		FROM access_policies p
		LEFT JOIN tunnels t ON t.id = p.tunnel_id AND t.organization_id = p.organization_id
		WHERE p.organization_id = $1 AND p.id = $2
		LIMIT 1
	`
	var p models.AccessPolicy
	var createdAt, updatedAt time.Time
	err := s.pool.QueryRow(ctx, query, orgID, policyID).Scan(
		&p.ID, &p.OrganizationID, &p.TunnelID, &p.TunnelName,
		&p.Name, &p.Description, &p.TargetHostname, &p.AuthMode, &p.Action,
		&p.AllowedIdentities, &p.RequireOrgMembership, &p.IPAllowCIDRs, &p.IPDenyCIDRs,
		&p.Priority, &p.Enabled, &p.CreatedByUserID, &p.CreatedByEmail,
		&createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.EnforcementStatus = enforcementStatusForPolicy(p.AuthMode)
	p.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	p.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	return &p, nil
}

func (s *PostgresStore) CreateAccessPolicy(ctx context.Context, policy models.AccessPolicy) (*models.AccessPolicy, error) {
	const query = `
		INSERT INTO access_policies (
			id, organization_id, tunnel_id, name, description, target_hostname,
			auth_mode, action, allowed_identities, require_org_membership,
			ip_allow_cidrs, ip_deny_cidrs, priority, enabled, created_by_user_id, created_by_email
		) VALUES (
			$1, $2, NULLIF($3, ''), $4, $5, $6,
			$7, $8, $9, $10,
			$11, $12, $13, $14, NULLIF($15, ''), $16
		)
	`
	if _, err := s.pool.Exec(
		ctx, query,
		policy.ID, policy.OrganizationID, policy.TunnelID, policy.Name, policy.Description, policy.TargetHostname,
		policy.AuthMode, policy.Action, policy.AllowedIdentities, policy.RequireOrgMembership,
		policy.IPAllowCIDRs, policy.IPDenyCIDRs, policy.Priority, policy.Enabled,
		policy.CreatedByUserID, policy.CreatedByEmail,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return s.GetAccessPolicy(ctx, policy.OrganizationID, policy.ID)
}

func (s *PostgresStore) UpdateAccessPolicy(ctx context.Context, orgID, policyID string, req models.UpdateAccessPolicyRequest, _ string) (*models.AccessPolicy, error) {
	sets := make([]string, 0, 12)
	args := make([]any, 0, 14)
	idx := 1

	if req.TunnelID != nil {
		sets = append(sets, fmt.Sprintf("tunnel_id = NULLIF($%d, '')", idx))
		args = append(args, *req.TunnelID)
		idx++
	}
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
	if req.TargetHostname != nil {
		sets = append(sets, fmt.Sprintf("target_hostname = $%d", idx))
		args = append(args, *req.TargetHostname)
		idx++
	}
	if req.AuthMode != nil {
		sets = append(sets, fmt.Sprintf("auth_mode = $%d", idx))
		args = append(args, *req.AuthMode)
		idx++
	}
	if req.Action != nil {
		sets = append(sets, fmt.Sprintf("action = $%d", idx))
		args = append(args, *req.Action)
		idx++
	}
	if req.AllowedIdentities != nil {
		sets = append(sets, fmt.Sprintf("allowed_identities = $%d", idx))
		args = append(args, *req.AllowedIdentities)
		idx++
	}
	if req.RequireOrgMembership != nil {
		sets = append(sets, fmt.Sprintf("require_org_membership = $%d", idx))
		args = append(args, *req.RequireOrgMembership)
		idx++
	}
	if req.IPAllowCIDRs != nil {
		sets = append(sets, fmt.Sprintf("ip_allow_cidrs = $%d", idx))
		args = append(args, *req.IPAllowCIDRs)
		idx++
	}
	if req.IPDenyCIDRs != nil {
		sets = append(sets, fmt.Sprintf("ip_deny_cidrs = $%d", idx))
		args = append(args, *req.IPDenyCIDRs)
		idx++
	}
	if req.Priority != nil {
		sets = append(sets, fmt.Sprintf("priority = $%d", idx))
		args = append(args, *req.Priority)
		idx++
	}
	if req.Enabled != nil {
		sets = append(sets, fmt.Sprintf("enabled = $%d", idx))
		args = append(args, *req.Enabled)
		idx++
	}

	if len(sets) == 0 {
		return s.GetAccessPolicy(ctx, orgID, policyID)
	}
	sets = append(sets, "updated_at = NOW()")
	args = append(args, orgID, policyID)

	query := fmt.Sprintf(
		"UPDATE access_policies SET %s WHERE organization_id = $%d AND id = $%d",
		strings.Join(sets, ", "), idx, idx+1,
	)
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetAccessPolicy(ctx, orgID, policyID)
}

func (s *PostgresStore) DeleteAccessPolicy(ctx context.Context, orgID, policyID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM access_policies WHERE organization_id = $1 AND id = $2`, orgID, policyID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) CreateAccessPolicyEvent(ctx context.Context, event models.AccessPolicyEvent) error {
	metaBytes := []byte("{}")
	if event.Metadata != nil {
		if encoded, err := json.Marshal(event.Metadata); err == nil {
			metaBytes = encoded
		}
	}
	const query = `
		INSERT INTO access_policy_events (
			id, organization_id, policy_id, actor_id, actor_email, event_type, message, metadata
		) VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8)
	`
	_, err := s.pool.Exec(
		ctx, query,
		event.ID, event.OrganizationID, event.PolicyID, event.ActorID,
		event.ActorEmail, event.EventType, event.Message, metaBytes,
	)
	return err
}

func (s *PostgresStore) ListAccessPolicyEvents(ctx context.Context, orgID, policyID string, limit int) ([]models.AccessPolicyEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	const query = `
		SELECT id, organization_id, policy_id, COALESCE(actor_id, ''), actor_email, event_type, message, metadata, created_at
		FROM access_policy_events
		WHERE organization_id = $1 AND policy_id = $2
		ORDER BY created_at DESC
		LIMIT $3
	`
	rows, err := s.pool.Query(ctx, query, orgID, policyID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.AccessPolicyEvent, 0)
	for rows.Next() {
		var ev models.AccessPolicyEvent
		var rawMeta []byte
		var createdAt time.Time
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.PolicyID, &ev.ActorID, &ev.ActorEmail,
			&ev.EventType, &ev.Message, &rawMeta, &createdAt,
		); err != nil {
			return nil, err
		}
		if len(rawMeta) > 0 {
			_ = json.Unmarshal(rawMeta, &ev.Metadata)
		}
		ev.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListIPRules(ctx context.Context, orgID string) ([]models.IPRule, error) {
	const query = `
		SELECT id, organization_id, cidr, ip_version, mode, description, sort_order, enabled, created_at, updated_at
		FROM ip_rules
		WHERE organization_id = $1
		ORDER BY sort_order ASC, cidr ASC
	`
	rows, err := s.pool.Query(ctx, query, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.IPRule, 0)
	for rows.Next() {
		var r models.IPRule
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&r.ID, &r.OrganizationID, &r.CIDR, &r.IPVersion, &r.Mode,
			&r.Description, &r.SortOrder, &r.Enabled, &createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		r.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		r.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetIPRule(ctx context.Context, orgID, ruleID string) (*models.IPRule, error) {
	const query = `
		SELECT id, organization_id, cidr, ip_version, mode, description, sort_order, enabled, created_at, updated_at
		FROM ip_rules
		WHERE organization_id = $1 AND id = $2
		LIMIT 1
	`
	var r models.IPRule
	var createdAt, updatedAt time.Time
	err := s.pool.QueryRow(ctx, query, orgID, ruleID).Scan(
		&r.ID, &r.OrganizationID, &r.CIDR, &r.IPVersion, &r.Mode,
		&r.Description, &r.SortOrder, &r.Enabled, &createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	r.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	return &r, nil
}

func (s *PostgresStore) CreateIPRule(ctx context.Context, rule models.IPRule) (*models.IPRule, error) {
	const query = `
		INSERT INTO ip_rules (id, organization_id, cidr, ip_version, mode, description, sort_order, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	if _, err := s.pool.Exec(
		ctx, query,
		rule.ID, rule.OrganizationID, rule.CIDR, rule.IPVersion, rule.Mode,
		rule.Description, rule.SortOrder, rule.Enabled,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return s.GetIPRule(ctx, rule.OrganizationID, rule.ID)
}

func (s *PostgresStore) UpdateIPRule(ctx context.Context, orgID, ruleID string, req models.UpdateIPRuleRequest, normCIDR *string, ipVersion *int) (*models.IPRule, error) {
	sets := make([]string, 0, 6)
	args := make([]any, 0, 8)
	idx := 1

	if normCIDR != nil {
		sets = append(sets, fmt.Sprintf("cidr = $%d", idx))
		args = append(args, *normCIDR)
		idx++
	}
	if ipVersion != nil {
		sets = append(sets, fmt.Sprintf("ip_version = $%d", idx))
		args = append(args, *ipVersion)
		idx++
	}
	if req.Mode != nil {
		sets = append(sets, fmt.Sprintf("mode = $%d", idx))
		args = append(args, *req.Mode)
		idx++
	}
	if req.Description != nil {
		sets = append(sets, fmt.Sprintf("description = $%d", idx))
		args = append(args, *req.Description)
		idx++
	}
	if req.SortOrder != nil {
		sets = append(sets, fmt.Sprintf("sort_order = $%d", idx))
		args = append(args, *req.SortOrder)
		idx++
	}
	if req.Enabled != nil {
		sets = append(sets, fmt.Sprintf("enabled = $%d", idx))
		args = append(args, *req.Enabled)
		idx++
	}
	if len(sets) == 0 {
		return s.GetIPRule(ctx, orgID, ruleID)
	}
	sets = append(sets, "updated_at = NOW()")
	args = append(args, orgID, ruleID)

	query := fmt.Sprintf("UPDATE ip_rules SET %s WHERE organization_id = $%d AND id = $%d", strings.Join(sets, ", "), idx, idx+1)
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetIPRule(ctx, orgID, ruleID)
}

func (s *PostgresStore) DeleteIPRule(ctx context.Context, orgID, ruleID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ip_rules WHERE organization_id = $1 AND id = $2`, orgID, ruleID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListRateLimitRules(ctx context.Context, orgID string) ([]models.RateLimitRule, error) {
	const query = `
		SELECT
			r.id, r.organization_id, COALESCE(r.tunnel_id, ''), COALESCE(t.name, ''),
			r.name, r.scope, r.path_pattern, r.requests_per_minute, r.window_sec,
			r.burst, r.action, r.enabled, r.created_at, r.updated_at
		FROM rate_limit_rules r
		LEFT JOIN tunnels t ON t.id = r.tunnel_id AND t.organization_id = r.organization_id
		WHERE r.organization_id = $1
		ORDER BY LOWER(r.name) ASC
	`
	rows, err := s.pool.Query(ctx, query, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.RateLimitRule, 0)
	for rows.Next() {
		var r models.RateLimitRule
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&r.ID, &r.OrganizationID, &r.TunnelID, &r.TunnelName,
			&r.Name, &r.Scope, &r.PathPattern, &r.RequestsPerMinute, &r.WindowSec,
			&r.Burst, &r.Action, &r.Enabled, &createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		if r.Scope == "per_ip" && r.TunnelID == "" {
			r.EnforcementStatus = "Control API Enforced"
		} else {
			r.EnforcementStatus = "Edge Data Plane Pending"
		}
		r.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		r.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetRateLimitRule(ctx context.Context, orgID, ruleID string) (*models.RateLimitRule, error) {
	const query = `
		SELECT
			r.id, r.organization_id, COALESCE(r.tunnel_id, ''), COALESCE(t.name, ''),
			r.name, r.scope, r.path_pattern, r.requests_per_minute, r.window_sec,
			r.burst, r.action, r.enabled, r.created_at, r.updated_at
		FROM rate_limit_rules r
		LEFT JOIN tunnels t ON t.id = r.tunnel_id AND t.organization_id = r.organization_id
		WHERE r.organization_id = $1 AND r.id = $2
		LIMIT 1
	`
	var r models.RateLimitRule
	var createdAt, updatedAt time.Time
	err := s.pool.QueryRow(ctx, query, orgID, ruleID).Scan(
		&r.ID, &r.OrganizationID, &r.TunnelID, &r.TunnelName,
		&r.Name, &r.Scope, &r.PathPattern, &r.RequestsPerMinute, &r.WindowSec,
		&r.Burst, &r.Action, &r.Enabled, &createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if r.Scope == "per_ip" && r.TunnelID == "" {
		r.EnforcementStatus = "Control API Enforced"
	} else {
		r.EnforcementStatus = "Edge Data Plane Pending"
	}
	r.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	r.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	return &r, nil
}

func (s *PostgresStore) CreateRateLimitRule(ctx context.Context, rule models.RateLimitRule) (*models.RateLimitRule, error) {
	const query = `
		INSERT INTO rate_limit_rules (
			id, organization_id, tunnel_id, name, scope, path_pattern,
			requests_per_minute, window_sec, burst, action, enabled
		) VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, $11)
	`
	if _, err := s.pool.Exec(
		ctx, query,
		rule.ID, rule.OrganizationID, rule.TunnelID, rule.Name, rule.Scope, rule.PathPattern,
		rule.RequestsPerMinute, rule.WindowSec, rule.Burst, rule.Action, rule.Enabled,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return s.GetRateLimitRule(ctx, rule.OrganizationID, rule.ID)
}

func (s *PostgresStore) UpdateRateLimitRule(ctx context.Context, orgID, ruleID string, req models.UpdateRateLimitRuleRequest, _ string) (*models.RateLimitRule, error) {
	sets := make([]string, 0, 8)
	args := make([]any, 0, 10)
	idx := 1

	if req.TunnelID != nil {
		sets = append(sets, fmt.Sprintf("tunnel_id = NULLIF($%d, '')", idx))
		args = append(args, *req.TunnelID)
		idx++
	}
	if req.Name != nil {
		sets = append(sets, fmt.Sprintf("name = $%d", idx))
		args = append(args, *req.Name)
		idx++
	}
	if req.Scope != nil {
		sets = append(sets, fmt.Sprintf("scope = $%d", idx))
		args = append(args, *req.Scope)
		idx++
	}
	if req.PathPattern != nil {
		sets = append(sets, fmt.Sprintf("path_pattern = $%d", idx))
		args = append(args, *req.PathPattern)
		idx++
	}
	if req.RequestsPerMinute != nil {
		sets = append(sets, fmt.Sprintf("requests_per_minute = $%d", idx))
		args = append(args, *req.RequestsPerMinute)
		idx++
	}
	if req.WindowSec != nil {
		sets = append(sets, fmt.Sprintf("window_sec = $%d", idx))
		args = append(args, *req.WindowSec)
		idx++
	}
	if req.Burst != nil {
		sets = append(sets, fmt.Sprintf("burst = $%d", idx))
		args = append(args, *req.Burst)
		idx++
	}
	if req.Action != nil {
		sets = append(sets, fmt.Sprintf("action = $%d", idx))
		args = append(args, *req.Action)
		idx++
	}
	if req.Enabled != nil {
		sets = append(sets, fmt.Sprintf("enabled = $%d", idx))
		args = append(args, *req.Enabled)
		idx++
	}
	if len(sets) == 0 {
		return s.GetRateLimitRule(ctx, orgID, ruleID)
	}
	sets = append(sets, "updated_at = NOW()")
	args = append(args, orgID, ruleID)

	query := fmt.Sprintf("UPDATE rate_limit_rules SET %s WHERE organization_id = $%d AND id = $%d", strings.Join(sets, ", "), idx, idx+1)
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetRateLimitRule(ctx, orgID, ruleID)
}

func (s *PostgresStore) DeleteRateLimitRule(ctx context.Context, orgID, ruleID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM rate_limit_rules WHERE organization_id = $1 AND id = $2`, orgID, ruleID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) CreateSecurityEvent(ctx context.Context, event models.SecurityEvent) error {
	metaBytes := []byte("{}")
	if event.Metadata != nil {
		if encoded, err := json.Marshal(event.Metadata); err == nil {
			metaBytes = encoded
		}
	}
	const query = `
		INSERT INTO security_events (
			id, organization_id, actor_id, actor_email, category, severity,
			event_type, source_ip, target, outcome, enforcement_mode, message, metadata
		) VALUES (
			$1, NULLIF($2, ''), NULLIF($3, ''), $4, $5, $6,
			$7, $8, $9, $10, $11, $12, $13
		)
	`
	_, err := s.pool.Exec(
		ctx, query,
		event.ID, event.OrganizationID, event.ActorID, event.ActorEmail,
		event.Category, event.Severity, event.EventType, event.SourceIP,
		event.Target, event.Outcome, event.EnforcementMode, event.Message, metaBytes,
	)
	return err
}

func (s *PostgresStore) ListSecurityEvents(ctx context.Context, orgID string, filter models.SecurityEventFilter) ([]models.SecurityEvent, int, error) {
	where := []string{"organization_id = $1"}
	args := []any{orgID}
	idx := 2

	if filter.Category != "" && filter.Category != "all" {
		where = append(where, fmt.Sprintf("LOWER(category) = LOWER($%d)", idx))
		args = append(args, filter.Category)
		idx++
	}
	if filter.Severity != "" && filter.Severity != "all" {
		where = append(where, fmt.Sprintf("LOWER(severity) = LOWER($%d)", idx))
		args = append(args, filter.Severity)
		idx++
	}
	if strings.TrimSpace(filter.Search) != "" {
		pat := "%" + strings.ToLower(strings.TrimSpace(filter.Search)) + "%"
		where = append(where, fmt.Sprintf("(LOWER(event_type) LIKE $%d OR LOWER(actor_email) LIKE $%d OR LOWER(source_ip) LIKE $%d OR LOWER(target) LIKE $%d OR LOWER(message) LIKE $%d)", idx, idx, idx, idx, idx))
		args = append(args, pat)
		idx++
	}

	whereClause := strings.Join(where, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM security_events WHERE "+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	page, pageSize := normalizePageArgs(filter.Page, filter.PageSize)
	offset := (page - 1) * pageSize
	listArgs := append(append([]any{}, args...), pageSize, offset)
	query := fmt.Sprintf(`
		SELECT
			id, COALESCE(organization_id, ''), COALESCE(actor_id, ''), actor_email,
			category, severity, event_type, source_ip, target, outcome,
			enforcement_mode, message, metadata, created_at
		FROM security_events
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d
	`, whereClause, idx, idx+1)

	rows, err := s.pool.Query(ctx, query, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]models.SecurityEvent, 0)
	for rows.Next() {
		var ev models.SecurityEvent
		var rawMeta []byte
		var createdAt time.Time
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.ActorID, &ev.ActorEmail,
			&ev.Category, &ev.Severity, &ev.EventType, &ev.SourceIP,
			&ev.Target, &ev.Outcome, &ev.EnforcementMode, &ev.Message,
			&rawMeta, &createdAt,
		); err != nil {
			return nil, 0, err
		}
		if len(rawMeta) > 0 {
			_ = json.Unmarshal(rawMeta, &ev.Metadata)
		}
		ev.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		out = append(out, ev)
	}
	return out, total, rows.Err()
}

func (s *PostgresStore) ListAuditEventsFiltered(ctx context.Context, orgID string, filter models.AuditLogFilter) ([]models.AuditEvent, int, error) {
	where := []string{"organization_id = $1"}
	args := []any{orgID}
	idx := 2

	if strings.TrimSpace(filter.Action) != "" && filter.Action != "all" {
		where = append(where, fmt.Sprintf("LOWER(action) LIKE LOWER($%d)", idx))
		args = append(args, "%"+strings.TrimSpace(filter.Action)+"%")
		idx++
	}
	if strings.TrimSpace(filter.Search) != "" {
		pat := "%" + strings.ToLower(strings.TrimSpace(filter.Search)) + "%"
		where = append(where, fmt.Sprintf("(LOWER(action) LIKE $%d OR LOWER(actor_email) LIKE $%d OR LOWER(actor_role) LIKE $%d OR LOWER(target) LIKE $%d OR LOWER(source_ip) LIKE $%d)", idx, idx, idx, idx, idx))
		args = append(args, pat)
		idx++
	}

	whereClause := strings.Join(where, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM audit_events WHERE "+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	page, pageSize := normalizePageArgs(filter.Page, filter.PageSize)
	offset := (page - 1) * pageSize
	listArgs := append(append([]any{}, args...), pageSize, offset)
	query := fmt.Sprintf(`
		SELECT id, organization_id, COALESCE(actor_id, ''), actor_email, actor_role, action, target, correlation_id, source_ip, metadata, created_at
		FROM audit_events
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d
	`, whereClause, idx, idx+1)

	rows, err := s.pool.Query(ctx, query, listArgs...)
	if err != nil {
		return nil, 0, err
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
			return nil, 0, err
		}
		if len(rawMeta) > 0 {
			_ = json.Unmarshal(rawMeta, &ev.Metadata)
		}
		out = append(out, ev)
	}
	return out, total, rows.Err()
}

func enforcementStatusForPolicy(authMode string) string {
	if authMode == "idp_unavailable" {
		return "Unavailable"
	}
	return "Configured"
}
