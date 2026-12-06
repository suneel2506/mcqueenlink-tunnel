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

type domainRowScanner interface {
	Scan(dest ...any) error
}

func scanDomainRow(row domainRowScanner) (models.Domain, error) {
	var d models.Domain
	var createdAt time.Time
	var verifiedAt, lastCheckedAt, ownershipLockedAt *time.Time
	if err := row.Scan(
		&d.ID,
		&d.OrganizationID,
		&d.DomainName,
		&d.Status,
		&d.VerificationToken,
		&d.CertificateStatus,
		&d.CertificateExpiry,
		&d.RoutedTunnels,
		&createdAt,
		&d.DNSProvider,
		&d.ProviderMode,
		&d.DNSConfigured,
		&d.DNSStatusDetail,
		&verifiedAt,
		&lastCheckedAt,
		&d.LastVerificationError,
		&ownershipLockedAt,
	); err != nil {
		return models.Domain{}, err
	}
	d.CreatedAt = createdAt.UTC().Format("2006-01-02")
	d.VerifiedAt = formatOptionalISO(verifiedAt)
	d.LastCheckedAt = formatOptionalISO(lastCheckedAt)
	d.OwnershipLockedAt = formatOptionalISO(ownershipLockedAt)
	return d, nil
}

const domainSelectColumns = `
	d.id, d.organization_id, d.domain_name, d.status, d.verification_token,
	d.certificate_status, d.certificate_expiry,
	(
		SELECT COUNT(DISTINCT x.tunnel_id)
		FROM (
			SELECT t.id AS tunnel_id
			FROM tunnels t
			WHERE t.organization_id = d.organization_id
			  AND (t.domain_id = d.id OR LOWER(t.hostname) = LOWER(d.domain_name) OR LOWER(t.hostname) LIKE '%.' || LOWER(d.domain_name))
			UNION
			SELECT th.tunnel_id AS tunnel_id
			FROM tunnel_hostnames th
			WHERE th.organization_id = d.organization_id AND th.domain_id = d.id
		) x
	) AS routed_tunnels,
	d.created_at, d.dns_provider, d.provider_mode, d.dns_configured, d.dns_status_detail,
	d.verified_at, d.last_checked_at, d.last_verification_error, d.ownership_locked_at
`

func (s *PostgresStore) ListDomains(ctx context.Context, orgID string, page, pageSize int) ([]models.Domain, int, error) {
	return s.ListDomainsFiltered(ctx, orgID, models.DomainListFilter{
		Page:     page,
		PageSize: pageSize,
	})
}

func (s *PostgresStore) ListDomainsFiltered(ctx context.Context, orgID string, filter models.DomainListFilter) ([]models.Domain, int, error) {
	where := []string{"d.organization_id = $1"}
	args := []any{orgID}
	argIdx := 2

	if s := strings.TrimSpace(filter.Status); s != "" && !strings.EqualFold(s, "All") {
		where = append(where, fmt.Sprintf("LOWER(d.status) = LOWER($%d)", argIdx))
		args = append(args, s)
		argIdx++
	}
	if q := strings.TrimSpace(filter.Search); q != "" {
		pat := "%" + strings.ToLower(q) + "%"
		where = append(where, fmt.Sprintf("(LOWER(d.domain_name) LIKE $%d OR LOWER(d.dns_provider) LIKE $%d OR LOWER(d.status) LIKE $%d OR LOWER(d.id) LIKE $%d)", argIdx, argIdx, argIdx, argIdx))
		args = append(args, pat)
		argIdx++
	}
	whereClause := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM domains d WHERE "+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	orderCol := "d.created_at"
	switch strings.TrimSpace(filter.SortBy) {
	case "name", "domainName":
		orderCol = "LOWER(d.domain_name)"
	case "status":
		orderCol = "d.status"
	}
	orderDir := "DESC"
	if strings.EqualFold(filter.SortDir, "asc") {
		orderDir = "ASC"
	}

	offset := (filter.Page - 1) * filter.PageSize
	listArgs := append(append([]any{}, args...), filter.PageSize, offset)
	listSQL := fmt.Sprintf(`
		SELECT %s
		FROM domains d
		WHERE %s
		ORDER BY %s %s, d.id ASC
		LIMIT $%d OFFSET $%d
	`, domainSelectColumns, whereClause, orderCol, orderDir, argIdx, argIdx+1)

	rows, err := s.pool.Query(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]models.Domain, 0)
	for rows.Next() {
		d, scanErr := scanDomainRow(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

func (s *PostgresStore) GetDomain(ctx context.Context, orgID, domainID string) (*models.Domain, error) {
	query := fmt.Sprintf(`
		SELECT %s
		FROM domains d
		WHERE d.organization_id = $1 AND d.id = $2
		LIMIT 1
	`, domainSelectColumns)
	d, err := scanDomainRow(s.pool.QueryRow(ctx, query, orgID, domainID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &d, nil
}

func (s *PostgresStore) IsDomainClaimedByOtherOrg(ctx context.Context, orgID, domainName string) (bool, error) {
	const query = `
		SELECT EXISTS (
			SELECT 1
			FROM domains
			WHERE organization_id <> $1
			  AND LOWER(domain_name) = LOWER($2)
			  AND status IN ('Verified', 'Active', 'DNS Misconfigured', 'Verified (Demo)')
		)
	`
	var claimed bool
	if err := s.pool.QueryRow(ctx, query, orgID, domainName).Scan(&claimed); err != nil {
		return false, err
	}
	return claimed, nil
}

func (s *PostgresStore) CreateDomainWithChallenge(
	ctx context.Context,
	domain models.Domain,
	challenge models.DomainVerificationChallenge,
	initialCert models.CertificateMetadata,
) (*models.Domain, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var claimed bool
	const claimSQL = `
		SELECT EXISTS (
			SELECT 1
			FROM domains
			WHERE organization_id <> $1
			  AND LOWER(domain_name) = LOWER($2)
			  AND status IN ('Verified', 'Active', 'DNS Misconfigured', 'Verified (Demo)')
		)
	`
	if err := tx.QueryRow(ctx, claimSQL, domain.OrganizationID, domain.DomainName).Scan(&claimed); err != nil {
		return nil, err
	}
	if claimed {
		return nil, ErrDomainAlreadyClaimed
	}

	const insertDomain = `
		INSERT INTO domains (
			id, organization_id, domain_name, status, verification_token,
			certificate_status, certificate_expiry, dns_provider,
			provider_mode, dns_configured, dns_status_detail
		) VALUES ($1, $2, LOWER($3), $4, $5, $6, $7, $8, $9, $10, $11)
	`
	if _, err := tx.Exec(
		ctx,
		insertDomain,
		domain.ID,
		domain.OrganizationID,
		domain.DomainName,
		domain.Status,
		domain.VerificationToken,
		domain.CertificateStatus,
		domain.CertificateExpiry,
		domain.DNSProvider,
		domain.ProviderMode,
		domain.DNSConfigured,
		domain.DNSStatusDetail,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}

	if challenge.ID != "" {
		exp, _ := time.Parse(time.RFC3339, challenge.ExpiresAt)
		if exp.IsZero() {
			exp = time.Now().UTC().Add(24 * time.Hour)
		}
		const insertChallenge = `
			INSERT INTO domain_verification_challenges (
				id, organization_id, domain_id, record_name, record_type,
				challenge_value, challenge_hash, expires_at, max_attempts
			) VALUES ($1, $2, $3, $4, 'TXT', $5, $6, $7, $8)
		`
		if _, err := tx.Exec(
			ctx,
			insertChallenge,
			challenge.ID,
			challenge.OrganizationID,
			challenge.DomainID,
			challenge.RecordName,
			challenge.ChallengeValue,
			challenge.ChallengeHash,
			exp.UTC(),
			challenge.MaxAttempts,
		); err != nil {
			return nil, err
		}
	}

	if initialCert.ID != "" {
		const insertCert = `
			INSERT INTO certificates (
				id, organization_id, domain_id, hostname, status,
				provider, issuer, subject_common_name, san_domains, renewal_status
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		`
		if _, err := tx.Exec(
			ctx,
			insertCert,
			initialCert.ID,
			initialCert.OrganizationID,
			initialCert.DomainID,
			initialCert.Hostname,
			initialCert.Status,
			initialCert.Provider,
			initialCert.Issuer,
			initialCert.SubjectCommonName,
			initialCert.SANDomains,
			initialCert.RenewalStatus,
		); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}

	return s.GetDomain(ctx, domain.OrganizationID, domain.ID)
}

func (s *PostgresStore) GetLatestDomainChallenge(ctx context.Context, orgID, domainID string) (*models.DomainVerificationChallenge, error) {
	const query = `
		SELECT
			id, organization_id, domain_id, record_name, record_type,
			challenge_value, challenge_hash, expires_at, attempt_count, max_attempts,
			last_attempt_at, last_error, verified_at, revoked_at, created_at
		FROM domain_verification_challenges
		WHERE organization_id = $1 AND domain_id = $2 AND revoked_at IS NULL
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`
	var ch models.DomainVerificationChallenge
	var expAt, createdAt time.Time
	var lastAttemptAt, verifiedAt, revokedAt *time.Time
	err := s.pool.QueryRow(ctx, query, orgID, domainID).Scan(
		&ch.ID, &ch.OrganizationID, &ch.DomainID, &ch.RecordName, &ch.RecordType,
		&ch.ChallengeValue, &ch.ChallengeHash, &expAt, &ch.AttemptCount, &ch.MaxAttempts,
		&lastAttemptAt, &ch.LastError, &verifiedAt, &revokedAt, &createdAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	ch.ExpiresAt = expAt.UTC().Format(time.RFC3339)
	ch.LastAttemptAt = formatOptionalISO(lastAttemptAt)
	ch.VerifiedAt = formatOptionalISO(verifiedAt)
	ch.RevokedAt = formatOptionalISO(revokedAt)
	ch.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	return &ch, nil
}

func (s *PostgresStore) CreateDomainChallenge(ctx context.Context, challenge models.DomainVerificationChallenge) (*models.DomainVerificationChallenge, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(
		ctx,
		`UPDATE domain_verification_challenges SET revoked_at = NOW() WHERE organization_id = $1 AND domain_id = $2 AND verified_at IS NULL AND revoked_at IS NULL`,
		challenge.OrganizationID,
		challenge.DomainID,
	); err != nil {
		return nil, err
	}

	exp, _ := time.Parse(time.RFC3339, challenge.ExpiresAt)
	if exp.IsZero() {
		exp = time.Now().UTC().Add(24 * time.Hour)
	}
	const insertSQL = `
		INSERT INTO domain_verification_challenges (
			id, organization_id, domain_id, record_name, record_type,
			challenge_value, challenge_hash, expires_at, max_attempts
		) VALUES ($1, $2, $3, $4, 'TXT', $5, $6, $7, $8)
	`
	if _, err := tx.Exec(
		ctx,
		insertSQL,
		challenge.ID,
		challenge.OrganizationID,
		challenge.DomainID,
		challenge.RecordName,
		challenge.ChallengeValue,
		challenge.ChallengeHash,
		exp.UTC(),
		challenge.MaxAttempts,
	); err != nil {
		return nil, err
	}

	// Keep domains.verification_token synchronized for backward compatibility
	if _, err := tx.Exec(
		ctx,
		`UPDATE domains SET verification_token = $1, updated_at = NOW() WHERE organization_id = $2 AND id = $3`,
		challenge.ChallengeValue,
		challenge.OrganizationID,
		challenge.DomainID,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetLatestDomainChallenge(ctx, challenge.OrganizationID, challenge.DomainID)
}

func (s *PostgresStore) RecordDomainVerificationResult(
	ctx context.Context,
	orgID, domainID, challengeID, nextDomainStatus, nextDNSDetail, errMsg string,
	verified bool,
	checkedAt time.Time,
) (*models.Domain, *models.DomainVerificationChallenge, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var domName string
	if err := tx.QueryRow(ctx, `SELECT domain_name FROM domains WHERE organization_id = $1 AND id = $2 FOR UPDATE`, orgID, domainID).Scan(&domName); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}

	ts := checkedAt.UTC()
	if verified {
		var claimed bool
		const claimCheck = `
			SELECT EXISTS (
				SELECT 1
				FROM domains
				WHERE organization_id <> $1
				  AND LOWER(domain_name) = LOWER($2)
				  AND status IN ('Verified', 'Active', 'DNS Misconfigured', 'Verified (Demo)')
			)
		`
		if err := tx.QueryRow(ctx, claimCheck, orgID, domName).Scan(&claimed); err != nil {
			return nil, nil, err
		}
		if claimed {
			return nil, nil, ErrDomainAlreadyClaimed
		}

		const updateVerified = `
			UPDATE domains
			SET status = $1,
				dns_status_detail = CASE WHEN $2 <> '' THEN $2 ELSE dns_status_detail END,
				verified_at = COALESCE(verified_at, $3),
				ownership_locked_at = COALESCE(ownership_locked_at, $3),
				last_checked_at = $3,
				last_verification_error = '',
				updated_at = $3
			WHERE organization_id = $4 AND id = $5
		`
		if _, err := tx.Exec(ctx, updateVerified, nextDomainStatus, nextDNSDetail, ts, orgID, domainID); err != nil {
			if isUniqueViolation(err) {
				return nil, nil, ErrDomainAlreadyClaimed
			}
			return nil, nil, err
		}
		if _, err := tx.Exec(
			ctx,
			`UPDATE tunnels SET dns_readiness_status = 'Domain Verified (Pending Relay)' WHERE organization_id = $1 AND (domain_id = $2 OR LOWER(hostname) = LOWER($3) OR LOWER(hostname) LIKE '%.' || LOWER($3))`,
			orgID, domainID, domName,
		); err != nil {
			return nil, nil, err
		}
	} else {
		const updateFailed = `
			UPDATE domains
			SET status = $1,
				dns_status_detail = CASE WHEN $2 <> '' THEN $2 ELSE dns_status_detail END,
				last_checked_at = $3,
				last_verification_error = $4,
				updated_at = $3
			WHERE organization_id = $5 AND id = $6
		`
		if _, err := tx.Exec(ctx, updateFailed, nextDomainStatus, nextDNSDetail, ts, errMsg, orgID, domainID); err != nil {
			return nil, nil, err
		}
	}

	if challengeID != "" {
		if verified {
			_, err = tx.Exec(
				ctx,
				`UPDATE domain_verification_challenges SET attempt_count = attempt_count + 1, last_attempt_at = $1, last_error = '', verified_at = COALESCE(verified_at, $1) WHERE id = $2 AND organization_id = $3 AND domain_id = $4`,
				ts, challengeID, orgID, domainID,
			)
		} else {
			_, err = tx.Exec(
				ctx,
				`UPDATE domain_verification_challenges SET attempt_count = attempt_count + 1, last_attempt_at = $1, last_error = $2 WHERE id = $3 AND organization_id = $4 AND domain_id = $5`,
				ts, errMsg, challengeID, orgID, domainID,
			)
		}
		if err != nil {
			return nil, nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			return nil, nil, ErrDomainAlreadyClaimed
		}
		return nil, nil, err
	}

	dom, err := s.GetDomain(ctx, orgID, domainID)
	if err != nil {
		return nil, nil, err
	}
	ch, _ := s.GetLatestDomainChallenge(ctx, orgID, domainID)
	return dom, ch, nil
}

func (s *PostgresStore) DeleteDomain(ctx context.Context, orgID, domainID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var inUse bool
	const inUseSQL = `
		SELECT EXISTS (
			SELECT 1 FROM tunnel_hostnames WHERE organization_id = $1 AND domain_id = $2
			UNION ALL
			SELECT 1 FROM tunnels WHERE organization_id = $1 AND domain_id = $2
		)
	`
	if err := tx.QueryRow(ctx, inUseSQL, orgID, domainID).Scan(&inUse); err != nil {
		return err
	}
	if inUse {
		return ErrDomainInUse
	}

	tag, err := tx.Exec(ctx, `DELETE FROM domains WHERE organization_id = $1 AND id = $2`, orgID, domainID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

func scanDNSRecordRow(row domainRowScanner) (models.DNSRecord, error) {
	var rec models.DNSRecord
	var lastCheckedAt *time.Time
	var createdAt, updatedAt time.Time
	if err := row.Scan(
		&rec.ID,
		&rec.OrganizationID,
		&rec.DomainID,
		&rec.DomainName,
		&rec.Type,
		&rec.Name,
		&rec.Content,
		&rec.TTL,
		&rec.Priority,
		&rec.Proxied,
		&rec.ManagedBy,
		&rec.ValidationStatus,
		&rec.ValidationDetail,
		&lastCheckedAt,
		&createdAt,
		&updatedAt,
	); err != nil {
		return models.DNSRecord{}, err
	}
	rec.LastCheckedAt = formatOptionalISO(lastCheckedAt)
	rec.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	rec.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	return rec, nil
}

func (s *PostgresStore) ListDNSRecords(ctx context.Context, orgID, domainID string) ([]models.DNSRecord, error) {
	const query = `
		SELECT
			r.id, r.organization_id, r.domain_id, d.domain_name,
			r.record_type, r.name, r.content, r.ttl, r.priority, r.proxied,
			r.managed_by, r.validation_status, r.validation_detail, r.last_checked_at,
			r.created_at, r.updated_at
		FROM dns_records r
		JOIN domains d ON d.id = r.domain_id
		WHERE r.organization_id = $1 AND r.domain_id = $2
		ORDER BY r.created_at DESC, r.id ASC
	`
	rows, err := s.pool.Query(ctx, query, orgID, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.DNSRecord, 0)
	for rows.Next() {
		rec, scanErr := scanDNSRecordRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetDNSRecord(ctx context.Context, orgID, domainID, recordID string) (*models.DNSRecord, error) {
	const query = `
		SELECT
			r.id, r.organization_id, r.domain_id, d.domain_name,
			r.record_type, r.name, r.content, r.ttl, r.priority, r.proxied,
			r.managed_by, r.validation_status, r.validation_detail, r.last_checked_at,
			r.created_at, r.updated_at
		FROM dns_records r
		JOIN domains d ON d.id = r.domain_id
		WHERE r.organization_id = $1 AND r.domain_id = $2 AND r.id = $3
		LIMIT 1
	`
	rec, err := scanDNSRecordRow(s.pool.QueryRow(ctx, query, orgID, domainID, recordID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *PostgresStore) CreateDNSRecord(ctx context.Context, record models.DNSRecord) (*models.DNSRecord, error) {
	const insertSQL = `
		INSERT INTO dns_records (
			id, organization_id, domain_id, record_type, name, content,
			ttl, priority, proxied, managed_by, validation_status, validation_detail
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	if _, err := s.pool.Exec(
		ctx,
		insertSQL,
		record.ID,
		record.OrganizationID,
		record.DomainID,
		record.Type,
		record.Name,
		record.Content,
		record.TTL,
		record.Priority,
		record.Proxied,
		record.ManagedBy,
		record.ValidationStatus,
		record.ValidationDetail,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return s.GetDNSRecord(ctx, record.OrganizationID, record.DomainID, record.ID)
}

func (s *PostgresStore) UpdateDNSRecord(ctx context.Context, orgID, domainID, recordID string, req models.UpdateDNSRecordRequest) (*models.DNSRecord, error) {
	current, err := s.GetDNSRecord(ctx, orgID, domainID, recordID)
	if err != nil {
		return nil, err
	}
	nextType := current.Type
	if req.Type != nil {
		nextType = *req.Type
	}
	nextName := current.Name
	if req.Name != nil {
		nextName = *req.Name
	}
	nextContent := current.Content
	if req.Content != nil {
		nextContent = *req.Content
	}
	nextTTL := current.TTL
	if req.TTL != nil {
		nextTTL = *req.TTL
	}
	nextPriority := current.Priority
	if req.Priority != nil {
		p := *req.Priority
		nextPriority = &p
	} else if nextType != "MX" && nextType != "SRV" {
		nextPriority = nil
	}
	nextProxied := current.Proxied
	if req.Proxied != nil {
		nextProxied = *req.Proxied
	}

	const updateSQL = `
		UPDATE dns_records
		SET record_type = $1,
			name = $2,
			content = $3,
			ttl = $4,
			priority = $5,
			proxied = $6,
			updated_at = NOW()
		WHERE organization_id = $7 AND domain_id = $8 AND id = $9
	`
	tag, err := s.pool.Exec(ctx, updateSQL, nextType, nextName, nextContent, nextTTL, nextPriority, nextProxied, orgID, domainID, recordID)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetDNSRecord(ctx, orgID, domainID, recordID)
}

func (s *PostgresStore) DeleteDNSRecord(ctx context.Context, orgID, domainID, recordID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM dns_records WHERE organization_id = $1 AND domain_id = $2 AND id = $3`, orgID, domainID, recordID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListTunnelHostnamesByDomain(ctx context.Context, orgID, domainID string) ([]models.TunnelHostname, error) {
	const query = `
		SELECT
			th.id, th.organization_id, th.tunnel_id, COALESCE(t.name, ''),
			th.domain_id, COALESCE(d.domain_name, ''), th.subdomain, th.hostname,
			th.status, th.is_primary, th.created_at, th.updated_at
		FROM tunnel_hostnames th
		LEFT JOIN tunnels t ON t.id = th.tunnel_id
		LEFT JOIN domains d ON d.id = th.domain_id
		WHERE th.organization_id = $1 AND th.domain_id = $2
		ORDER BY th.hostname ASC
	`
	return s.queryTunnelHostnames(ctx, query, orgID, domainID)
}

func (s *PostgresStore) ListTunnelHostnamesByTunnel(ctx context.Context, orgID, tunnelID string) ([]models.TunnelHostname, error) {
	const query = `
		SELECT
			th.id, th.organization_id, th.tunnel_id, COALESCE(t.name, ''),
			th.domain_id, COALESCE(d.domain_name, ''), th.subdomain, th.hostname,
			th.status, th.is_primary, th.created_at, th.updated_at
		FROM tunnel_hostnames th
		LEFT JOIN tunnels t ON t.id = th.tunnel_id
		LEFT JOIN domains d ON d.id = th.domain_id
		WHERE th.organization_id = $1 AND th.tunnel_id = $2
		ORDER BY th.is_primary DESC, th.hostname ASC
	`
	return s.queryTunnelHostnames(ctx, query, orgID, tunnelID)
}

func (s *PostgresStore) queryTunnelHostnames(ctx context.Context, query, orgID, targetID string) ([]models.TunnelHostname, error) {
	rows, err := s.pool.Query(ctx, query, orgID, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.TunnelHostname, 0)
	for rows.Next() {
		var th models.TunnelHostname
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&th.ID, &th.OrganizationID, &th.TunnelID, &th.TunnelName,
			&th.DomainID, &th.DomainName, &th.Subdomain, &th.Hostname,
			&th.Status, &th.IsPrimary, &createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		th.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		th.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		out = append(out, th)
	}
	return out, rows.Err()
}

func (s *PostgresStore) AssignTunnelHostname(ctx context.Context, binding models.TunnelHostname) (*models.TunnelHostname, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var tunnelName string
	if err := tx.QueryRow(ctx, `SELECT name FROM tunnels WHERE organization_id = $1 AND id = $2 FOR UPDATE`, binding.OrganizationID, binding.TunnelID).Scan(&tunnelName); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	var domName, domStatus string
	if err := tx.QueryRow(ctx, `SELECT domain_name, status FROM domains WHERE organization_id = $1 AND id = $2`, binding.OrganizationID, binding.DomainID).Scan(&domName, &domStatus); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	var hostConflict bool
	const conflictSQL = `
		SELECT EXISTS (
			SELECT 1 FROM tunnel_hostnames WHERE LOWER(hostname) = LOWER($1)
			UNION ALL
			SELECT 1 FROM tunnels WHERE id <> $2 AND LOWER(hostname) = LOWER($1)
		)
	`
	if err := tx.QueryRow(ctx, conflictSQL, binding.Hostname, binding.TunnelID).Scan(&hostConflict); err != nil {
		return nil, err
	}
	if hostConflict {
		return nil, ErrConflict
	}

	if binding.IsPrimary {
		if _, err := tx.Exec(
			ctx,
			`UPDATE tunnel_hostnames SET is_primary = FALSE, updated_at = NOW() WHERE organization_id = $1 AND tunnel_id = $2 AND is_primary = TRUE`,
			binding.OrganizationID, binding.TunnelID,
		); err != nil {
			return nil, err
		}
		readiness := models.ComputeDNSReadiness(&models.Domain{Status: domStatus}, binding.Hostname)
		if _, err := tx.Exec(
			ctx,
			`UPDATE tunnels SET domain_id = $1, subdomain = $2, hostname = LOWER($3), dns_readiness_status = $4, updated_at = NOW() WHERE organization_id = $5 AND id = $6`,
			binding.DomainID, binding.Subdomain, binding.Hostname, readiness, binding.OrganizationID, binding.TunnelID,
		); err != nil {
			if isUniqueViolation(err) {
				return nil, ErrConflict
			}
			return nil, err
		}
	}

	const insertSQL = `
		INSERT INTO tunnel_hostnames (
			id, organization_id, tunnel_id, domain_id, subdomain, hostname, status, is_primary
		) VALUES ($1, $2, $3, $4, $5, LOWER($6), $7, $8)
	`
	if _, err := tx.Exec(
		ctx,
		insertSQL,
		binding.ID,
		binding.OrganizationID,
		binding.TunnelID,
		binding.DomainID,
		binding.Subdomain,
		binding.Hostname,
		binding.Status,
		binding.IsPrimary,
	); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrConflict
		}
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	binding.TunnelName = tunnelName
	binding.DomainName = domName
	nowISO := time.Now().UTC().Format(time.RFC3339)
	if binding.CreatedAt == "" {
		binding.CreatedAt = nowISO
	}
	binding.UpdatedAt = nowISO
	return &binding, nil
}

func (s *PostgresStore) DeleteTunnelHostname(ctx context.Context, orgID, tunnelID, hostnameID string) error {
	tag, err := s.pool.Exec(
		ctx,
		`DELETE FROM tunnel_hostnames WHERE organization_id = $1 AND tunnel_id = $2 AND id = $3`,
		orgID, tunnelID, hostnameID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListDomainCertificates(ctx context.Context, orgID, domainID string) ([]models.CertificateMetadata, error) {
	const query = `
		SELECT
			id, organization_id, domain_id, hostname, status, provider, issuer,
			subject_common_name, san_domains, serial_number, renewal_status, last_error,
			issued_at, expires_at, last_checked_at, created_at, updated_at
		FROM certificates
		WHERE organization_id = $1 AND domain_id = $2
		ORDER BY created_at DESC, id ASC
	`
	rows, err := s.pool.Query(ctx, query, orgID, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.CertificateMetadata, 0)
	for rows.Next() {
		var cert models.CertificateMetadata
		var issuedAt, expiresAt, lastCheckedAt *time.Time
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&cert.ID, &cert.OrganizationID, &cert.DomainID, &cert.Hostname, &cert.Status,
			&cert.Provider, &cert.Issuer, &cert.SubjectCommonName, &cert.SANDomains, &cert.SerialNumber,
			&cert.RenewalStatus, &cert.LastError, &issuedAt, &expiresAt, &lastCheckedAt,
			&createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		cert.IssuedAt = formatOptionalISO(issuedAt)
		cert.ExpiresAt = formatOptionalISO(expiresAt)
		cert.LastCheckedAt = formatOptionalISO(lastCheckedAt)
		cert.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		cert.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		cert.PrivateKeyStored = false
		out = append(out, cert)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpsertCertificateMetadata(ctx context.Context, cert models.CertificateMetadata) (*models.CertificateMetadata, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var issuedArg, expiresArg, checkedArg any
	if t, pErr := time.Parse(time.RFC3339, cert.IssuedAt); pErr == nil {
		issuedArg = t.UTC()
	}
	if t, pErr := time.Parse(time.RFC3339, cert.ExpiresAt); pErr == nil {
		expiresArg = t.UTC()
	}
	if t, pErr := time.Parse(time.RFC3339, cert.LastCheckedAt); pErr == nil {
		checkedArg = t.UTC()
	}

	var existingID string
	err = tx.QueryRow(
		ctx,
		`SELECT id FROM certificates WHERE organization_id = $1 AND domain_id = $2 AND LOWER(hostname) = LOWER($3) LIMIT 1`,
		cert.OrganizationID, cert.DomainID, cert.Hostname,
	).Scan(&existingID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	if existingID != "" {
		cert.ID = existingID
		const updateSQL = `
			UPDATE certificates
			SET status = $1,
				provider = $2,
				issuer = $3,
				subject_common_name = $4,
				san_domains = $5,
				serial_number = $6,
				renewal_status = $7,
				last_error = $8,
				issued_at = $9,
				expires_at = $10,
				last_checked_at = $11,
				updated_at = NOW()
			WHERE id = $12
		`
		if _, err := tx.Exec(
			ctx, updateSQL,
			cert.Status, cert.Provider, cert.Issuer, cert.SubjectCommonName, cert.SANDomains,
			cert.SerialNumber, cert.RenewalStatus, cert.LastError, issuedArg, expiresArg, checkedArg, cert.ID,
		); err != nil {
			return nil, err
		}
	} else {
		const insertSQL = `
			INSERT INTO certificates (
				id, organization_id, domain_id, hostname, status, provider, issuer,
				subject_common_name, san_domains, serial_number, renewal_status, last_error,
				issued_at, expires_at, last_checked_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		`
		if _, err := tx.Exec(
			ctx, insertSQL,
			cert.ID, cert.OrganizationID, cert.DomainID, cert.Hostname, cert.Status, cert.Provider, cert.Issuer,
			cert.SubjectCommonName, cert.SANDomains, cert.SerialNumber, cert.RenewalStatus, cert.LastError,
			issuedArg, expiresArg, checkedArg,
		); err != nil {
			return nil, err
		}
	}

	expiryLabel := "Not issued"
	if cert.ExpiresAt != "" {
		expiryLabel = cert.ExpiresAt
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE domains SET certificate_status = $1, certificate_expiry = $2, updated_at = NOW() WHERE organization_id = $3 AND id = $4`,
		cert.Status, expiryLabel, cert.OrganizationID, cert.DomainID,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	cert.PrivateKeyStored = false
	return &cert, nil
}

func (s *PostgresStore) CreateDomainEvent(ctx context.Context, event models.DomainEvent) error {
	metaBytes, _ := json.Marshal(event.Metadata)
	if len(metaBytes) == 0 {
		metaBytes = []byte("{}")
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
		INSERT INTO domain_events (
			id, organization_id, domain_id, actor_id, actor_email, actor_role,
			event_type, status, message, metadata, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := s.pool.Exec(
		ctx,
		insertSQL,
		event.ID,
		event.OrganizationID,
		event.DomainID,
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

func (s *PostgresStore) ListDomainEvents(ctx context.Context, orgID, domainID string, page, pageSize int) ([]models.DomainEvent, int, error) {
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM domain_events WHERE organization_id = $1 AND domain_id = $2`, orgID, domainID).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	const listSQL = `
		SELECT
			id, organization_id, domain_id, COALESCE(actor_id, ''), actor_email, actor_role,
			event_type, status, message, metadata, created_at
		FROM domain_events
		WHERE organization_id = $1 AND domain_id = $2
		ORDER BY created_at DESC, id DESC
		LIMIT $3 OFFSET $4
	`
	rows, err := s.pool.Query(ctx, listSQL, orgID, domainID, pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]models.DomainEvent, 0)
	for rows.Next() {
		var ev models.DomainEvent
		var metaBytes []byte
		var createdAt time.Time
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.DomainID, &ev.ActorID, &ev.ActorEmail, &ev.ActorRole,
			&ev.EventType, &ev.Status, &ev.Message, &metaBytes, &createdAt,
		); err != nil {
			return nil, 0, err
		}
		if len(metaBytes) > 0 {
			_ = json.Unmarshal(metaBytes, &ev.Metadata)
		}
		ev.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		out = append(out, ev)
	}
	return out, total, rows.Err()
}
