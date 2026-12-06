package repositories

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func (s *PostgresStore) ListLogs(ctx context.Context, orgID string, filter models.LogListFilter) ([]models.LogEntry, int, error) {
	where := []string{"l.organization_id = $1"}
	args := []any{orgID}
	argIdx := 2

	if filter.Level != "" && !strings.EqualFold(filter.Level, "ALL") {
		where = append(where, fmt.Sprintf("l.level = $%d", argIdx))
		args = append(args, strings.ToUpper(strings.TrimSpace(filter.Level)))
		argIdx++
	}
	if filter.Category != "" && !strings.EqualFold(filter.Category, "all") {
		where = append(where, fmt.Sprintf("l.category = $%d", argIdx))
		args = append(args, strings.ToLower(strings.TrimSpace(filter.Category)))
		argIdx++
	}
	if strings.TrimSpace(filter.TunnelID) != "" {
		where = append(where, fmt.Sprintf("l.tunnel_id = $%d", argIdx))
		args = append(args, strings.TrimSpace(filter.TunnelID))
		argIdx++
	}
	if strings.TrimSpace(filter.ConnectorID) != "" {
		where = append(where, fmt.Sprintf("l.connector_id = $%d", argIdx))
		args = append(args, strings.TrimSpace(filter.ConnectorID))
		argIdx++
	}
	if filter.From != nil {
		where = append(where, fmt.Sprintf("l.created_at >= $%d", argIdx))
		args = append(args, filter.From.UTC())
		argIdx++
	}
	if filter.To != nil {
		where = append(where, fmt.Sprintf("l.created_at <= $%d", argIdx))
		args = append(args, filter.To.UTC())
		argIdx++
	}
	if strings.TrimSpace(filter.Search) != "" {
		pattern := "%" + strings.ToLower(strings.TrimSpace(filter.Search)) + "%"
		where = append(where, fmt.Sprintf(`(
			LOWER(l.message) LIKE $%d OR
			LOWER(l.correlation_id) LIKE $%d OR
			LOWER(l.component) LIKE $%d OR
			LOWER(l.category) LIKE $%d OR
			LOWER(l.action) LIKE $%d OR
			LOWER(l.actor_email) LIKE $%d OR
			LOWER(COALESCE(t.name, '')) LIKE $%d OR
			LOWER(COALESCE(c.name, '')) LIKE $%d
		)`, argIdx, argIdx, argIdx, argIdx, argIdx, argIdx, argIdx, argIdx))
		args = append(args, pattern)
		argIdx++
	}

	whereClause := strings.Join(where, " AND ")
	var total int
	countSQL := `
		SELECT COUNT(*)
		FROM structured_logs l
		LEFT JOIN tunnels t ON t.id = l.tunnel_id AND t.organization_id = l.organization_id
		LEFT JOIN connectors c ON c.id = l.connector_id AND c.organization_id = l.organization_id
		WHERE ` + whereClause
	if err := s.pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (filter.Page - 1) * filter.PageSize
	listArgs := append(append([]any{}, args...), filter.PageSize, offset)
	listSQL := fmt.Sprintf(`
		SELECT
			l.id, l.organization_id,
			COALESCE(l.tunnel_id, ''), COALESCE(t.name, ''),
			COALESCE(l.connector_id, ''), COALESCE(c.name, ''),
			COALESCE(l.actor_id, ''), COALESCE(l.actor_email, ''), COALESCE(l.source_ip, ''),
			COALESCE(l.category, 'system'), COALESCE(l.action, ''),
			l.created_at, l.level, l.component, l.correlation_id, l.message, l.metadata
		FROM structured_logs l
		LEFT JOIN tunnels t ON t.id = l.tunnel_id AND t.organization_id = l.organization_id
		LEFT JOIN connectors c ON c.id = l.connector_id AND c.organization_id = l.organization_id
		WHERE %s
		ORDER BY l.created_at DESC
		LIMIT $%d OFFSET $%d
	`, whereClause, argIdx, argIdx+1)

	rows, err := s.pool.Query(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]models.LogEntry, 0)
	for rows.Next() {
		entry, scanErr := scanLogEntryRow(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		out = append(out, models.SanitizeLogEntry(entry))
	}
	return out, total, rows.Err()
}

func (s *PostgresStore) GetLogEntry(ctx context.Context, orgID, logID string) (*models.LogEntry, error) {
	const query = `
		SELECT
			l.id, l.organization_id,
			COALESCE(l.tunnel_id, ''), COALESCE(t.name, ''),
			COALESCE(l.connector_id, ''), COALESCE(c.name, ''),
			COALESCE(l.actor_id, ''), COALESCE(l.actor_email, ''), COALESCE(l.source_ip, ''),
			COALESCE(l.category, 'system'), COALESCE(l.action, ''),
			l.created_at, l.level, l.component, l.correlation_id, l.message, l.metadata
		FROM structured_logs l
		LEFT JOIN tunnels t ON t.id = l.tunnel_id AND t.organization_id = l.organization_id
		LEFT JOIN connectors c ON c.id = l.connector_id AND c.organization_id = l.organization_id
		WHERE l.organization_id = $1 AND l.id = $2
		LIMIT 1
	`
	row := s.pool.QueryRow(ctx, query, orgID, logID)
	entry, err := scanLogEntryRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	sanitized := models.SanitizeLogEntry(entry)
	return &sanitized, nil
}

func scanLogEntryRow(row pgx.Row) (models.LogEntry, error) {
	var entry models.LogEntry
	var createdAt time.Time
	var metaBytes []byte
	if err := row.Scan(
		&entry.ID,
		&entry.OrganizationID,
		&entry.TunnelID,
		&entry.TunnelName,
		&entry.ConnectorID,
		&entry.ConnectorName,
		&entry.ActorID,
		&entry.ActorEmail,
		&entry.SourceIP,
		&entry.Category,
		&entry.Action,
		&createdAt,
		&entry.Level,
		&entry.Component,
		&entry.CorrelationID,
		&entry.Message,
		&metaBytes,
	); err != nil {
		return entry, err
	}
	entry.Timestamp = createdAt.UTC().Format(time.RFC3339)
	if len(metaBytes) > 0 {
		var meta map[string]any
		if err := json.Unmarshal(metaBytes, &meta); err == nil && len(meta) > 0 {
			entry.Metadata = meta
		}
	}
	return entry, nil
}

func (s *PostgresStore) CreateLogEntry(ctx context.Context, entry models.LogEntry) error {
	sanitized := models.SanitizeLogEntry(entry)

	var tunnelArg, connectorArg, actorArg any
	if strings.TrimSpace(sanitized.TunnelID) != "" {
		tunnelArg = strings.TrimSpace(sanitized.TunnelID)
	}
	if strings.TrimSpace(sanitized.ConnectorID) != "" {
		connectorArg = strings.TrimSpace(sanitized.ConnectorID)
	}
	if strings.TrimSpace(sanitized.ActorID) != "" {
		actorArg = strings.TrimSpace(sanitized.ActorID)
	}
	createdAt := time.Now().UTC()
	if parsed, err := time.Parse(time.RFC3339, sanitized.Timestamp); err == nil {
		createdAt = parsed.UTC()
	}

	metaBytes := []byte("{}")
	if len(sanitized.Metadata) > 0 {
		if encoded, err := json.Marshal(sanitized.Metadata); err == nil {
			metaBytes = encoded
		}
	}

	const query = `
		INSERT INTO structured_logs (
			id, organization_id, tunnel_id, connector_id, actor_id, actor_email,
			source_ip, category, action, level, component, correlation_id, message, metadata, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`
	_, err := s.pool.Exec(
		ctx,
		query,
		sanitized.ID,
		sanitized.OrganizationID,
		tunnelArg,
		connectorArg,
		actorArg,
		sanitized.ActorEmail,
		sanitized.SourceIP,
		sanitized.Category,
		sanitized.Action,
		sanitized.Level,
		sanitized.Component,
		sanitized.CorrelationID,
		sanitized.Message,
		metaBytes,
		createdAt,
	)
	return err
}

func (s *PostgresStore) GetOverviewAnalytics(ctx context.Context, orgID string) (*models.OverviewAnalytics, error) {
	res := &models.OverviewAnalytics{
		OrganizationID: orgID,
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	const tunnelAgg = `
		SELECT
			COUNT(*) AS total_tunnels,
			COUNT(*) FILTER (WHERE status = 'Connected' AND enabled = TRUE) AS active_tunnels
		FROM tunnels
		WHERE organization_id = $1
	`
	if err := s.pool.QueryRow(ctx, tunnelAgg, orgID).Scan(&res.TotalTunnels, &res.ActiveTunnels); err != nil {
		return nil, err
	}

	const agentAgg = `
		SELECT
			COUNT(*) AS total_agents,
			COUNT(*) FILTER (
				WHERE status = 'Online'
				  AND last_heartbeat_at IS NOT NULL
				  AND last_heartbeat_at >= NOW() - INTERVAL '90 seconds'
			) AS connected_agents
		FROM connectors
		WHERE organization_id = $1
	`
	if err := s.pool.QueryRow(ctx, agentAgg, orgID).Scan(&res.TotalAgents, &res.ConnectedAgents); err != nil {
		return nil, err
	}

	// Only sum actual relay-recorded traffic measurements from the last 24h.
	const trafficAgg = `
		SELECT
			COALESCE(SUM(request_count), 0),
			COALESCE(SUM(error_count), 0),
			COALESCE(SUM(bytes_in + bytes_out), 0),
			COALESCE(ROUND(AVG(NULLIF(avg_latency_ms, 0)))::INT, 0)
		FROM traffic_measurements
		WHERE organization_id = $1 AND bucket_start >= NOW() - INTERVAL '24 hours'
	`
	var totalBytes int64
	if err := s.pool.QueryRow(ctx, trafficAgg, orgID).Scan(
		&res.TotalRequests24h,
		&res.FailedRequests24h,
		&totalBytes,
		&res.AverageLatencyMs,
	); err != nil {
		return nil, err
	}
	if totalBytes > 0 {
		res.BandwidthGb24h = math.Round((float64(totalBytes)/(1024*1024*1024))*10000) / 10000
	}
	if res.TotalRequests24h > 0 {
		res.AverageErrorRate = math.Round((float64(res.FailedRequests24h)/float64(res.TotalRequests24h)*100)*100) / 100
	}

	return res, nil
}

func (s *PostgresStore) ListTrafficMeasurements(ctx context.Context, orgID, tunnelID string, from, to time.Time) ([]models.TrafficMeasurementRecord, error) {
	where := []string{"organization_id = $1"}
	args := []any{orgID}
	argIdx := 2

	if strings.TrimSpace(tunnelID) != "" {
		where = append(where, fmt.Sprintf("tunnel_id = $%d", argIdx))
		args = append(args, strings.TrimSpace(tunnelID))
		argIdx++
	}
	if !from.IsZero() {
		where = append(where, fmt.Sprintf("bucket_start >= $%d", argIdx))
		args = append(args, from.UTC())
		argIdx++
	}
	if !to.IsZero() {
		where = append(where, fmt.Sprintf("bucket_start <= $%d", argIdx))
		args = append(args, to.UTC())
		argIdx++
	}

	query := fmt.Sprintf(`
		SELECT
			id, organization_id, COALESCE(tunnel_id, ''), bucket_start, bucket_end,
			request_count, success_count, error_count, bytes_in, bytes_out,
			status_2xx, status_3xx, status_4xx, status_5xx,
			method_counts, geo_counts, avg_latency_ms, source, created_at
		FROM traffic_measurements
		WHERE %s
		ORDER BY bucket_start ASC
		LIMIT 2000
	`, strings.Join(where, " AND "))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.TrafficMeasurementRecord, 0)
	for rows.Next() {
		var rec models.TrafficMeasurementRecord
		var methodBytes, geoBytes []byte
		if err := rows.Scan(
			&rec.ID, &rec.OrganizationID, &rec.TunnelID, &rec.BucketStart, &rec.BucketEnd,
			&rec.RequestCount, &rec.SuccessCount, &rec.ErrorCount, &rec.BytesIn, &rec.BytesOut,
			&rec.Status2xx, &rec.Status3xx, &rec.Status4xx, &rec.Status5xx,
			&methodBytes, &geoBytes, &rec.AvgLatencyMs, &rec.Source, &rec.CreatedAt,
		); err != nil {
			return nil, err
		}
		if len(methodBytes) > 0 {
			_ = json.Unmarshal(methodBytes, &rec.MethodCounts)
		}
		if len(geoBytes) > 0 {
			_ = json.Unmarshal(geoBytes, &rec.GeoCounts)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateTrafficMeasurement(ctx context.Context, rec models.TrafficMeasurementRecord) error {
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("tm_%d", time.Now().UnixNano())
	}
	if rec.Source == "" {
		rec.Source = "relay"
	}
	var tunnelArg any
	if strings.TrimSpace(rec.TunnelID) != "" {
		tunnelArg = strings.TrimSpace(rec.TunnelID)
	}
	methodBytes := []byte("{}")
	if len(rec.MethodCounts) > 0 {
		if encoded, err := json.Marshal(rec.MethodCounts); err == nil {
			methodBytes = encoded
		}
	}
	geoBytes := []byte("{}")
	if len(rec.GeoCounts) > 0 {
		if encoded, err := json.Marshal(rec.GeoCounts); err == nil {
			geoBytes = encoded
		}
	}
	const query = `
		INSERT INTO traffic_measurements (
			id, organization_id, tunnel_id, bucket_start, bucket_end,
			request_count, success_count, error_count, bytes_in, bytes_out,
			status_2xx, status_3xx, status_4xx, status_5xx,
			method_counts, geo_counts, avg_latency_ms, source
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
	`
	_, err := s.pool.Exec(
		ctx,
		query,
		rec.ID, rec.OrganizationID, tunnelArg, rec.BucketStart.UTC(), rec.BucketEnd.UTC(),
		rec.RequestCount, rec.SuccessCount, rec.ErrorCount, rec.BytesIn, rec.BytesOut,
		rec.Status2xx, rec.Status3xx, rec.Status4xx, rec.Status5xx,
		methodBytes, geoBytes, rec.AvgLatencyMs, rec.Source,
	)
	return err
}

func (s *PostgresStore) CreateConnectorHeartbeatRecord(ctx context.Context, rec models.ConnectorHeartbeatRecord) error {
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("chb_%d", time.Now().UnixNano())
	}
	recordedAt := time.Now().UTC()
	if parsed, err := time.Parse(time.RFC3339, rec.RecordedAt); err == nil {
		recordedAt = parsed.UTC()
	}
	if rec.EventKind == "" {
		rec.EventKind = "heartbeat"
	}
	const query = `
		INSERT INTO connector_heartbeat_history (
			id, organization_id, connector_id, status, previous_status, event_kind,
			version, os, hostname, source_ip, recorded_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := s.pool.Exec(
		ctx,
		query,
		rec.ID, rec.OrganizationID, rec.ConnectorID, rec.Status, rec.PreviousStatus, rec.EventKind,
		rec.Version, rec.OS, rec.Hostname, rec.SourceIP, recordedAt,
	)
	return err
}

func (s *PostgresStore) ListConnectorHeartbeatHistory(ctx context.Context, orgID, connectorID string, from, to time.Time, limit int) ([]models.ConnectorHeartbeatRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"h.organization_id = $1"}
	args := []any{orgID}
	argIdx := 2

	if strings.TrimSpace(connectorID) != "" {
		where = append(where, fmt.Sprintf("h.connector_id = $%d", argIdx))
		args = append(args, strings.TrimSpace(connectorID))
		argIdx++
	}
	if !from.IsZero() {
		where = append(where, fmt.Sprintf("h.recorded_at >= $%d", argIdx))
		args = append(args, from.UTC())
		argIdx++
	}
	if !to.IsZero() {
		where = append(where, fmt.Sprintf("h.recorded_at <= $%d", argIdx))
		args = append(args, to.UTC())
		argIdx++
	}
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT
			h.id, h.organization_id, h.connector_id, COALESCE(c.name, ''),
			h.status, h.previous_status, h.event_kind,
			h.version, h.os, h.hostname, h.source_ip, h.recorded_at
		FROM connector_heartbeat_history h
		LEFT JOIN connectors c ON c.id = h.connector_id AND c.organization_id = h.organization_id
		WHERE %s
		ORDER BY h.recorded_at DESC
		LIMIT $%d
	`, strings.Join(where, " AND "), argIdx)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.ConnectorHeartbeatRecord, 0)
	for rows.Next() {
		var rec models.ConnectorHeartbeatRecord
		var recordedAt time.Time
		if err := rows.Scan(
			&rec.ID, &rec.OrganizationID, &rec.ConnectorID, &rec.ConnectorName,
			&rec.Status, &rec.PreviousStatus, &rec.EventKind,
			&rec.Version, &rec.OS, &rec.Hostname, &rec.SourceIP, &recordedAt,
		); err != nil {
			return nil, err
		}
		rec.RecordedAt = recordedAt.UTC().Format(time.RFC3339)
		out = append(out, rec)
	}
	return out, rows.Err()
}
