package repositories

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

// ListLogs returns filtered, redacted, bounded logs scoped strictly to orgID.
func (m *MemoryStore) ListLogs(_ context.Context, orgID string, filter models.LogListFilter) ([]models.LogEntry, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(filter.Search))
	cat := strings.ToLower(strings.TrimSpace(filter.Category))
	lvl := strings.ToUpper(strings.TrimSpace(filter.Level))
	tunnelID := strings.TrimSpace(filter.TunnelID)
	connectorID := strings.TrimSpace(filter.ConnectorID)

	filtered := make([]models.LogEntry, 0)
	for _, raw := range m.Logs {
		if raw.OrganizationID != orgID {
			continue
		}
		l := models.SanitizeLogEntry(raw)
		if l.TunnelName == "" && l.TunnelID != "" {
			if t, ok := m.Tunnels[l.TunnelID]; ok && t.OrganizationID == orgID {
				l.TunnelName = t.Name
			}
		}
		if l.ConnectorName == "" && l.ConnectorID != "" {
			if c, ok := m.Connectors[l.ConnectorID]; ok && c.OrganizationID == orgID {
				l.ConnectorName = c.Name
			}
		}

		if lvl != "" && lvl != "ALL" && !strings.EqualFold(l.Level, lvl) {
			continue
		}
		if cat != "" && cat != "all" && !strings.EqualFold(l.Category, cat) {
			continue
		}
		if tunnelID != "" && l.TunnelID != tunnelID {
			continue
		}
		if connectorID != "" && l.ConnectorID != connectorID {
			continue
		}
		if filter.From != nil || filter.To != nil {
			ts, err := time.Parse(time.RFC3339, l.Timestamp)
			if err == nil {
				if filter.From != nil && ts.Before(filter.From.UTC()) {
					continue
				}
				if filter.To != nil && ts.After(filter.To.UTC()) {
					continue
				}
			}
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(l.Message), q) &&
			!strings.Contains(strings.ToLower(l.CorrelationID), q) &&
			!strings.Contains(strings.ToLower(l.Component), q) &&
			!strings.Contains(strings.ToLower(l.Category), q) &&
			!strings.Contains(strings.ToLower(l.Action), q) &&
			!strings.Contains(strings.ToLower(l.ActorEmail), q) &&
			!strings.Contains(strings.ToLower(l.TunnelName), q) &&
			!strings.Contains(strings.ToLower(l.ConnectorName), q) {
			continue
		}
		filtered = append(filtered, l)
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].Timestamp > filtered[j].Timestamp
	})

	total := len(filtered)
	start, end := sliceWindow(total, filter.Page, filter.PageSize)
	return filtered[start:end], total, nil
}

// GetLogEntry returns a single redacted log entry belonging strictly to orgID.
func (m *MemoryStore) GetLogEntry(_ context.Context, orgID, logID string) (*models.LogEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, raw := range m.Logs {
		if raw.OrganizationID == orgID && raw.ID == logID {
			l := models.SanitizeLogEntry(raw)
			if l.TunnelName == "" && l.TunnelID != "" {
				if t, ok := m.Tunnels[l.TunnelID]; ok && t.OrganizationID == orgID {
					l.TunnelName = t.Name
				}
			}
			if l.ConnectorName == "" && l.ConnectorID != "" {
				if c, ok := m.Connectors[l.ConnectorID]; ok && c.OrganizationID == orgID {
					l.ConnectorName = c.Name
				}
			}
			return &l, nil
		}
	}
	return nil, ErrNotFound
}

// CreateLogEntry redacts and stores a structured log entry.
func (m *MemoryStore) CreateLogEntry(_ context.Context, entry models.LogEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sanitized := models.SanitizeLogEntry(entry)
	if sanitized.Timestamp == "" {
		sanitized.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	m.Logs = append([]models.LogEntry{sanitized}, m.Logs...)
	return nil
}

func (m *MemoryStore) GetOverviewAnalytics(_ context.Context, orgID string) (*models.OverviewAnalytics, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now().UTC()
	cutoff := now.Add(-24 * time.Hour)
	out := &models.OverviewAnalytics{
		OrganizationID: orgID,
		GeneratedAt:    now.Format(time.RFC3339),
	}

	for _, t := range m.Tunnels {
		if t.OrganizationID != orgID {
			continue
		}
		out.TotalTunnels++
		if (t.Status == "Connected" || t.ObservedState == "Connected") && t.Enabled {
			out.ActiveTunnels++
		}
	}
	for _, c := range m.Connectors {
		if c.OrganizationID != orgID {
			continue
		}
		out.TotalAgents++
		if models.EvaluateConnectorHealth(c, now, 90*time.Second).Status == "Online" {
			out.ConnectedAgents++
		}
	}

	// Only sum actual recorded relay traffic measurements from the last 24h (never fabricate live traffic).
	var totalBytes int64
	var latSum int64
	var latCount int64
	for _, rec := range m.TrafficMeasurements {
		if rec.OrganizationID != orgID || rec.BucketStart.Before(cutoff) {
			continue
		}
		out.TotalRequests24h += rec.RequestCount
		out.FailedRequests24h += rec.ErrorCount
		totalBytes += rec.BytesIn + rec.BytesOut
		if rec.AvgLatencyMs > 0 {
			latSum += int64(rec.AvgLatencyMs)
			latCount++
		}
	}
	if totalBytes > 0 {
		out.BandwidthGb24h = math.Round((float64(totalBytes)/(1024*1024*1024))*10000) / 10000
	}
	if out.TotalRequests24h > 0 {
		out.AverageErrorRate = math.Round((float64(out.FailedRequests24h)/float64(out.TotalRequests24h)*100)*100) / 100
	}
	if latCount > 0 {
		out.AverageLatencyMs = int(latSum / latCount)
	}
	return out, nil
}

func (m *MemoryStore) ListTrafficMeasurements(_ context.Context, orgID, tunnelID string, from, to time.Time) ([]models.TrafficMeasurementRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	tid := strings.TrimSpace(tunnelID)
	out := make([]models.TrafficMeasurementRecord, 0)
	for _, rec := range m.TrafficMeasurements {
		if rec.OrganizationID != orgID {
			continue
		}
		if tid != "" && rec.TunnelID != tid {
			continue
		}
		if !from.IsZero() && rec.BucketStart.Before(from.UTC()) {
			continue
		}
		if !to.IsZero() && rec.BucketStart.After(to.UTC()) {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].BucketStart.Before(out[j].BucketStart)
	})
	return out, nil
}

func (m *MemoryStore) CreateTrafficMeasurement(_ context.Context, rec models.TrafficMeasurementRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("tm_%d", time.Now().UnixNano())
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Source == "" {
		rec.Source = "relay"
	}
	m.TrafficMeasurements = append(m.TrafficMeasurements, rec)
	return nil
}

func (m *MemoryStore) CreateConnectorHeartbeatRecord(_ context.Context, rec models.ConnectorHeartbeatRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("chb_%d", time.Now().UnixNano())
	}
	if rec.RecordedAt == "" {
		rec.RecordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	m.ConnectorHeartbeats = append([]models.ConnectorHeartbeatRecord{rec}, m.ConnectorHeartbeats...)
	return nil
}

func (m *MemoryStore) ListConnectorHeartbeatHistory(_ context.Context, orgID, connectorID string, from, to time.Time, limit int) ([]models.ConnectorHeartbeatRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if limit <= 0 || limit > 200 {
		limit = 50
	}
	cid := strings.TrimSpace(connectorID)
	out := make([]models.ConnectorHeartbeatRecord, 0)
	for _, rec := range m.ConnectorHeartbeats {
		if rec.OrganizationID != orgID {
			continue
		}
		if cid != "" && rec.ConnectorID != cid {
			continue
		}
		if t, err := time.Parse(time.RFC3339, rec.RecordedAt); err == nil {
			if !from.IsZero() && t.Before(from.UTC()) {
				continue
			}
			if !to.IsZero() && t.After(to.UTC()) {
				continue
			}
		}
		cp := rec
		if cp.ConnectorName == "" {
			if c, ok := m.Connectors[cp.ConnectorID]; ok && c.OrganizationID == orgID {
				cp.ConnectorName = c.Name
			}
		}
		out = append(out, cp)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}
