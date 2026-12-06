package models

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ============================================================================
// Phase 8 Analytics, Logs Explorer, Connector Monitoring & System Health Models
// ============================================================================

// Canonical log categories for Logs Explorer.
const (
	LogCategoryAuthentication = "authentication"
	LogCategoryOrganization   = "organization"
	LogCategoryTunnel         = "tunnel"
	LogCategoryConnector      = "connector"
	LogCategoryDomainDNS      = "domain_dns"
	LogCategorySecurity       = "security"
	LogCategoryAPI            = "api"
	LogCategorySystem         = "system"
)

// Canonical truthful component health statuses.
const (
	ComponentStatusOperational   = "Operational"
	ComponentStatusDegraded      = "Degraded"
	ComponentStatusOffline       = "Offline"
	ComponentStatusNotConfigured = "Not configured"
	ComponentStatusUnknown       = "Unknown"
)

// MaxAnalyticsRangeDays caps custom date range queries so aggregations stay bounded.
const MaxAnalyticsRangeDays = 90

var (
	mqlSecretPattern    = regexp.MustCompile(`mql_(?:tok|enr|agt)_[A-Za-z0-9_\-]+`)
	jwtPattern          = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
	bearerHeaderPattern = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	pemBlockPattern     = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	kvSecretPattern     = regexp.MustCompile(`(?i)\b(password|passwd|secret|api_?key|private_?key|access_?token|refresh_?token|enrollment_?token|agent_?token|client_?secret|cookie|set-cookie)\s*([:=])\s*([^\s,;]+)`)
)

// ValidateLogCategory normalizes optional category filters for /api/v1/logs.
func ValidateLogCategory(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || trimmed == "all" {
		return "", nil
	}
	switch trimmed {
	case LogCategoryAuthentication, "auth":
		return LogCategoryAuthentication, nil
	case LogCategoryOrganization, "org", "organization_activity":
		return LogCategoryOrganization, nil
	case LogCategoryTunnel, "tunnel_lifecycle":
		return LogCategoryTunnel, nil
	case LogCategoryConnector, "connector_lifecycle":
		return LogCategoryConnector, nil
	case LogCategoryDomainDNS, "domain", "dns":
		return LogCategoryDomainDNS, nil
	case LogCategorySecurity, "security_events":
		return LogCategorySecurity, nil
	case LogCategoryAPI, "api_events":
		return LogCategoryAPI, nil
	case LogCategorySystem, "system_events":
		return LogCategorySystem, nil
	default:
		return "", fmt.Errorf("invalid log category %q", raw)
	}
}

// ValidateLogLevel normalizes optional severity levels for /api/v1/logs.
func ValidateLogLevel(raw string) (string, error) {
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	if trimmed == "" || trimmed == "ALL" {
		return "", nil
	}
	switch trimmed {
	case "INFO", "WARN", "ERROR", "DEBUG":
		return trimmed, nil
	default:
		return "", fmt.Errorf("invalid log severity %q: must be INFO, WARN, ERROR, or DEBUG", raw)
	}
}

// RedactSensitiveText strips credentials, tokens, JWTs, PEM private keys, and secrets from log text.
func RedactSensitiveText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	out := pemBlockPattern.ReplaceAllString(raw, "[REDACTED_PRIVATE_KEY]")
	out = mqlSecretPattern.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = jwtPattern.ReplaceAllString(out, "[REDACTED_JWT]")
	out = bearerHeaderPattern.ReplaceAllString(out, "${1}[REDACTED]")
	out = kvSecretPattern.ReplaceAllString(out, "${1}${2}[REDACTED]")
	return out
}

func isSensitiveMetadataKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	// Non-secret prefix indicators (e.g. tokenPrefix) are explicitly safe identifiers.
	if strings.HasSuffix(k, "prefix") || k == "publickeyid" {
		return false
	}
	sensitiveFragments := []string{
		"password", "passwd", "secret", "token", "plaintext",
		"privatekey", "private_key", "credential", "hash",
		"cookie", "authorization", "jwt", "apikey", "api_key",
	}
	for _, frag := range sensitiveFragments {
		if strings.Contains(k, frag) {
			return true
		}
	}
	return false
}

// RedactMetadata deep-clones and redacts secret keys/values from structured metadata maps.
func RedactMetadata(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveMetadataKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		switch typed := v.(type) {
		case string:
			out[k] = RedactSensitiveText(typed)
		case map[string]any:
			out[k] = RedactMetadata(typed)
		default:
			out[k] = v
		}
	}
	return out
}

// SanitizeLogEntry returns a redacted copy of LogEntry before persistence or serialization.
func SanitizeLogEntry(entry LogEntry) LogEntry {
	entry.Message = RedactSensitiveText(entry.Message)
	entry.Metadata = RedactMetadata(entry.Metadata)
	if entry.Category == "" {
		entry.Category = LogCategorySystem
	}
	if entry.Level == "" {
		entry.Level = "INFO"
	}
	if entry.Component == "" {
		entry.Component = "control-api"
	}
	return entry
}

// AnalyticsTimeRange resolves supported presets (1h, 24h, 7d, 30d, custom) with bounded duration.
type AnalyticsTimeRange struct {
	RangeKey string    `json:"rangeKey"`
	From     time.Time `json:"-"`
	To       time.Time `json:"-"`
	FromISO  string    `json:"from"`
	ToISO    string    `json:"to"`
}

// ResolveAnalyticsTimeRange parses preset or custom date filters within a bounded 90-day window.
func ResolveAnalyticsTimeRange(rangeParam, fromRaw, toRaw string, now time.Time) (AnalyticsTimeRange, error) {
	nowUTC := now.UTC()
	rk := strings.ToLower(strings.TrimSpace(rangeParam))
	if rk == "" {
		if strings.TrimSpace(fromRaw) != "" || strings.TrimSpace(toRaw) != "" {
			rk = "custom"
		} else {
			rk = "24h"
		}
	}

	var from, to time.Time
	switch rk {
	case "1h", "hour":
		rk = "1h"
		to = nowUTC
		from = nowUTC.Add(-1 * time.Hour)
	case "24h", "1d", "day":
		rk = "24h"
		to = nowUTC
		from = nowUTC.Add(-24 * time.Hour)
	case "7d", "week":
		rk = "7d"
		to = nowUTC
		from = nowUTC.Add(-7 * 24 * time.Hour)
	case "30d", "month":
		rk = "30d"
		to = nowUTC
		from = nowUTC.Add(-30 * 24 * time.Hour)
	case "custom":
		rk = "custom"
		parsedFrom, err := parseFlexibleTime(fromRaw)
		if err != nil {
			return AnalyticsTimeRange{}, fmt.Errorf("custom range requires a valid 'from' RFC3339 or YYYY-MM-DD date")
		}
		if strings.TrimSpace(toRaw) == "" {
			to = nowUTC
		} else {
			parsedTo, err := parseFlexibleEndTime(toRaw)
			if err != nil {
				return AnalyticsTimeRange{}, fmt.Errorf("invalid 'to' timestamp; expected RFC3339 or YYYY-MM-DD")
			}
			to = parsedTo
		}
		from = parsedFrom
		if to.Before(from) {
			return AnalyticsTimeRange{}, fmt.Errorf("'to' timestamp must not be earlier than 'from'")
		}
		if to.Sub(from) > MaxAnalyticsRangeDays*24*time.Hour {
			return AnalyticsTimeRange{}, fmt.Errorf("date range cannot exceed %d days", MaxAnalyticsRangeDays)
		}
	default:
		return AnalyticsTimeRange{}, fmt.Errorf("unsupported time range %q: use 1h, 24h, 7d, 30d, or custom", rangeParam)
	}

	return AnalyticsTimeRange{
		RangeKey: rk,
		From:     from,
		To:       to,
		FromISO:  from.Format(time.RFC3339),
		ToISO:    to.Format(time.RFC3339),
	}, nil
}

func parseFlexibleTime(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	if t, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", trimmed); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}

func parseFlexibleEndTime(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if t, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", trimmed); err == nil {
		return t.UTC().Add(23*time.Hour + 59*time.Minute + 59*time.Second), nil
	}
	return time.Time{}, fmt.Errorf("invalid end timestamp")
}

// TrafficMeasurementRecord represents a single relay-reported time-bucketed telemetry row.
type TrafficMeasurementRecord struct {
	ID             string
	OrganizationID string
	TunnelID       string
	BucketStart    time.Time
	BucketEnd      time.Time
	RequestCount   int64
	SuccessCount   int64
	ErrorCount     int64
	BytesIn        int64
	BytesOut       int64
	Status2xx      int64
	Status3xx      int64
	Status4xx      int64
	Status5xx      int64
	MethodCounts   map[string]int64
	GeoCounts      map[string]int64
	AvgLatencyMs   int
	Source         string
	CreatedAt      time.Time
}

// ConnectorHeartbeatRecord records an agent heartbeat or status transition event (truthful telemetry only).
type ConnectorHeartbeatRecord struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	ConnectorID    string `json:"connectorId"`
	ConnectorName  string `json:"connectorName,omitempty"`
	Status         string `json:"status"`
	PreviousStatus string `json:"previousStatus,omitempty"`
	EventKind      string `json:"eventKind"` // heartbeat | offline_transition | reconnected | enrolled | revoked
	Version        string `json:"version,omitempty"`
	OS             string `json:"os,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	SourceIP       string `json:"sourceIp,omitempty"`
	RecordedAt     string `json:"recordedAt"`
}

// TrafficSeriesPoint represents one aggregated bucket returned by analytics/traffic APIs.
type TrafficSeriesPoint struct {
	Timestamp         string  `json:"timestamp"`
	Time              string  `json:"time"`
	Requests          int64   `json:"requests"`
	SuccessfulRequests int64  `json:"successfulRequests"`
	FailedRequests    int64   `json:"failedRequests"`
	BytesIn           int64   `json:"bytesIn"`
	BytesOut          int64   `json:"bytesOut"`
	InboundMbps       float64 `json:"inboundMbps"`
	OutboundMbps      float64 `json:"outboundMbps"`
	Errors            int64   `json:"errors"`
}

// HTTPStatusBucket holds aggregated status class counts when relay telemetry exists.
type HTTPStatusBucket struct {
	Code  string `json:"code"`
	Label string `json:"label"`
	Count int64  `json:"count"`
	Color string `json:"color"`
}

// RequestMethodBucket holds aggregated HTTP method counts when relay telemetry exists.
type RequestMethodBucket struct {
	Method string `json:"method"`
	Count  int64  `json:"count"`
}

// GeoTrafficBucket holds aggregated country/region counts when trustworthy relay GeoIP data exists.
type GeoTrafficBucket struct {
	Region   string `json:"region"`
	Requests int64  `json:"requests"`
}

// TrafficSummaryTotals holds bounded period totals computed exclusively from real traffic_measurements.
type TrafficSummaryTotals struct {
	Available          bool    `json:"available"`
	DataSource         string  `json:"dataSource"` // "relay_measurements" or "relay_unavailable"
	TotalRequests      int64   `json:"totalRequests"`
	SuccessfulRequests int64   `json:"successfulRequests"`
	FailedRequests     int64   `json:"failedRequests"`
	BytesIn            int64   `json:"bytesIn"`
	BytesOut           int64   `json:"bytesOut"`
	BandwidthGb        float64 `json:"bandwidthGb"`
	ErrorRatePercent   float64 `json:"errorRatePercent"`
	AverageLatencyMs   int     `json:"averageLatencyMs"`
	Notice             string  `json:"notice"`
}

// Phase8AnalyticsOverviewResponse serves GET /api/v1/analytics/overview with strict source separation
// while preserving Phase 1-7 OverviewAnalytics fields for backward compatibility.
type Phase8AnalyticsOverviewResponse struct {
	OrganizationID          string               `json:"organizationId"`
	Range                   AnalyticsTimeRange   `json:"range"`
	ActiveTunnels           int                  `json:"activeTunnels"`
	TotalTunnels            int                  `json:"totalTunnels"`
	ConnectedAgents         int                  `json:"connectedAgents"`
	TotalAgents             int                  `json:"totalAgents"`
	OnlineConnectors        int                  `json:"onlineConnectors"`
	TotalConnectors         int                  `json:"totalConnectors"`
	ConnectorAvailability   float64              `json:"connectorAvailability"`
	ControlPlaneEventsCount int                  `json:"controlPlaneEventsCount"`
	TotalRequests24h        int64                `json:"totalRequests24h"`
	BandwidthGb24h          float64              `json:"bandwidthGb24h"`
	FailedRequests24h       int64                `json:"failedRequests24h"`
	AverageErrorRate        float64              `json:"averageErrorRate"`
	AverageLatencyMs        int                  `json:"averageLatencyMs"`
	ServerUptimeSec         int64                `json:"serverUptimeSec"`
	RelayTraffic            TrafficSummaryTotals `json:"relayTraffic"`
	RequestTrends           []TrafficSeriesPoint `json:"requestTrends"`
	TrafficTrends           []TrafficSeriesPoint `json:"trafficTrends"`
	RecentEvents            []LogEntry           `json:"recentEvents"`
	GeneratedAt             string               `json:"generatedAt"`
}

// TunnelTrafficSummary reports per-tunnel lifecycle state + relay telemetry availability.
type TunnelTrafficSummary struct {
	TunnelID           string  `json:"tunnelId"`
	TunnelName         string  `json:"tunnelName"`
	Hostname           string  `json:"hostname"`
	Protocol           string  `json:"protocol"`
	DesiredState       string  `json:"desiredState"`
	ObservedState      string  `json:"observedState"`
	ConnectorID        string  `json:"connectorId,omitempty"`
	ConnectorName      string  `json:"connectorName,omitempty"`
	Requests           int64   `json:"requests"`
	SuccessfulRequests int64   `json:"successfulRequests"`
	FailedRequests     int64   `json:"failedRequests"`
	BytesIn            int64   `json:"bytesIn"`
	BytesOut           int64   `json:"bytesOut"`
	BandwidthGb        float64 `json:"bandwidthGb"`
	ErrorRatePercent   float64 `json:"errorRatePercent"`
	TelemetryAvailable bool    `json:"telemetryAvailable"`
}

// TrafficAnalyticsResponse serves GET /api/v1/analytics/traffic.
type TrafficAnalyticsResponse struct {
	OrganizationID     string                 `json:"organizationId"`
	Range              AnalyticsTimeRange     `json:"range"`
	TunnelID           string                 `json:"tunnelId,omitempty"`
	Summary            TrafficSummaryTotals   `json:"summary"`
	Series             []TrafficSeriesPoint   `json:"series"`
	StatusDistribution []HTTPStatusBucket     `json:"statusDistribution"`
	MethodDistribution []RequestMethodBucket  `json:"methodDistribution"`
	PerTunnelUsage     []TunnelTrafficSummary `json:"perTunnelUsage"`
	OrganizationUsage  map[string]any         `json:"organizationUsage"`
	GeoAnalytics       struct {
		Available bool               `json:"available"`
		Source    string             `json:"source"`
		Notice    string             `json:"notice"`
		Regions   []GeoTrafficBucket `json:"regions"`
	} `json:"geoAnalytics"`
	GeneratedAt string `json:"generatedAt"`
}

// TunnelAnalyticsResponse serves GET /api/v1/analytics/tunnels.
type TunnelAnalyticsResponse struct {
	OrganizationID string                 `json:"organizationId"`
	Range          AnalyticsTimeRange     `json:"range"`
	TelemetryState string                 `json:"telemetryState"` // "available" | "unavailable"
	Notice         string                 `json:"notice"`
	TotalTunnels   int                    `json:"totalTunnels"`
	ActiveTunnels  int                    `json:"activeTunnels"`
	Tunnels        []TunnelTrafficSummary `json:"tunnels"`
	GeneratedAt    string                 `json:"generatedAt"`
}

// ConnectorMonitoringItem holds non-fabricated heartbeat, OS, version, and transition stats per connector.
type ConnectorMonitoringItem struct {
	ConnectorID        string `json:"connectorId"`
	Name               string `json:"name"`
	OS                 string `json:"os"`
	Arch               string `json:"arch"`
	Platform           string `json:"platform"`
	Version            string `json:"version"`
	Status             string `json:"status"`
	Hostname           string `json:"hostname,omitempty"`
	IPAddress          string `json:"ipAddress,omitempty"`
	AssignedTunnels    int    `json:"assignedTunnels"`
	HeartbeatTimeout   int    `json:"heartbeatTimeoutSec"`
	LastHeartbeatAt    string `json:"lastHeartbeatAt,omitempty"`
	LastSeen           string `json:"lastSeen"`
	OfflineTransitions int    `json:"offlineTransitions"`
	ReconnectionEvents int    `json:"reconnectionEvents"`
	HeartbeatCount     int    `json:"heartbeatCount"`
}

// ConnectorMonitoringResponse serves GET /api/v1/analytics/connectors.
type ConnectorMonitoringResponse struct {
	OrganizationID       string                     `json:"organizationId"`
	Range                AnalyticsTimeRange         `json:"range"`
	HeartbeatTimeoutSec  int                        `json:"heartbeatTimeoutSec"`
	TotalConnectors      int                        `json:"totalConnectors"`
	OnlineConnectors     int                        `json:"onlineConnectors"`
	OfflineConnectors    int                        `json:"offlineConnectors"`
	PendingConnectors    int                        `json:"pendingConnectors"`
	RevokedConnectors    int                        `json:"revokedConnectors"`
	AvailabilityPercent  float64                    `json:"availabilityPercent"`
	Connectors           []ConnectorMonitoringItem  `json:"connectors"`
	HeartbeatHistory     []ConnectorHeartbeatRecord `json:"heartbeatHistory"`
	OfflineTransitions   int                        `json:"offlineTransitions"`
	ReconnectionEvents   int                        `json:"reconnectionEvents"`
	ResourceStatsNotice  string                     `json:"resourceStatsNotice"`
	GeneratedAt          string                     `json:"generatedAt"`
}

// ComponentHealthItem represents one infrastructure component in GET /api/v1/health/components.
type ComponentHealthItem struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Status    string `json:"status"` // Operational | Degraded | Offline | Not configured | Unknown
	Detail    string `json:"detail"`
	CheckedAt string `json:"checkedAt"`
}

// SystemHealthComponentsResponse serves GET /api/v1/health/components.
type SystemHealthComponentsResponse struct {
	OverallStatus string                `json:"overallStatus"`
	Service       string                `json:"service"`
	Version       string                `json:"version"`
	Environment   string                `json:"environment"`
	UptimeSec     int64                 `json:"uptimeSec"`
	Components    []ComponentHealthItem `json:"components"`
	CheckedAt     string                `json:"checkedAt"`
}
