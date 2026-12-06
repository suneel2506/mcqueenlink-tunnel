package services

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

type wsClientCounter interface {
	TotalClientCount() int
}

// checkRedisStatus inspects configured Redis connectivity without fabricating operational status.
func (s *ControlService) checkRedisStatus(ctx context.Context) (string, string) {
	if strings.TrimSpace(s.redisURL) == "" {
		return models.ComponentStatusNotConfigured, "REDIS_URL is not configured; control-plane uses in-process rate limiting and PostgreSQL state."
	}
	hostPort := strings.TrimSpace(s.redisURL)
	if strings.Contains(hostPort, "://") {
		if parsed, err := url.Parse(hostPort); err == nil && parsed.Host != "" {
			hostPort = parsed.Host
		}
	}
	if !strings.Contains(hostPort, ":") {
		hostPort += ":6379"
	}
	dialer := net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return models.ComponentStatusDegraded, fmt.Sprintf("Configured Redis endpoint %s is unreachable (%v).", hostPort, err)
	}
	_ = conn.Close()
	return models.ComponentStatusOperational, fmt.Sprintf("TCP reachability verified for configured Redis endpoint (%s).", hostPort)
}

// GetSystemHealthComponents returns truthful component-level infrastructure status without inventing relay/Redis health.
func (s *ControlService) GetSystemHealthComponents(ctx context.Context, orgID string) models.SystemHealthComponentsResponse {
	now := s.now()
	checkedAt := now.Format(time.RFC3339)

	// 1. Backend API
	apiComp := models.ComponentHealthItem{
		Key:       "backend_api",
		Name:      "Backend Control API",
		Status:    models.ComponentStatusOperational,
		Detail:    fmt.Sprintf("Control server responding cleanly (version %s, uptime %ds).", s.version, int64(now.Sub(s.startedAt).Seconds())),
		CheckedAt: checkedAt,
	}

	// 2. PostgreSQL Database
	dbComp := models.ComponentHealthItem{
		Key:       "postgresql",
		Name:      "PostgreSQL Database",
		Status:    models.ComponentStatusOperational,
		Detail:    "Primary control-plane store responded to live ping.",
		CheckedAt: checkedAt,
	}
	if s.store == nil {
		dbComp.Status = models.ComponentStatusNotConfigured
		dbComp.Detail = "Database store is not configured."
	} else if err := s.store.Ping(ctx); err != nil {
		dbComp.Status = models.ComponentStatusOffline
		dbComp.Detail = fmt.Sprintf("Database ping failed: %v", err)
	}

	// 3. Redis Cache / Distributed Rate Limiter
	redisStatus, redisDetail := s.checkRedisStatus(ctx)
	redisComp := models.ComponentHealthItem{
		Key:       "redis",
		Name:      "Redis",
		Status:    redisStatus,
		Detail:    redisDetail,
		CheckedAt: checkedAt,
	}

	// 4. WebSocket Hub
	wsStatus := models.ComponentStatusNotConfigured
	wsDetail := "WebSocket event hub is not mounted."
	if s.broadcaster != nil {
		wsStatus = models.ComponentStatusOperational
		if counter, ok := s.broadcaster.(wsClientCounter); ok {
			wsDetail = fmt.Sprintf("Tenant-scoped WebSocket hub operational (%d connected client(s) across active rooms).", counter.TotalClientCount())
		} else {
			wsDetail = "Tenant-scoped WebSocket hub operational."
		}
	}
	wsComp := models.ComponentHealthItem{
		Key:       "websocket",
		Name:      "WebSocket Event Hub",
		Status:    wsStatus,
		Detail:    wsDetail,
		CheckedAt: checkedAt,
	}

	// 5. Connector Fleet Status (truthfully computed from org connectors using 90s timeout)
	connComp := models.ComponentHealthItem{
		Key:       "connectors",
		Name:      "Connector Fleet",
		Status:    models.ComponentStatusUnknown,
		Detail:    "Sign in and select an organization to inspect connector heartbeat health.",
		CheckedAt: checkedAt,
	}
	if orgID != "" && s.store != nil {
		connectors, _, cErr := s.store.ListConnectors(ctx, orgID, models.ConnectorListFilter{Page: 1, PageSize: 500})
		if cErr != nil {
			connComp.Status = models.ComponentStatusUnknown
			connComp.Detail = "Unable to evaluate connector heartbeat telemetry."
		} else if len(connectors) == 0 {
			connComp.Status = models.ComponentStatusNotConfigured
			connComp.Detail = "No connectors registered yet in this organization."
		} else {
			online := 0
			offline := 0
			pending := 0
			for _, c := range connectors {
				ev := models.EvaluateConnectorHealth(c, now, s.heartbeatTimeout)
				switch ev.Status {
				case "Online":
					online++
				case "Offline":
					offline++
				case "Pending":
					pending++
				}
			}
			switch {
			case online == len(connectors):
				connComp.Status = models.ComponentStatusOperational
				connComp.Detail = fmt.Sprintf("All %d registered connector(s) verified Online within the %ds heartbeat window.", online, int(s.heartbeatTimeout.Seconds()))
			case online > 0:
				connComp.Status = models.ComponentStatusDegraded
				connComp.Detail = fmt.Sprintf("%d online, %d offline, %d pending verification.", online, offline, pending)
			case offline > 0:
				connComp.Status = models.ComponentStatusOffline
				connComp.Detail = fmt.Sprintf("0 online connectors (%d offline, %d pending).", offline, pending)
			default:
				connComp.Status = models.ComponentStatusNotConfigured
				connComp.Detail = fmt.Sprintf("%d registered connector(s) awaiting initial enrollment and heartbeat.", pending)
			}
		}
	}

	// 6. Public Edge Relay (Operational when a Phase 9 RelayRuntimeProvider is attached, Not configured otherwise)
	relayComp := models.ComponentHealthItem{
		Key:       "public_relay",
		Name:      "Public Edge Relay",
		Status:    models.ComponentStatusNotConfigured,
		Detail:    "Phase 9 networking engine implemented (mcqueenlink-relay & mcqueenlink-agent over TLS 1.3 framed transport). Start mcqueenlink-relay or attach an in-process relay runtime to accept live tunnel traffic.",
		CheckedAt: checkedAt,
	}
	if s.relayRuntime != nil {
		relayComp.Status = models.ComponentStatusOperational
		relayComp.Detail = fmt.Sprintf(
			"Phase 9 Public Relay active (agent TLS 1.3 listener %s, HTTP %s, %d connected connector session(s)).",
			s.relayRuntime.AgentAddr(),
			s.relayRuntime.HTTPAddr(),
			s.relayRuntime.ActiveSessionCount(),
		)
	}

	overall := models.ComponentStatusOperational
	if dbComp.Status == models.ComponentStatusOffline || apiComp.Status == models.ComponentStatusOffline {
		overall = models.ComponentStatusDegraded
	} else if redisComp.Status == models.ComponentStatusDegraded || connComp.Status == models.ComponentStatusDegraded || connComp.Status == models.ComponentStatusOffline {
		overall = models.ComponentStatusDegraded
	}

	return models.SystemHealthComponentsResponse{
		OverallStatus: overall,
		Service:       "mcqueenlink-control-api",
		Version:       s.version,
		Environment:   s.appEnv,
		UptimeSec:     int64(now.Sub(s.startedAt).Seconds()),
		Components: []models.ComponentHealthItem{
			apiComp,
			dbComp,
			redisComp,
			wsComp,
			connComp,
			relayComp,
		},
		CheckedAt: checkedAt,
	}
}

func summarizeTrafficRecords(recs []models.TrafficMeasurementRecord) (models.TrafficSummaryTotals, []models.TrafficSeriesPoint, []models.HTTPStatusBucket, []models.RequestMethodBucket, []models.GeoTrafficBucket) {
	if len(recs) == 0 {
		return models.TrafficSummaryTotals{
			Available:  false,
			DataSource: "relay_unavailable",
			Notice:     "Live HTTP/TCP request volume and bandwidth metrics are unavailable because the public relay has not reported traffic measurements for this window.",
		}, []models.TrafficSeriesPoint{}, []models.HTTPStatusBucket{}, []models.RequestMethodBucket{}, []models.GeoTrafficBucket{}
	}

	type bucketAgg struct {
		ts        time.Time
		requests  int64
		success   int64
		failed    int64
		bytesIn   int64
		bytesOut  int64
		durationS float64
	}
	buckets := make(map[string]*bucketAgg)
	var totals models.TrafficSummaryTotals
	totals.Available = true
	totals.DataSource = "relay_measurements"
	totals.Notice = "Aggregated from recorded relay telemetry buckets."

	var s2xx, s3xx, s4xx, s5xx int64
	var latSum int64
	var latCount int64
	methods := make(map[string]int64)
	geos := make(map[string]int64)

	for _, rec := range recs {
		totals.TotalRequests += rec.RequestCount
		totals.SuccessfulRequests += rec.SuccessCount
		totals.FailedRequests += rec.ErrorCount
		totals.BytesIn += rec.BytesIn
		totals.BytesOut += rec.BytesOut
		s2xx += rec.Status2xx
		s3xx += rec.Status3xx
		s4xx += rec.Status4xx
		s5xx += rec.Status5xx
		if rec.AvgLatencyMs > 0 {
			latSum += int64(rec.AvgLatencyMs)
			latCount++
		}
		for m, count := range rec.MethodCounts {
			if count > 0 {
				methods[strings.ToUpper(strings.TrimSpace(m))] += count
			}
		}
		for g, count := range rec.GeoCounts {
			if count > 0 {
				geos[strings.TrimSpace(g)] += count
			}
		}

		key := rec.BucketStart.UTC().Format(time.RFC3339)
		agg, ok := buckets[key]
		if !ok {
			dur := rec.BucketEnd.Sub(rec.BucketStart).Seconds()
			if dur <= 0 {
				dur = 3600
			}
			agg = &bucketAgg{ts: rec.BucketStart.UTC(), durationS: dur}
			buckets[key] = agg
		}
		agg.requests += rec.RequestCount
		agg.success += rec.SuccessCount
		agg.failed += rec.ErrorCount
		agg.bytesIn += rec.BytesIn
		agg.bytesOut += rec.BytesOut
	}

	totalBytes := totals.BytesIn + totals.BytesOut
	if totalBytes > 0 {
		totals.BandwidthGb = math.Round((float64(totalBytes)/(1024*1024*1024))*10000) / 10000
	}
	if totals.TotalRequests > 0 {
		totals.ErrorRatePercent = math.Round((float64(totals.FailedRequests)/float64(totals.TotalRequests)*100)*100) / 100
	}
	if latCount > 0 {
		totals.AverageLatencyMs = int(latSum / latCount)
	}

	series := make([]models.TrafficSeriesPoint, 0, len(buckets))
	for _, b := range buckets {
		inMbps := math.Round(((float64(b.bytesIn)*8)/b.durationS/1_000_000)*100) / 100
		outMbps := math.Round(((float64(b.bytesOut)*8)/b.durationS/1_000_000)*100) / 100
		series = append(series, models.TrafficSeriesPoint{
			Timestamp:          b.ts.Format(time.RFC3339),
			Time:               b.ts.Format("01-02 15:04"),
			Requests:           b.requests,
			SuccessfulRequests: b.success,
			FailedRequests:     b.failed,
			BytesIn:            b.bytesIn,
			BytesOut:           b.bytesOut,
			InboundMbps:        inMbps,
			OutboundMbps:       outMbps,
			Errors:             b.failed,
		})
	}
	sort.Slice(series, func(i, j int) bool { return series[i].Timestamp < series[j].Timestamp })

	statusDist := make([]models.HTTPStatusBucket, 0, 4)
	if s2xx+s3xx+s4xx+s5xx > 0 {
		statusDist = []models.HTTPStatusBucket{
			{Code: "2xx", Label: "2xx Success", Count: s2xx, Color: "#059669"},
			{Code: "3xx", Label: "3xx Redirect", Count: s3xx, Color: "#2563EB"},
			{Code: "4xx", Label: "4xx Client Error", Count: s4xx, Color: "#D97706"},
			{Code: "5xx", Label: "5xx Server Error", Count: s5xx, Color: "#DC2626"},
		}
	}

	methodDist := make([]models.RequestMethodBucket, 0, len(methods))
	for m, c := range methods {
		methodDist = append(methodDist, models.RequestMethodBucket{Method: m, Count: c})
	}
	sort.Slice(methodDist, func(i, j int) bool {
		if methodDist[i].Count == methodDist[j].Count {
			return methodDist[i].Method < methodDist[j].Method
		}
		return methodDist[i].Count > methodDist[j].Count
	})

	geoBuckets := make([]models.GeoTrafficBucket, 0, len(geos))
	for g, c := range geos {
		geoBuckets = append(geoBuckets, models.GeoTrafficBucket{Region: g, Requests: c})
	}
	sort.Slice(geoBuckets, func(i, j int) bool { return geoBuckets[i].Requests > geoBuckets[j].Requests })

	return totals, series, statusDist, methodDist, geoBuckets
}

// GetPhase8AnalyticsOverview aggregates real control-plane status, recent events, and recorded relay metrics cleanly.
func (s *ControlService) GetPhase8AnalyticsOverview(
	ctx context.Context,
	orgID, rangeParam, fromRaw, toRaw string,
) (*models.Phase8AnalyticsOverviewResponse, error) {
	now := s.now()
	tr, err := models.ResolveAnalyticsTimeRange(rangeParam, fromRaw, toRaw, now)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "range")
	}

	tunnels, _, err := s.store.ListTunnels(ctx, orgID, models.TunnelListFilter{Page: 1, PageSize: 500})
	if err != nil {
		return nil, apperrors.Internal("Failed to load tunnels for analytics.", err)
	}
	activeTunnels := 0
	for _, t := range tunnels {
		if (t.ObservedState == "Connected" || t.Status == "Connected") && t.Enabled {
			activeTunnels++
		}
	}

	connectors, _, err := s.store.ListConnectors(ctx, orgID, models.ConnectorListFilter{Page: 1, PageSize: 500})
	if err != nil {
		return nil, apperrors.Internal("Failed to load connectors for analytics.", err)
	}
	onlineConnectors := 0
	for _, c := range connectors {
		if models.EvaluateConnectorHealth(c, now, s.heartbeatTimeout).Status == "Online" {
			onlineConnectors++
		}
	}
	availability := 0.0
	if len(connectors) > 0 {
		availability = math.Round((float64(onlineConnectors)/float64(len(connectors))*100)*100) / 100
	}

	measurements, err := s.store.ListTrafficMeasurements(ctx, orgID, "", tr.From, tr.To)
	if err != nil {
		return nil, apperrors.Internal("Failed to query traffic measurements.", err)
	}
	totals, series, _, _, _ := summarizeTrafficRecords(measurements)

	fromPtr := tr.From
	toPtr := tr.To
	logs, totalEvents, err := s.store.ListLogs(ctx, orgID, models.LogListFilter{
		From:     &fromPtr,
		To:       &toPtr,
		Page:     1,
		PageSize: 12,
	})
	if err != nil {
		return nil, apperrors.Internal("Failed to load recent control-plane events.", err)
	}

	return &models.Phase8AnalyticsOverviewResponse{
		OrganizationID:          orgID,
		Range:                   tr,
		ActiveTunnels:           activeTunnels,
		TotalTunnels:            len(tunnels),
		ConnectedAgents:         onlineConnectors,
		TotalAgents:             len(connectors),
		OnlineConnectors:        onlineConnectors,
		TotalConnectors:         len(connectors),
		ConnectorAvailability:   availability,
		ControlPlaneEventsCount: totalEvents,
		TotalRequests24h:        totals.TotalRequests,
		BandwidthGb24h:          totals.BandwidthGb,
		FailedRequests24h:       totals.FailedRequests,
		AverageErrorRate:        totals.ErrorRatePercent,
		AverageLatencyMs:        totals.AverageLatencyMs,
		ServerUptimeSec:         int64(now.Sub(s.startedAt).Seconds()),
		RelayTraffic:            totals,
		RequestTrends:           series,
		TrafficTrends:           series,
		RecentEvents:            logs,
		GeneratedAt:             now.Format(time.RFC3339),
	}, nil
}

// GetTrafficAnalytics computes bounded time-series, status/method distributions, and per-tunnel usage from real relay rows.
func (s *ControlService) GetTrafficAnalytics(
	ctx context.Context,
	orgID, tunnelID, rangeParam, fromRaw, toRaw string,
) (*models.TrafficAnalyticsResponse, error) {
	now := s.now()
	tr, err := models.ResolveAnalyticsTimeRange(rangeParam, fromRaw, toRaw, now)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "range")
	}

	cleanedTunnelID := strings.TrimSpace(tunnelID)
	if cleanedTunnelID != "" {
		if _, gErr := s.store.GetTunnel(ctx, orgID, cleanedTunnelID); gErr != nil {
			if errors.Is(gErr, repositories.ErrNotFound) {
				return nil, apperrors.NotFound("Tunnel not found in this organization.")
			}
			return nil, apperrors.Internal("Failed to verify tunnel.", gErr)
		}
	}

	tunnels, _, err := s.store.ListTunnels(ctx, orgID, models.TunnelListFilter{Page: 1, PageSize: 500})
	if err != nil {
		return nil, apperrors.Internal("Failed to list tunnels.", err)
	}

	measurements, err := s.store.ListTrafficMeasurements(ctx, orgID, cleanedTunnelID, tr.From, tr.To)
	if err != nil {
		return nil, apperrors.Internal("Failed to query traffic measurements.", err)
	}

	totals, series, statusDist, methodDist, geoBuckets := summarizeTrafficRecords(measurements)

	// Per-tunnel aggregation strictly from recorded traffic measurements.
	type tunnelAgg struct {
		req   int64
		succ  int64
		err   int64
		bIn   int64
		bOut  int64
		found bool
	}
	byTunnel := make(map[string]*tunnelAgg)
	for _, rec := range measurements {
		if rec.TunnelID == "" {
			continue
		}
		agg, ok := byTunnel[rec.TunnelID]
		if !ok {
			agg = &tunnelAgg{found: true}
			byTunnel[rec.TunnelID] = agg
		}
		agg.req += rec.RequestCount
		agg.succ += rec.SuccessCount
		agg.err += rec.ErrorCount
		agg.bIn += rec.BytesIn
		agg.bOut += rec.BytesOut
	}

	perTunnel := make([]models.TunnelTrafficSummary, 0, len(tunnels))
	for _, t := range tunnels {
		if cleanedTunnelID != "" && t.ID != cleanedTunnelID {
			continue
		}
		item := models.TunnelTrafficSummary{
			TunnelID:      t.ID,
			TunnelName:    t.Name,
			Hostname:      t.Hostname,
			Protocol:      t.Protocol,
			DesiredState:  t.DesiredState,
			ObservedState: t.ObservedState,
			ConnectorID:   t.ConnectorID,
			ConnectorName: t.ConnectorName,
		}
		if agg, ok := byTunnel[t.ID]; ok && agg.found {
			item.TelemetryAvailable = true
			item.Requests = agg.req
			item.SuccessfulRequests = agg.succ
			item.FailedRequests = agg.err
			item.BytesIn = agg.bIn
			item.BytesOut = agg.bOut
			item.BandwidthGb = math.Round((float64(agg.bIn+agg.bOut)/(1024*1024*1024))*10000) / 10000
			if agg.req > 0 {
				item.ErrorRatePercent = math.Round((float64(agg.err)/float64(agg.req)*100)*100) / 100
			}
		}
		perTunnel = append(perTunnel, item)
	}

	resp := &models.TrafficAnalyticsResponse{
		OrganizationID:     orgID,
		Range:              tr,
		TunnelID:           cleanedTunnelID,
		Summary:            totals,
		Series:             series,
		StatusDistribution: statusDist,
		MethodDistribution: methodDist,
		PerTunnelUsage:     perTunnel,
		OrganizationUsage: map[string]any{
			"organizationId":    orgID,
			"configuredTunnels": len(tunnels),
			"measuredRequests":  totals.TotalRequests,
			"measuredBytesIn":   totals.BytesIn,
			"measuredBytesOut":  totals.BytesOut,
			"bandwidthGb":       totals.BandwidthGb,
			"telemetryAvailable": totals.Available,
		},
		GeneratedAt: now.Format(time.RFC3339),
	}

	if len(geoBuckets) > 0 {
		resp.GeoAnalytics.Available = true
		resp.GeoAnalytics.Source = "relay_geoip"
		resp.GeoAnalytics.Notice = "Derived from relay GeoIP request headers."
		resp.GeoAnalytics.Regions = geoBuckets
	} else {
		resp.GeoAnalytics.Available = false
		resp.GeoAnalytics.Source = "unavailable"
		resp.GeoAnalytics.Notice = "Geographic analytics are unavailable because neither public relay ingress nor trusted GeoIP enrichment is enabled yet."
		resp.GeoAnalytics.Regions = []models.GeoTrafficBucket{}
	}

	return resp, nil
}

// GetTunnelAnalytics returns per-tunnel status & recorded traffic analytics for GET /api/v1/analytics/tunnels.
func (s *ControlService) GetTunnelAnalytics(
	ctx context.Context,
	orgID, rangeParam, fromRaw, toRaw string,
) (*models.TunnelAnalyticsResponse, error) {
	traffic, err := s.GetTrafficAnalytics(ctx, orgID, "", rangeParam, fromRaw, toRaw)
	if err != nil {
		return nil, err
	}

	active := 0
	for _, t := range traffic.PerTunnelUsage {
		if t.ObservedState == "Connected" {
			active++
		}
	}
	state := "unavailable"
	notice := "Per-tunnel request and bandwidth measurements await Phase 9 public relay traffic reporting."
	if traffic.Summary.Available {
		state = "available"
		notice = "Per-tunnel metrics derived from recorded traffic_measurements."
	}

	return &models.TunnelAnalyticsResponse{
		OrganizationID: orgID,
		Range:          traffic.Range,
		TelemetryState: state,
		Notice:         notice,
		TotalTunnels:   len(traffic.PerTunnelUsage),
		ActiveTunnels:  active,
		Tunnels:        traffic.PerTunnelUsage,
		GeneratedAt:    traffic.GeneratedAt,
	}, nil
}

// GetConnectorMonitoring returns truthful connector fleet health, 90s heartbeat freshness, and transition history.
// Never invents CPU, memory, or interface throughput statistics.
func (s *ControlService) GetConnectorMonitoring(
	ctx context.Context,
	orgID, rangeParam, fromRaw, toRaw string,
) (*models.ConnectorMonitoringResponse, error) {
	now := s.now()
	tr, err := models.ResolveAnalyticsTimeRange(rangeParam, fromRaw, toRaw, now)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "range")
	}

	connectors, _, err := s.store.ListConnectors(ctx, orgID, models.ConnectorListFilter{Page: 1, PageSize: 500})
	if err != nil {
		return nil, apperrors.Internal("Failed to load connectors.", err)
	}

	history, err := s.store.ListConnectorHeartbeatHistory(ctx, orgID, "", tr.From, tr.To, 200)
	if err != nil {
		return nil, apperrors.Internal("Failed to load connector heartbeat history.", err)
	}

	type connStats struct {
		offline int
		reconn  int
		hbCount int
	}
	byConn := make(map[string]*connStats)
	totalOfflineTransitions := 0
	totalReconnections := 0

	for _, rec := range history {
		st, ok := byConn[rec.ConnectorID]
		if !ok {
			st = &connStats{}
			byConn[rec.ConnectorID] = st
		}
		switch rec.EventKind {
		case "offline_transition":
			st.offline++
			totalOfflineTransitions++
		case "reconnected":
			st.reconn++
			totalReconnections++
			st.hbCount++
		case "heartbeat":
			st.hbCount++
		}
	}

	timeoutSec := int(s.heartbeatTimeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = 90
	}

	onlineCount := 0
	offlineCount := 0
	pendingCount := 0
	revokedCount := 0

	items := make([]models.ConnectorMonitoringItem, 0, len(connectors))
	for _, rawConn := range connectors {
		c := models.EvaluateConnectorHealth(rawConn, now, s.heartbeatTimeout)
		switch c.Status {
		case "Online":
			onlineCount++
		case "Offline":
			offlineCount++
		case "Pending":
			pendingCount++
		case "Revoked":
			revokedCount++
		}

		st := byConn[c.ID]
		offTransitions := 0
		reconnEvents := 0
		hbCount := 0
		if st != nil {
			offTransitions = st.offline
			reconnEvents = st.reconn
			hbCount = st.hbCount
		}
		// If the connector transitioned to Offline via elapsed 90s timeout and no offline_transition row has been logged yet, count honestly.
		if c.Status == "Offline" && offTransitions == 0 && c.LastHeartbeatAt != "" {
			offTransitions = 1
			totalOfflineTransitions++
		}

		items = append(items, models.ConnectorMonitoringItem{
			ConnectorID:        c.ID,
			Name:               c.Name,
			OS:                 c.OS,
			Arch:               c.Arch,
			Platform:           c.Platform,
			Version:            c.Version,
			Status:             c.Status,
			Hostname:           c.Hostname,
			IPAddress:          c.IPAddress,
			AssignedTunnels:    c.AssignedTunnels,
			HeartbeatTimeout:   timeoutSec,
			LastHeartbeatAt:    c.LastHeartbeatAt,
			LastSeen:           c.LastSeen,
			OfflineTransitions: offTransitions,
			ReconnectionEvents: reconnEvents,
			HeartbeatCount:     hbCount,
		})
	}

	availability := 0.0
	if len(connectors) > 0 {
		availability = math.Round((float64(onlineCount)/float64(len(connectors))*100)*100) / 100
	}

	return &models.ConnectorMonitoringResponse{
		OrganizationID:      orgID,
		Range:               tr,
		HeartbeatTimeoutSec: timeoutSec,
		TotalConnectors:     len(connectors),
		OnlineConnectors:    onlineCount,
		OfflineConnectors:   offlineCount,
		PendingConnectors:   pendingCount,
		RevokedConnectors:   revokedCount,
		AvailabilityPercent: availability,
		Connectors:          items,
		HeartbeatHistory:    history,
		OfflineTransitions:  totalOfflineTransitions,
		ReconnectionEvents:  totalReconnections,
		ResourceStatsNotice: "Host CPU, memory, and interface throughput metrics are unavailable until connector system-resource telemetry reporting is enabled.",
		GeneratedAt:         now.Format(time.RFC3339),
	}, nil
}

// GetLogEntry fetches a single redacted log entry scoped strictly to orgID.
func (s *ControlService) GetLogEntry(ctx context.Context, orgID, logID string) (*models.LogEntry, error) {
	if strings.TrimSpace(logID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Log entry ID is required.", "id")
	}
	entry, err := s.store.GetLogEntry(ctx, orgID, logID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Log entry not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load log entry.", err)
	}
	return entry, nil
}

// ListLogsExtended validates severity, category, and date filters before querying org-scoped structured logs.
func (s *ControlService) ListLogsExtended(
	ctx context.Context,
	orgID, levelRaw, categoryRaw, tunnelID, connectorID, search, fromRaw, toRaw string,
	page, pageSize int,
) ([]models.LogEntry, apperrors.Pagination, error) {
	level, err := models.ValidateLogLevel(levelRaw)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Validation(err.Error(), "level")
	}
	category, err := models.ValidateLogCategory(categoryRaw)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Validation(err.Error(), "category")
	}

	var fromPtr, toPtr *time.Time
	if strings.TrimSpace(fromRaw) != "" || strings.TrimSpace(toRaw) != "" {
		rangeKey := "custom"
		if strings.TrimSpace(fromRaw) == "" {
			// If only 'to' is supplied, use a default 90-day window ending at 'to' or resolve cleanly.
			now := s.now()
			defaultFrom := now.Add(-models.MaxAnalyticsRangeDays * 24 * time.Hour)
			fromRaw = defaultFrom.Format(time.RFC3339)
		}
		tr, rErr := models.ResolveAnalyticsTimeRange(rangeKey, fromRaw, toRaw, s.now())
		if rErr != nil {
			return nil, apperrors.Pagination{}, apperrors.Validation(rErr.Error(), "from")
		}
		fromPtr = &tr.From
		toPtr = &tr.To
	}

	return s.ListLogs(ctx, orgID, models.LogListFilter{
		Level:       level,
		Category:    category,
		TunnelID:    strings.TrimSpace(tunnelID),
		ConnectorID: strings.TrimSpace(connectorID),
		Search:      strings.TrimSpace(search),
		From:        fromPtr,
		To:          toPtr,
		Page:        page,
		PageSize:    pageSize,
	})
}
