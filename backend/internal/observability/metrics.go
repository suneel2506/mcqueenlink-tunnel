package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

// RelayMetricsSnapshot exposes real-time operational and resource counters from the Public Relay.
type RelayMetricsSnapshot struct {
	RelayID                 string           `json:"relayId"`
	TransportMode           string           `json:"transportMode"`
	QUICProductionActive    bool             `json:"quicProductionActive"`
	ActiveConnectorSessions int              `json:"activeConnectorSessions"`
	MaxTotalSessions        int              `json:"maxTotalSessions"`
	ActiveTunnelRoutes      int              `json:"activeTunnelRoutes"`
	ActiveWebSocketStreams  int              `json:"activeWebSocketStreams"`
	InFlightRequests        int              `json:"inFlightRequests"`
	MaxConcurrentRequests   int              `json:"maxConcurrentRequests"`
	TotalRequests           int64            `json:"totalRequests"`
	SuccessfulRequests      int64            `json:"successfulRequests"`
	FailedRequests          int64            `json:"failedRequests"`
	Status2xx               int64            `json:"status2xx"`
	Status3xx               int64            `json:"status3xx"`
	Status4xx               int64            `json:"status4xx"`
	Status5xx               int64            `json:"status5xx"`
	BytesIn                 int64            `json:"bytesIn"`
	BytesOut                int64            `json:"bytesOut"`
	AverageLatencyMs        int              `json:"averageLatencyMs"`
	AuthFailures            int64            `json:"authFailures"`
	PolicyDenials           int64            `json:"policyDenials"`
	RateLimitDrops          int64            `json:"rateLimitDrops"`
	BackpressureRejections  int64            `json:"backpressureRejections"`
	HeartbeatTimeouts       int64            `json:"heartbeatTimeouts"`
	Goroutines              int              `json:"goroutines"`
	HeapAllocBytes          uint64           `json:"heapAllocBytes"`
	HeapSysBytes            uint64           `json:"heapSysBytes"`
	MethodCounts            map[string]int64 `json:"methodCounts"`
	StartedAt               string           `json:"startedAt"`
	LastRequestAt           string           `json:"lastRequestAt,omitempty"`
}

// Collector aggregates real data-plane metrics and writes TrafficMeasurementRecords into repositories.Store.
type Collector struct {
	mu                      sync.RWMutex
	relayID                 string
	transportMode           string
	quicActive              bool
	store                   repositories.Store
	startedAt               time.Time
	lastRequestAt           time.Time
	activeConnectorSessions int
	maxTotalSessions        int
	activeTunnelRoutes      int
	activeWSStreams         int
	inFlightRequests        int
	maxConcurrentRequests   int
	totalRequests           int64
	successfulRequests      int64
	failedRequests          int64
	status2xx               int64
	status3xx               int64
	status4xx               int64
	status5xx               int64
	bytesIn                 int64
	bytesOut                int64
	latencySumMs            int64
	latencyCount            int64
	authFailures            int64
	policyDenials           int64
	rateLimitDrops          int64
	backpressureRejections  int64
	heartbeatTimeouts       int64
	methodCounts            map[string]int64
}

// NewCollector creates a real telemetry collector linked to store (optional if running standalone).
func NewCollector(relayID, transportMode string, quicActive bool, store repositories.Store) *Collector {
	if strings.TrimSpace(relayID) == "" {
		relayID = "rly_" + randomShortHex()
	}
	return &Collector{
		relayID:       relayID,
		transportMode: transportMode,
		quicActive:    quicActive,
		store:         store,
		startedAt:     time.Now().UTC(),
		methodCounts:  make(map[string]int64),
	}
}

func randomShortHex() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// SetResourceLimits records configured capacity limits for observability reporting.
func (c *Collector) SetResourceLimits(maxTotalSessions, maxConcurrentRequests int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxTotalSessions = maxTotalSessions
	c.maxConcurrentRequests = maxConcurrentRequests
}

// SetActiveCounts updates current gauge values for active connector sessions and configured tunnel routes.
func (c *Collector) SetActiveCounts(connectorSessions, tunnelRoutes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeConnectorSessions = connectorSessions
	c.activeTunnelRoutes = tunnelRoutes
}

// AdjustInFlightRequests increments or decrements the in-flight request gauge.
func (c *Collector) AdjustInFlightRequests(delta int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inFlightRequests += delta
	if c.inFlightRequests < 0 {
		c.inFlightRequests = 0
	}
}

// AdjustWebSocketStreams increments or decrements the active WebSocket stream gauge.
func (c *Collector) AdjustWebSocketStreams(delta int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeWSStreams += delta
	if c.activeWSStreams < 0 {
		c.activeWSStreams = 0
	}
}

// RecordAuthFailure increments the connector authentication failure counter.
func (c *Collector) RecordAuthFailure() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.authFailures++
}

// RecordPolicyDenial increments the security policy denial counter.
func (c *Collector) RecordPolicyDenial() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.policyDenials++
}

// RecordRateLimitDrop increments the HTTP 429 rate-limit drop counter.
func (c *Collector) RecordRateLimitDrop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rateLimitDrops++
}

// RecordBackpressureRejection increments the HTTP 503 backpressure rejection counter.
func (c *Collector) RecordBackpressureRejection() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.backpressureRejections++
}

// RecordHeartbeatTimeout increments the dead-session heartbeat timeout eviction counter.
func (c *Collector) RecordHeartbeatTimeout() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.heartbeatTimeouts++
}

// RecordRequest records a real proxied HTTP or WebSocket request in memory and persists a TrafficMeasurementRecord to Store.
func (c *Collector) RecordRequest(
	ctx context.Context,
	orgID, tunnelID, method string,
	statusCode int,
	bytesIn, bytesOut, latencyMs int64,
	now time.Time,
) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	if normMethod == "" {
		normMethod = "GET"
	}

	var s2xx, s3xx, s4xx, s5xx int64
	var success, failed int64
	switch {
	case statusCode >= 200 && statusCode < 300:
		s2xx = 1
		success = 1
	case statusCode >= 300 && statusCode < 400:
		s3xx = 1
		success = 1
	case statusCode >= 400 && statusCode < 500:
		s4xx = 1
		failed = 1
	default:
		s5xx = 1
		failed = 1
	}

	c.mu.Lock()
	c.totalRequests++
	c.successfulRequests += success
	c.failedRequests += failed
	c.status2xx += s2xx
	c.status3xx += s3xx
	c.status4xx += s4xx
	c.status5xx += s5xx
	c.bytesIn += bytesIn
	c.bytesOut += bytesOut
	if latencyMs >= 0 {
		c.latencySumMs += latencyMs
		c.latencyCount++
	}
	c.methodCounts[normMethod]++
	c.lastRequestAt = now
	c.mu.Unlock()

	if c.store != nil && strings.TrimSpace(orgID) != "" {
		bucketStart := now.Truncate(time.Minute)
		bucketEnd := bucketStart.Add(time.Minute)
		rec := models.TrafficMeasurementRecord{
			ID:             "tm_" + randomShortHex(),
			OrganizationID: orgID,
			TunnelID:       tunnelID,
			BucketStart:    bucketStart,
			BucketEnd:      bucketEnd,
			RequestCount:   1,
			SuccessCount:   success,
			ErrorCount:     failed,
			BytesIn:        bytesIn,
			BytesOut:       bytesOut,
			AvgLatencyMs:   int(latencyMs),
			Status2xx:      s2xx,
			Status3xx:      s3xx,
			Status4xx:      s4xx,
			Status5xx:      s5xx,
			MethodCounts:   map[string]int64{normMethod: 1},
			GeoCounts:      map[string]int64{},
			CreatedAt:      now,
		}
		_ = c.store.CreateTrafficMeasurement(ctx, rec)
	}
}

// Snapshot returns a thread-safe copy of current relay metrics including runtime memory and goroutine gauges.
func (c *Collector) Snapshot() RelayMetricsSnapshot {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	goroutines := runtime.NumGoroutine()

	c.mu.RLock()
	defer c.mu.RUnlock()

	methods := make(map[string]int64, len(c.methodCounts))
	for k, v := range c.methodCounts {
		methods[k] = v
	}
	avgLat := 0
	if c.latencyCount > 0 {
		avgLat = int(c.latencySumMs / c.latencyCount)
	}
	lastReq := ""
	if !c.lastRequestAt.IsZero() {
		lastReq = c.lastRequestAt.Format(time.RFC3339)
	}

	return RelayMetricsSnapshot{
		RelayID:                 c.relayID,
		TransportMode:           c.transportMode,
		QUICProductionActive:    c.quicActive,
		ActiveConnectorSessions: c.activeConnectorSessions,
		MaxTotalSessions:        c.maxTotalSessions,
		ActiveTunnelRoutes:      c.activeTunnelRoutes,
		ActiveWebSocketStreams:  c.activeWSStreams,
		InFlightRequests:        c.inFlightRequests,
		MaxConcurrentRequests:   c.maxConcurrentRequests,
		TotalRequests:           c.totalRequests,
		SuccessfulRequests:      c.successfulRequests,
		FailedRequests:          c.failedRequests,
		Status2xx:               c.status2xx,
		Status3xx:               c.status3xx,
		Status4xx:               c.status4xx,
		Status5xx:               c.status5xx,
		BytesIn:                 c.bytesIn,
		BytesOut:                c.bytesOut,
		AverageLatencyMs:        avgLat,
		AuthFailures:            c.authFailures,
		PolicyDenials:           c.policyDenials,
		RateLimitDrops:          c.rateLimitDrops,
		BackpressureRejections:  c.backpressureRejections,
		HeartbeatTimeouts:       c.heartbeatTimeouts,
		Goroutines:              goroutines,
		HeapAllocBytes:          memStats.HeapAlloc,
		HeapSysBytes:            memStats.HeapSys,
		MethodCounts:            methods,
		StartedAt:               c.startedAt.Format(time.RFC3339),
		LastRequestAt:           lastReq,
	}
}
