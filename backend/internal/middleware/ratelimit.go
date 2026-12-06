package middleware

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
)

// RateLimiter provides thread-safe sliding-window rate limiting for authentication
// and Control Plane API protection.
type RateLimiter struct {
	mu          sync.Mutex
	limit       int
	window      time.Duration
	trustedNets []*net.IPNet
	buckets     map[string][]time.Time
	lastGC      time.Time
}

// NewRateLimiter creates a sliding-window limiter allowing up to limit requests per window.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	if limit <= 0 {
		limit = 20
	}
	if window <= 0 {
		window = time.Minute
	}
	return &RateLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string][]time.Time),
		lastGC:  time.Now().UTC(),
	}
}

// SetTrustedProxyNets attaches parsed trusted proxy CIDRs for client IP resolution.
func (rl *RateLimiter) SetTrustedProxyNets(nets []*net.IPNet) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.trustedNets = nets
}

func (rl *RateLimiter) clientIP(r *http.Request) string {
	rl.mu.Lock()
	nets := rl.trustedNets
	rl.mu.Unlock()
	return ExtractTrustedClientIP(r, nets)
}

// Allow checks and records an event for key. If rate limited, returns allowed=false and retryAfter seconds.
func (rl *RateLimiter) Allow(key string, now time.Time) (bool, int) {
	return rl.AllowDynamic(key, rl.limit, rl.window, now)
}

// AllowDynamic checks and records an event for key with an explicit limit and window duration.
func (rl *RateLimiter) AllowDynamic(key string, limit int, window time.Duration, now time.Time) (bool, int) {
	if limit <= 0 {
		limit = rl.limit
	}
	if window <= 0 {
		window = rl.window
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	cutoff := now.Add(-window)

	// Periodic cleanup to keep memory bounded under high IP churn.
	if now.Sub(rl.lastGC) > rl.window*2 {
		for k, timestamps := range rl.buckets {
			pruned := pruneTimestamps(timestamps, now.Add(-24*time.Hour))
			if len(pruned) == 0 {
				delete(rl.buckets, k)
			} else {
				rl.buckets[k] = pruned
			}
		}
		rl.lastGC = now
	}

	pruned := pruneTimestamps(rl.buckets[key], cutoff)
	if len(pruned) >= limit {
		rl.buckets[key] = pruned
		retryAfter := int(math.Ceil(pruned[0].Add(window).Sub(now).Seconds()))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return false, retryAfter
	}

	rl.buckets[key] = append(pruned, now)
	return true, 0
}

// LimitByIP wraps an HTTP handler with per-IP sliding-window rate limiting.
func (rl *RateLimiter) LimitByIP(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := scope + ":" + rl.clientIP(r)
		allowed, retryAfter := rl.Allow(key, time.Now().UTC())
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			apperrors.WriteError(
				w,
				RequestIDFromContext(r.Context()),
				apperrors.TooManyRequests("Too many requests. Please wait before trying again."),
			)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func pruneTimestamps(items []time.Time, cutoff time.Time) []time.Time {
	if len(items) == 0 {
		return nil
	}
	idx := 0
	for idx < len(items) && !items[idx].After(cutoff) {
		idx++
	}
	if idx == 0 {
		return items
	}
	return append([]time.Time(nil), items[idx:]...)
}
