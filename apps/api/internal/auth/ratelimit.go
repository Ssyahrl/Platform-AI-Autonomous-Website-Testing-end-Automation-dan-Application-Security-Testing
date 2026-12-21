package auth

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxLoginFailures is the maximum number of failed login attempts
	// permitted per (client IP, normalized email) within DefaultLoginFailureWindow
	// before subsequent attempts are rejected with HTTP 429.
	DefaultMaxLoginFailures = 5
	// DefaultLoginFailureWindow is the rolling window over which login failures are tracked.
	DefaultLoginFailureWindow = 15 * time.Minute
	maxTrackedRateLimitKeys   = 10000
)

type failureRecord struct {
	timestamps []time.Time
	lastSeen   time.Time
}

// LoginRateLimiter enforces a rolling-window cap on failed login attempts per
// normalized (IP, email) combination.
type LoginRateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	maxKeys     int
	nowFn       func() time.Time
	records     map[string]*failureRecord
}

// NewLoginRateLimiter constructs a LoginRateLimiter. Zero or negative arguments
// fall back to DefaultMaxLoginFailures (5) and DefaultLoginFailureWindow (15m).
func NewLoginRateLimiter(maxFailures int, window time.Duration) *LoginRateLimiter {
	if maxFailures <= 0 {
		maxFailures = DefaultMaxLoginFailures
	}
	if window <= 0 {
		window = DefaultLoginFailureWindow
	}
	return &LoginRateLimiter{
		maxFailures: maxFailures,
		window:      window,
		maxKeys:     maxTrackedRateLimitKeys,
		nowFn:       func() time.Time { return time.Now().UTC() },
		records:     make(map[string]*failureRecord),
	}
}

// WithClock overrides the time source used by LoginRateLimiter (for deterministic tests).
func (l *LoginRateLimiter) WithClock(clock func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if clock != nil {
		l.nowFn = clock
	}
}

// Check reports whether a login attempt for (rawIP, rawEmail) is currently
// permitted. When blocked, it returns (false, retryAfter).
func (l *LoginRateLimiter) Check(rawIP, rawEmail string) (bool, time.Duration) {
	key := makeRateLimitKey(rawIP, rawEmail)
	now := l.nowFn().UTC()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	rec, exists := l.records[key]
	if !exists {
		return true, 0
	}

	rec.timestamps = filterAfter(rec.timestamps, cutoff)
	if len(rec.timestamps) == 0 {
		delete(l.records, key)
		return true, 0
	}

	if len(rec.timestamps) >= l.maxFailures {
		oldest := rec.timestamps[0]
		retryAfter := oldest.Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}
	return true, 0
}

// RecordFailure records a failed login attempt for (rawIP, rawEmail) and returns
// the updated failure count within the active rolling window.
func (l *LoginRateLimiter) RecordFailure(rawIP, rawEmail string) int {
	key := makeRateLimitKey(rawIP, rawEmail)
	now := l.nowFn().UTC()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	rec, exists := l.records[key]
	if !exists {
		if len(l.records) >= l.maxKeys {
			l.evictExpiredOrOldestLocked(cutoff)
		}
		rec = &failureRecord{}
		l.records[key] = rec
	}

	rec.timestamps = filterAfter(rec.timestamps, cutoff)
	rec.timestamps = append(rec.timestamps, now)
	rec.lastSeen = now
	return len(rec.timestamps)
}

// Reset clears any recorded login failures for (rawIP, rawEmail) after a successful login.
func (l *LoginRateLimiter) Reset(rawIP, rawEmail string) {
	key := makeRateLimitKey(rawIP, rawEmail)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.records, key)
}

func (l *LoginRateLimiter) evictExpiredOrOldestLocked(cutoff time.Time) {
	var oldestKey string
	var oldestTime time.Time

	for k, rec := range l.records {
		rec.timestamps = filterAfter(rec.timestamps, cutoff)
		if len(rec.timestamps) == 0 {
			delete(l.records, k)
			continue
		}
		if oldestKey == "" || rec.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = rec.lastSeen
		}
	}
	if len(l.records) >= l.maxKeys && oldestKey != "" {
		delete(l.records, oldestKey)
	}
}

func filterAfter(ts []time.Time, cutoff time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func makeRateLimitKey(rawIP, rawEmail string) string {
	ipPart := normalizeClientIPForKey(rawIP)
	emailPart := strings.ToLower(strings.TrimSpace(rawEmail))
	return ipPart + "|" + emailPart
}

func normalizeClientIPForKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unknown"
	}
	candidate := trimmed
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		candidate = host
	}
	if addr, err := netip.ParseAddr(candidate); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(candidate)
}
