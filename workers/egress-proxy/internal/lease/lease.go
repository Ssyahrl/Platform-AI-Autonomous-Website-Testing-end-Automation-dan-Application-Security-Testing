// Package lease manages ephemeral execution-scoped egress proxy leases,
// SHA-256 constant-time token verification, scope allowlist enforcement,
// per-execution token-bucket rate limiting, and atomic target-contact gating.
package lease

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
)

const (
	// DefaultLeaseTTL is used when a lease registration omits TTLSeconds.
	DefaultLeaseTTL = 15 * time.Minute
	// MaxLeaseTTL caps single proxy lease duration.
	MaxLeaseTTL = 2 * time.Hour
	// DefaultMaxRPS is used when MaxRequestsPerSec is omitted.
	DefaultMaxRPS = 10
	// MaxAllowedRPS matches job-spec.v1 max_requests_per_sec ceiling.
	MaxAllowedRPS = 100
)

var (
	// ErrUnauthorized indicates missing, malformed, unknown, revoked, or expired proxy credentials.
	ErrUnauthorized = errors.New("lease: unauthorized proxy credentials")
	// ErrForbidden indicates a request violates the lease's approved scope, host, port, method, or path.
	ErrForbidden = errors.New("lease: request forbidden by approved execution scope")
	// ErrRateLimited indicates the execution exceeded its configured max_requests_per_sec budget.
	ErrRateLimited = errors.New("lease: execution rate limit exceeded")
	// ErrInvalidLease indicates malformed lease registration input.
	ErrInvalidLease = errors.New("lease: invalid lease registration")

	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// RegisterRequest registers or updates an ephemeral proxy lease for one execution job.
// Token is hashed immediately with SHA-256 and never stored or logged in plaintext.
type RegisterRequest struct {
	ExecutionID         string             `json:"execution_id"`
	Token               string             `json:"token"`
	IsPrivateLab        bool               `json:"is_private_lab"`
	PrivateLabEndpoints []ssrf.LabEndpoint `json:"private_lab_endpoints"`
	AllowedHosts        []string           `json:"allowed_hosts"`
	IncludePaths        []string           `json:"include_paths"`
	ExcludePaths        []string           `json:"exclude_paths"`
	AllowedMethods       []string           `json:"allowed_methods"`
	AllowedAuthPostPaths []string           `json:"allowed_auth_post_paths,omitempty"`
	AllowActiveScan      bool               `json:"allow_active_scan"`
	MaxRequestsPerSec   int                `json:"max_requests_per_sec"`
	TTLSeconds          int                `json:"ttl_seconds"`
}

// Summary exposes sanitized, secret-free lease metadata for admin inspection.
type Summary struct {
	ExecutionID       string    `json:"execution_id"`
	IsPrivateLab      bool      `json:"is_private_lab"`
	AllowedHosts      []string  `json:"allowed_hosts"`
	AllowedMethods    []string  `json:"allowed_methods"`
	MaxRequestsPerSec int       `json:"max_requests_per_sec"`
	ExpiresAt         time.Time `json:"expires_at"`
	Revoked           bool      `json:"revoked"`
	TargetContacted   bool      `json:"target_contacted"`
}

type allowedHostEntry struct {
	host    string
	port    uint16 // 0 means default scheme ports (80/443) or private lab explicit endpoint ports
	hasPort bool
}

// Entry represents a validated, active execution lease in memory.
type Entry struct {
	ExecutionID         string
	tokenHash           [32]byte
	IsPrivateLab        bool
	PrivateLabEndpoints []ssrf.LabEndpoint
	allowedHosts        []allowedHostEntry
	includePaths        []string
	excludePaths        []string
	allowedMethods       map[string]struct{}
	allowedAuthPostPaths map[string]struct{}
	AllowActiveScan      bool
	MaxRequestsPerSec   int
	ExpiresAt           time.Time

	revoked   atomic.Bool
	contacted atomic.Bool
	contactMu sync.Mutex

	rateMu     sync.Mutex
	tokens     float64
	lastRefill time.Time
}

// Revoke marks this lease permanently revoked.
func (e *Entry) Revoke() {
	e.revoked.Store(true)
}

// IsRevoked reports whether this lease has been revoked.
func (e *Entry) IsRevoked() bool {
	return e.revoked.Load()
}

// IsContacted reports whether target_contacted has been confirmed.
func (e *Entry) IsContacted() bool {
	return e.contacted.Load()
}

// EnsureContacted executes fn synchronously at most once for this lease, serializing
// concurrent first connections so no byte is forwarded before fn returns nil.
func (e *Entry) EnsureContacted(ctx context.Context, fn func(context.Context) error) error {
	if e.contacted.Load() {
		return nil
	}
	e.contactMu.Lock()
	defer e.contactMu.Unlock()
	if e.contacted.Load() {
		return nil
	}
	if fn == nil {
		return errors.New("lease: target contact notifier is nil")
	}
	if err := fn(ctx); err != nil {
		return err
	}
	e.contacted.Store(true)
	return nil
}

// AllowRequest consumes 1 token from this lease's per-execution token bucket.
func (e *Entry) AllowRequest(now time.Time) bool {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()

	rps := float64(e.MaxRequestsPerSec)
	if rps <= 0 {
		rps = DefaultMaxRPS
	}
	if now.After(e.lastRefill) {
		elapsed := now.Sub(e.lastRefill).Seconds()
		e.tokens += elapsed * rps
		if e.tokens > rps {
			e.tokens = rps
		}
		e.lastRefill = now
	}
	if e.tokens < 1.0 {
		return false
	}
	e.tokens -= 1.0
	return true
}

// Store is a concurrency-safe registry of active execution proxy leases.
type Store struct {
	mu     sync.RWMutex
	leases map[string]*Entry
	policy ssrf.IPPolicy
	nowFn  func() time.Time
}

// NewStore builds a lease Store enforcing policy and clock.
func NewStore(policy ssrf.IPPolicy, nowFn func() time.Time) *Store {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Store{
		leases: make(map[string]*Entry),
		policy: policy,
		nowFn:  nowFn,
	}
}

// Policy returns the IPPolicy associated with this lease store.
func (s *Store) Policy() ssrf.IPPolicy {
	return s.policy
}

// Now returns the store clock in UTC.
func (s *Store) Now() time.Time {
	return s.nowFn().UTC()
}

// Register validates and installs an ephemeral lease for execution_id.
func (s *Store) Register(req RegisterRequest) (Summary, error) {
	execID, ok := normalizeUUID(req.ExecutionID)
	if !ok {
		return Summary{}, fmt.Errorf("%w: execution_id must be a valid UUID", ErrInvalidLease)
	}
	if len(req.Token) < 16 || strings.ContainsAny(req.Token, " \t\r\n:") {
		return Summary{}, fmt.Errorf("%w: proxy token must be at least 16 characters without whitespace or ':'", ErrInvalidLease)
	}
	if len(req.AllowedHosts) == 0 {
		return Summary{}, fmt.Errorf("%w: allowed_hosts must not be empty", ErrInvalidLease)
	}
	if len(req.AllowedMethods) == 0 {
		return Summary{}, fmt.Errorf("%w: allowed_methods must not be empty", ErrInvalidLease)
	}
	if len(req.IncludePaths) == 0 {
		return Summary{}, fmt.Errorf("%w: include_paths must not be empty", ErrInvalidLease)
	}

	var labEndpoints []ssrf.LabEndpoint
	if req.IsPrivateLab {
		validatedLabs, err := s.policy.ValidatePrivateLabEndpoints(req.PrivateLabEndpoints)
		if err != nil {
			return Summary{}, fmt.Errorf("%w: %v", ErrInvalidLease, err)
		}
		labEndpoints = validatedLabs
	}

	hosts, rawHosts, err := parseAllowedHosts(req.AllowedHosts, s.policy, req.IsPrivateLab, labEndpoints)
	if err != nil {
		return Summary{}, fmt.Errorf("%w: %v", ErrInvalidLease, err)
	}

	methods, rawMethods, err := parseAllowedMethods(req.AllowedMethods)
	if err != nil {
		return Summary{}, fmt.Errorf("%w: %v", ErrInvalidLease, err)
	}
	authPostPaths, err := parseAllowedAuthPostPaths(req.AllowedAuthPostPaths)
	if err != nil {
		return Summary{}, fmt.Errorf("%w: %v", ErrInvalidLease, err)
	}

	incPaths := normalizePatterns(req.IncludePaths)
	if len(incPaths) == 0 {
		return Summary{}, fmt.Errorf("%w: include_paths must contain at least one valid pattern", ErrInvalidLease)
	}
	excPaths := normalizePatterns(req.ExcludePaths)

	rps := req.MaxRequestsPerSec
	if rps <= 0 {
		rps = DefaultMaxRPS
	}
	if rps > MaxAllowedRPS {
		return Summary{}, fmt.Errorf("%w: max_requests_per_sec %d exceeds max %d", ErrInvalidLease, rps, MaxAllowedRPS)
	}

	ttl := DefaultLeaseTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl < 10*time.Second || ttl > MaxLeaseTTL {
		return Summary{}, fmt.Errorf("%w: ttl_seconds %s outside [10s..%s]", ErrInvalidLease, ttl, MaxLeaseTTL)
	}

	now := s.nowFn().UTC()
	hash := sha256.Sum256([]byte(req.Token))

	entry := &Entry{
		ExecutionID:         execID,
		tokenHash:           hash,
		IsPrivateLab:        req.IsPrivateLab,
		PrivateLabEndpoints: labEndpoints,
		allowedHosts:        hosts,
		includePaths:        incPaths,
		excludePaths:        excPaths,
		allowedMethods:       methods,
		allowedAuthPostPaths: authPostPaths,
		AllowActiveScan:      req.AllowActiveScan,
		MaxRequestsPerSec:   rps,
		ExpiresAt:           now.Add(ttl),
		tokens:              float64(rps),
		lastRefill:          now,
	}

	s.mu.Lock()
	if prev, exists := s.leases[execID]; exists && prev.IsContacted() {
		entry.contacted.Store(true)
	}
	s.leases[execID] = entry
	s.mu.Unlock()

	return Summary{
		ExecutionID:       execID,
		IsPrivateLab:      entry.IsPrivateLab,
		AllowedHosts:      rawHosts,
		AllowedMethods:    rawMethods,
		MaxRequestsPerSec: rps,
		ExpiresAt:         entry.ExpiresAt,
		Revoked:           false,
		TargetContacted:   entry.IsContacted(),
	}, nil
}

// Revoke immediately revokes any active lease for executionID.
func (s *Store) Revoke(executionID string) bool {
	execID, ok := normalizeUUID(executionID)
	if !ok {
		return false
	}
	s.mu.RLock()
	entry, exists := s.leases[execID]
	s.mu.RUnlock()
	if !exists {
		return false
	}
	entry.Revoke()
	return true
}

// GetSummary returns non-secret metadata for executionID.
func (s *Store) GetSummary(executionID string) (Summary, bool) {
	execID, ok := normalizeUUID(executionID)
	if !ok {
		return Summary{}, false
	}
	s.mu.RLock()
	entry, exists := s.leases[execID]
	s.mu.RUnlock()
	if !exists {
		return Summary{}, false
	}
	hosts := make([]string, 0, len(entry.allowedHosts))
	for _, h := range entry.allowedHosts {
		if h.hasPort {
			hosts = append(hosts, net.JoinHostPort(h.host, strconv.FormatUint(uint64(h.port), 10)))
		} else {
			hosts = append(hosts, h.host)
		}
	}
	methods := make([]string, 0, len(entry.allowedMethods))
	for m := range entry.allowedMethods {
		methods = append(methods, m)
	}
	return Summary{
		ExecutionID:       entry.ExecutionID,
		IsPrivateLab:      entry.IsPrivateLab,
		AllowedHosts:      hosts,
		AllowedMethods:    methods,
		MaxRequestsPerSec: entry.MaxRequestsPerSec,
		ExpiresAt:         entry.ExpiresAt,
		Revoked:           entry.IsRevoked(),
		TargetContacted:   entry.IsContacted(),
	}, true
}

// SweepExpired removes expired or revoked leases from memory.
func (s *Store) SweepExpired() int {
	now := s.nowFn().UTC()
	removed := 0
	s.mu.Lock()
	for id, entry := range s.leases {
		if entry.IsRevoked() || !now.Before(entry.ExpiresAt) {
			delete(s.leases, id)
			removed++
		}
	}
	s.mu.Unlock()
	return removed
}

// Authenticate verifies execution_id + rawToken in constant time against an active, unrevoked, unexpired lease.
func (s *Store) Authenticate(executionID, rawToken string) (*Entry, error) {
	execID, ok := normalizeUUID(executionID)
	if !ok || rawToken == "" {
		return nil, ErrUnauthorized
	}
	s.mu.RLock()
	entry, exists := s.leases[execID]
	s.mu.RUnlock()
	if !exists {
		return nil, ErrUnauthorized
	}
	if entry.IsRevoked() {
		return nil, fmt.Errorf("%w: lease revoked", ErrUnauthorized)
	}
	now := s.nowFn().UTC()
	if !now.Before(entry.ExpiresAt) {
		return nil, fmt.Errorf("%w: lease expired", ErrUnauthorized)
	}
	gotHash := sha256.Sum256([]byte(rawToken))
	if subtle.ConstantTimeCompare(gotHash[:], entry.tokenHash[:]) != 1 {
		return nil, ErrUnauthorized
	}
	return entry, nil
}

// CheckHTTPRequest validates a plaintext HTTP forward-proxy request against entry's approved scope and rate limit.
func (s *Store) CheckHTTPRequest(entry *Entry, method string, targetURL *url.URL) (ssrf.CanonicalTarget, error) {
	if entry == nil || entry.IsRevoked() || !s.nowFn().UTC().Before(entry.ExpiresAt) {
		return ssrf.CanonicalTarget{}, ErrUnauthorized
	}
	if targetURL == nil || !targetURL.IsAbs() {
		return ssrf.CanonicalTarget{}, fmt.Errorf("%w: absolute target URL is required", ErrForbidden)
	}
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if _, allowed := entry.allowedMethods[upperMethod]; !allowed {
		authPostAllowed := false
		if upperMethod == "POST" && len(entry.allowedAuthPostPaths) > 0 {
			if targetURL.RawPath == "" || targetURL.RawPath == targetURL.Path {
				canonPath := path.Clean(targetURL.Path)
				if canonPath != "." && !strings.Contains(targetURL.Path, "..") {
					_, authPostAllowed = entry.allowedAuthPostPaths[canonPath]
				}
			}
		}
		if !authPostAllowed {
			return ssrf.CanonicalTarget{}, fmt.Errorf("%w: HTTP method %q not in scope allowed_methods", ErrForbidden, upperMethod)
		}
	}

	canon, err := ssrf.ValidateWebsiteURL(targetURL.String(), s.policy, entry.IsPrivateLab, entry.PrivateLabEndpoints)
	if err != nil {
		return ssrf.CanonicalTarget{}, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if !entry.IsHostPortAllowed(canon.Host, canon.Port, canon.Scheme) {
		return ssrf.CanonicalTarget{}, fmt.Errorf("%w: host %q port %d outside scope allowed_hosts", ErrForbidden, canon.Host, canon.Port)
	}
	if err := entry.CheckPath(targetURL.Path, targetURL.RawPath); err != nil {
		return ssrf.CanonicalTarget{}, err
	}
	if !entry.AllowRequest(s.nowFn().UTC()) {
		return ssrf.CanonicalTarget{}, ErrRateLimited
	}
	return canon, nil
}

// CheckConnectRequest validates an HTTPS CONNECT host:port against entry's approved scope and rate limit.
func (s *Store) CheckConnectRequest(entry *Entry, authority string) (string, uint16, error) {
	if entry == nil || entry.IsRevoked() || !s.nowFn().UTC().Before(entry.ExpiresAt) {
		return "", 0, ErrUnauthorized
	}
	rawHost, portStr, err := net.SplitHostPort(strings.TrimSpace(authority))
	if err != nil {
		return "", 0, fmt.Errorf("%w: CONNECT authority %q must include explicit host:port", ErrForbidden, authority)
	}
	p64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p64 == 0 {
		return "", 0, fmt.Errorf("%w: invalid CONNECT port", ErrForbidden)
	}
	port := uint16(p64)
	if err := s.policy.ValidatePort(port); err != nil {
		return "", 0, fmt.Errorf("%w: %v", ErrForbidden, err)
	}

	var normHost string
	if addr, addrErr := netip.ParseAddr(strings.TrimSpace(rawHost)); addrErr == nil {
		unmapped := addr.Unmap()
		if entry.IsPrivateLab {
			if err := s.policy.ValidateExactLabEndpoint(rawHost, addr, port, entry.PrivateLabEndpoints); err != nil {
				return "", 0, fmt.Errorf("%w: %v", ErrForbidden, err)
			}
		} else if err := s.policy.ValidatePublicIP(addr); err != nil {
			return "", 0, fmt.Errorf("%w: %v", ErrForbidden, err)
		}
		normHost = unmapped.String()
	} else {
		normHost, err = ssrf.ValidateAndNormalizeHostname(rawHost, entry.IsPrivateLab)
		if err != nil {
			return "", 0, fmt.Errorf("%w: %v", ErrForbidden, err)
		}
	}

	if !entry.IsHostPortAllowed(normHost, port, "https") {
		return "", 0, fmt.Errorf("%w: CONNECT target %s:%d outside scope allowed_hosts", ErrForbidden, normHost, port)
	}
	if entry.IsPrivateLab {
		matchedEP := false
		for _, ep := range entry.PrivateLabEndpoints {
			if strings.EqualFold(ep.Host, normHost) && ep.Port == port {
				matchedEP = true
				break
			}
		}
		if !matchedEP {
			return "", 0, fmt.Errorf("%w: CONNECT target %s:%d not in registered private_lab_endpoints", ErrForbidden, normHost, port)
		}
	}
	if !entry.AllowRequest(s.nowFn().UTC()) {
		return "", 0, ErrRateLimited
	}
	return normHost, port, nil
}

// IsHostPortAllowed verifies that (host, port) matches entry.allowedHosts without wildcard bypassing.
func (e *Entry) IsHostPortAllowed(normHost string, port uint16, scheme string) bool {
	h := strings.ToLower(strings.TrimSpace(normHost))
	for _, ah := range e.allowedHosts {
		if ah.host != h {
			continue
		}
		if ah.hasPort {
			if ah.port == port {
				return true
			}
			continue
		}
		// Host-only entry permits standard scheme ports (80 for http, 443 for https),
		// or explicitly registered private lab endpoint ports for that host.
		if (strings.EqualFold(scheme, "https") && port == 443) || (strings.EqualFold(scheme, "http") && port == 80) {
			return true
		}
		if e.IsPrivateLab {
			for _, ep := range e.PrivateLabEndpoints {
				if strings.EqualFold(ep.Host, h) && ep.Port == port {
					return true
				}
			}
		}
	}
	return false
}

// CheckPath validates reqPath against ExcludePaths (deny-first) and IncludePaths.
func (e *Entry) CheckPath(reqPath, rawPath string) error {
	if ssrf.ContainsPathTraversal(reqPath) || ssrf.ContainsPathTraversal(rawPath) {
		return fmt.Errorf("%w: path traversal segments are prohibited", ErrForbidden)
	}
	clean := normalizeRequestPath(reqPath)
	for _, exc := range e.excludePaths {
		if matchPathPattern(exc, clean) {
			return fmt.Errorf("%w: path %q matches scope exclude_paths", ErrForbidden, clean)
		}
	}
	for _, inc := range e.includePaths {
		if matchPathPattern(inc, clean) {
			return nil
		}
	}
	return fmt.Errorf("%w: path %q does not match scope include_paths", ErrForbidden, clean)
}

func parseAllowedHosts(raw []string, policy ssrf.IPPolicy, isPrivateLab bool, labEndpoints []ssrf.LabEndpoint) ([]allowedHostEntry, []string, error) {
	out := make([]allowedHostEntry, 0, len(raw))
	rawOut := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.ToLower(strings.TrimSpace(item))
		if trimmed == "" || strings.ContainsAny(trimmed, "/@?#\\") {
			return nil, nil, fmt.Errorf("invalid allowed_hosts entry %q", item)
		}
		var hostPart string
		var port uint16
		var hasPort bool
		if strings.Contains(trimmed, ":") && !strings.HasPrefix(trimmed, "[") && strings.Count(trimmed, ":") == 1 {
			h, pStr, err := net.SplitHostPort(trimmed)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid allowed_hosts host:port %q", item)
			}
			p64, err := strconv.ParseUint(pStr, 10, 16)
			if err != nil || p64 == 0 {
				return nil, nil, fmt.Errorf("invalid allowed_hosts port in %q", item)
			}
			if err := policy.ValidatePort(uint16(p64)); err != nil {
				return nil, nil, err
			}
			hostPart = h
			port = uint16(p64)
			hasPort = true
		} else if strings.HasPrefix(trimmed, "[") {
			if strings.HasSuffix(trimmed, "]") {
				hostPart = strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
			} else {
				h, pStr, err := net.SplitHostPort(trimmed)
				if err != nil {
					return nil, nil, fmt.Errorf("invalid allowed_hosts IPv6 entry %q", item)
				}
				p64, pErr := strconv.ParseUint(pStr, 10, 16)
				if pErr != nil || p64 == 0 {
					return nil, nil, fmt.Errorf("invalid allowed_hosts port in %q", item)
				}
				if err := policy.ValidatePort(uint16(p64)); err != nil {
					return nil, nil, err
				}
				hostPart = h
				port = uint16(p64)
				hasPort = true
			}
		} else {
			hostPart = trimmed
		}

		var normHost string
		if addr, err := netip.ParseAddr(hostPart); err == nil {
			if isPrivateLab {
				if err := policy.ValidatePrivateLabIP(addr.Unmap()); err != nil {
					return nil, nil, err
				}
			} else if err := policy.ValidatePublicIP(addr); err != nil {
				return nil, nil, err
			}
			normHost = addr.Unmap().String()
		} else {
			nh, err := ssrf.ValidateAndNormalizeHostname(hostPart, isPrivateLab)
			if err != nil {
				return nil, nil, err
			}
			normHost = nh
		}

		if isPrivateLab {
			matched := false
			for _, ep := range labEndpoints {
				if strings.EqualFold(ep.Host, normHost) && (!hasPort || ep.Port == port) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, nil, fmt.Errorf("allowed_hosts entry %q does not match registered private_lab_endpoints", item)
			}
		}

		out = append(out, allowedHostEntry{host: normHost, port: port, hasPort: hasPort})
		if hasPort {
			rawOut = append(rawOut, net.JoinHostPort(normHost, strconv.FormatUint(uint64(port), 10)))
		} else {
			rawOut = append(rawOut, normHost)
		}
	}
	return out, rawOut, nil
}

func parseAllowedAuthPostPaths(raw []string) (map[string]struct{}, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > 6 {
		return nil, errors.New("allowed_auth_post_paths exceeds maximum of 6 paths")
	}
	out := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		p := strings.TrimSpace(item)
		if p == "" || !strings.HasPrefix(p, "/") || len(p) > 128 {
			return nil, fmt.Errorf("invalid allowed_auth_post_path %q", item)
		}
		if strings.ContainsAny(p, "*?#\\ \t\r\n") || strings.Contains(p, "..") || strings.Contains(p, "//") {
			return nil, fmt.Errorf("forbidden characters in allowed_auth_post_path %q", item)
		}
		cleaned := path.Clean(p)
		if cleaned == "/" || cleaned == "." || cleaned != p {
			return nil, fmt.Errorf("allowed_auth_post_path %q must be an exact non-root canonical path", item)
		}
		out[cleaned] = struct{}{}
	}
	return out, nil
}

func parseAllowedMethods(raw []string) (map[string]struct{}, []string, error) {
	supported := map[string]struct{}{
		"GET":     {},
		"POST":    {},
		"PUT":     {},
		"PATCH":   {},
		"DELETE":  {},
		"HEAD":    {},
		"OPTIONS": {},
	}
	out := make(map[string]struct{}, len(raw))
	list := make([]string, 0, len(raw))
	for _, m := range raw {
		upper := strings.ToUpper(strings.TrimSpace(m))
		if _, ok := supported[upper]; !ok {
			return nil, nil, fmt.Errorf("unsupported allowed_method %q", m)
		}
		if _, dup := out[upper]; !dup {
			out[upper] = struct{}{}
			list = append(list, upper)
		}
	}
	if len(out) == 0 {
		return nil, nil, errors.New("allowed_methods must not be empty")
	}
	return out, list, nil
}

func normalizePatterns(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "/") {
			trimmed = "/" + trimmed
		}
		out = append(out, trimmed)
	}
	return out
}

func normalizeRequestPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return "/"
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(p, "/"))
	if strings.HasSuffix(p, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

func matchPathPattern(pattern, targetPath string) bool {
	if pattern == "/*" || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		return targetPath == prefix || strings.HasPrefix(targetPath, prefix+"/")
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(targetPath, prefix)
	}
	return targetPath == pattern
}

func normalizeUUID(raw string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if !uuidPattern.MatchString(lower) {
		return "", false
	}
	return lower, true
}
