// Package scope implements target_scopes domain validation, SSRF host/path
// boundary enforcement, PostgreSQL persistence, and transactional audit logging.
package scope

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

const (
	// MinRPS is the minimum allowed requests per second.
	MinRPS = 1
	// MaxRPS is the maximum allowed requests per second.
	MaxRPS = 100

	// MinCrawlDepth is the minimum crawler depth.
	MinCrawlDepth = 1
	// MaxCrawlDepth is the maximum crawler depth.
	MaxCrawlDepth = 10

	// MinRepoSizeMB is the minimum repository archive limit in MB.
	MinRepoSizeMB = 1
	// MaxRepoSizeMB is the maximum repository archive limit in MB.
	MaxRepoSizeMB = 100

	// MinRepoExtractedMB is the minimum extracted repository limit in MB.
	MinRepoExtractedMB = 1
	// MaxRepoExtractedMB is the maximum extracted repository limit in MB.
	MaxRepoExtractedMB = 250

	// MinRepoFileCount is the minimum repository file count limit.
	MinRepoFileCount = 1
	// MaxRepoFileCount is the maximum repository file count limit.
	MaxRepoFileCount = 15000

	// MinRepoSingleFileKB is the minimum per-file size limit in KB.
	MinRepoSingleFileKB = 1
	// MaxRepoSingleFileKB is the maximum per-file size limit in KB.
	MaxRepoSingleFileKB = 2048

	// PrivacyStandard permits standard Hybrid AI privacy routing.
	PrivacyStandard = "standard"
	// PrivacyConfidential restricts AI processing to local models only.
	PrivacyConfidential = "confidential"

	// ConsentRejectAll forbids automatically accepting target website consent/ToS boxes.
	ConsentRejectAll = "reject_all"
	// ConsentExplicitRequiredOnly permits checking only mandatory registration consent boxes.
	ConsentExplicitRequiredOnly = "explicit_required_only"

	maxPathLen = 512
	maxGlobLen = 256
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied to a constructor.
	ErrNilDB = errors.New("scope: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied to a transactional repository method.
	ErrNilTx = errors.New("scope: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logging service was supplied.
	ErrNilAuditService = errors.New("scope: audit service must not be nil")
	// ErrValidation indicates syntactic/structural input failure (HTTP 400).
	ErrValidation = errors.New("scope: validation failed")
	// ErrPolicyRejected indicates SSRF, host/path boundary, or target-type policy violation (HTTP 422).
	ErrPolicyRejected = errors.New("scope: policy validation rejected scope")
	// ErrNotFound indicates the target or scope record does not exist (HTTP 404).
	ErrNotFound = errors.New("scope: resource not found")
	// ErrForbidden indicates the authenticated caller does not own the parent project (HTTP 403).
	ErrForbidden = errors.New("scope: caller does not own target")
	// ErrProjectArchived indicates scope mutations are forbidden on archived projects (HTTP 409).
	ErrProjectArchived = errors.New("scope: archived project cannot be modified")
)

var allowedMethodsSet = map[string]struct{}{
	"GET":     {},
	"POST":    {},
	"PUT":     {},
	"PATCH":   {},
	"DELETE":  {},
	"HEAD":    {},
	"OPTIONS": {},
}

var githubAllowedMethodsSet = map[string]struct{}{
	"GET":     {},
	"HEAD":    {},
	"OPTIONS": {},
}

var githubAllowedHostsSet = map[string]struct{}{
	"github.com":          {},
	"api.github.com":      {},
	"codeload.github.com": {},
}

// PolicyRejection wraps a structured, non-sensitive scope rejection reason.
type PolicyRejection struct {
	ReasonCode string
	Message    string
}

// Error returns the safe rejection message.
func (p *PolicyRejection) Error() string {
	if p == nil || p.Message == "" {
		return ErrPolicyRejected.Error()
	}
	return p.Message
}

// Unwrap allows errors.Is(err, ErrPolicyRejected).
func (p *PolicyRejection) Unwrap() error {
	return ErrPolicyRejected
}

// Scope represents the persisted testing boundaries for a single target.
type Scope struct {
	ID                  string    `json:"id"`
	TargetID            string    `json:"target_id"`
	AllowedHosts        []string  `json:"allowed_hosts"`
	IncludePaths        []string  `json:"include_paths"`
	ExcludePaths        []string  `json:"exclude_paths"`
	AllowedMethods      []string  `json:"allowed_methods"`
	AllowActiveScan     bool      `json:"allow_active_scan"`
	MaxRequestsPerSec   int       `json:"max_requests_per_sec"`
	MaxCrawlDepth       int       `json:"max_crawl_depth"`
	RepoMaxSizeMB       int       `json:"repo_max_size_mb"`
	RepoMaxExtractedMB  int       `json:"repo_max_extracted_mb"`
	RepoMaxFileCount    int       `json:"repo_max_file_count"`
	RepoMaxSingleFileKB int       `json:"repo_max_single_file_kb"`
	RepoExcludeGlobs    []string  `json:"repo_exclude_globs"`
	PrivacyLevel        string    `json:"privacy_level"`
	AllowAutoRegister   bool      `json:"allow_auto_register"`
	ConsentPolicy       string    `json:"consent_policy"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// UpdateInput captures caller inputs for PUT /targets/{targetId}/scope.
type UpdateInput struct {
	AllowedHosts        []string
	IncludePaths        []string
	ExcludePaths        []string
	AllowedMethods      []string
	AllowActiveScan     bool
	MaxRequestsPerSec   int
	MaxCrawlDepth       int
	RepoMaxSizeMB       *int
	RepoMaxExtractedMB  *int
	RepoMaxFileCount    *int
	RepoMaxSingleFileKB *int
	RepoExcludeGlobs    *[]string
	PrivacyLevel        string
	AllowAutoRegister   *bool
	ConsentPolicy       *string
}

// UpdateResult bundles the updated scope and invalidated approval IDs.
type UpdateResult struct {
	Scope                  Scope    `json:"scope"`
	InvalidatedApprovalIDs []string `json:"invalidated_approval_ids"`
}

// ActorContext captures the authenticated caller and optional client IP for audit logging.
type ActorContext struct {
	UserID  string
	ActorIP *string
}

// NormalizedUpdate holds validated, canonicalized scope values ready for persistence.
type NormalizedUpdate struct {
	AllowedHosts        []string
	IncludePaths        []string
	ExcludePaths        []string
	AllowedMethods      []string
	AllowActiveScan     bool
	MaxRequestsPerSec   int
	MaxCrawlDepth       int
	RepoMaxSizeMB       int
	RepoMaxExtractedMB  int
	RepoMaxFileCount    int
	RepoMaxSingleFileKB int
	RepoExcludeGlobs    []string
	PrivacyLevel        string
	AllowAutoRegister   bool
	ConsentPolicy       string
}

// ValidateAndNormalizeUpdate checks numeric bounds, enums, target-type consistency,
// path traversal safety, and strict SSRF host containment against tgt.
func ValidateAndNormalizeUpdate(
	tgt target.Target,
	cur Scope,
	in UpdateInput,
	policy ssrf.IPPolicy,
) (NormalizedUpdate, error) {
	if len(in.AllowedHosts) == 0 {
		return NormalizedUpdate{}, ErrValidation
	}
	if len(in.AllowedMethods) == 0 {
		return NormalizedUpdate{}, ErrValidation
	}
	if in.MaxRequestsPerSec < MinRPS || in.MaxRequestsPerSec > MaxRPS {
		return NormalizedUpdate{}, ErrValidation
	}
	if in.MaxCrawlDepth < MinCrawlDepth || in.MaxCrawlDepth > MaxCrawlDepth {
		return NormalizedUpdate{}, ErrValidation
	}
	if in.PrivacyLevel != PrivacyStandard && in.PrivacyLevel != PrivacyConfidential {
		return NormalizedUpdate{}, ErrValidation
	}

	methods, err := normalizeMethods(in.AllowedMethods)
	if err != nil {
		return NormalizedUpdate{}, err
	}

	includePaths, err := normalizePaths(in.IncludePaths)
	if err != nil {
		return NormalizedUpdate{}, err
	}
	excludePaths, err := normalizePaths(in.ExcludePaths)
	if err != nil {
		return NormalizedUpdate{}, err
	}

	hasRepoInput := in.RepoMaxSizeMB != nil ||
		in.RepoMaxExtractedMB != nil ||
		in.RepoMaxFileCount != nil ||
		in.RepoMaxSingleFileKB != nil ||
		in.RepoExcludeGlobs != nil

	repoMaxSize := cur.RepoMaxSizeMB
	repoMaxExtracted := cur.RepoMaxExtractedMB
	repoMaxFiles := cur.RepoMaxFileCount
	repoMaxSingleKB := cur.RepoMaxSingleFileKB
	repoGlobs := append([]string(nil), cur.RepoExcludeGlobs...)
	allowAutoReg := cur.AllowAutoRegister
	if in.AllowAutoRegister != nil {
		allowAutoReg = *in.AllowAutoRegister
	}
	consentPolicy := cur.ConsentPolicy
	if consentPolicy == "" {
		consentPolicy = ConsentRejectAll
	}
	if in.ConsentPolicy != nil {
		cp := strings.TrimSpace(*in.ConsentPolicy)
		if cp != ConsentRejectAll && cp != ConsentExplicitRequiredOnly {
			return NormalizedUpdate{}, ErrValidation
		}
		consentPolicy = cp
	}

	switch tgt.TargetType {
	case target.TypeWebURL:
		if hasRepoInput {
			return NormalizedUpdate{}, &PolicyRejection{
				ReasonCode: "REPO_SCOPE_ON_WEB_TARGET",
				Message:    "repository limits cannot be configured on a web_url target",
			}
		}

	case target.TypeGitHubRepo:
		if allowAutoReg {
			return NormalizedUpdate{}, &PolicyRejection{
				ReasonCode: "AUTO_REGISTER_FORBIDDEN_ON_REPO",
				Message:    "allow_auto_register cannot be enabled for a github_repo target",
			}
		}
		if in.AllowActiveScan {
			return NormalizedUpdate{}, &PolicyRejection{
				ReasonCode: "ACTIVE_SCAN_FORBIDDEN_ON_REPO",
				Message:    "allow_active_scan cannot be enabled for a github_repo target",
			}
		}
		for _, m := range methods {
			if _, ok := githubAllowedMethodsSet[m]; !ok {
				return NormalizedUpdate{}, &PolicyRejection{
					ReasonCode: "WRITE_METHOD_FORBIDDEN_ON_REPO",
					Message:    "github_repo scope only permits read-only HTTP methods (GET, HEAD, OPTIONS)",
				}
			}
		}

		if in.RepoMaxSizeMB != nil {
			if *in.RepoMaxSizeMB < MinRepoSizeMB || *in.RepoMaxSizeMB > MaxRepoSizeMB {
				return NormalizedUpdate{}, ErrValidation
			}
			repoMaxSize = *in.RepoMaxSizeMB
		}
		if in.RepoMaxExtractedMB != nil {
			if *in.RepoMaxExtractedMB < MinRepoExtractedMB || *in.RepoMaxExtractedMB > MaxRepoExtractedMB {
				return NormalizedUpdate{}, ErrValidation
			}
			repoMaxExtracted = *in.RepoMaxExtractedMB
		}
		if in.RepoMaxFileCount != nil {
			if *in.RepoMaxFileCount < MinRepoFileCount || *in.RepoMaxFileCount > MaxRepoFileCount {
				return NormalizedUpdate{}, ErrValidation
			}
			repoMaxFiles = *in.RepoMaxFileCount
		}
		if in.RepoMaxSingleFileKB != nil {
			if *in.RepoMaxSingleFileKB < MinRepoSingleFileKB || *in.RepoMaxSingleFileKB > MaxRepoSingleFileKB {
				return NormalizedUpdate{}, ErrValidation
			}
			repoMaxSingleKB = *in.RepoMaxSingleFileKB
		}
		if in.RepoExcludeGlobs != nil {
			repoGlobs, err = normalizeExcludeGlobs(*in.RepoExcludeGlobs)
			if err != nil {
				return NormalizedUpdate{}, err
			}
		}

	default:
		return NormalizedUpdate{}, ErrValidation
	}

	hosts, err := normalizeAndVerifyHosts(tgt, in.AllowedHosts, policy)
	if err != nil {
		return NormalizedUpdate{}, err
	}

	return NormalizedUpdate{
		AllowedHosts:        hosts,
		IncludePaths:        includePaths,
		ExcludePaths:        excludePaths,
		AllowedMethods:      methods,
		AllowActiveScan:     in.AllowActiveScan,
		MaxRequestsPerSec:   in.MaxRequestsPerSec,
		MaxCrawlDepth:       in.MaxCrawlDepth,
		RepoMaxSizeMB:       repoMaxSize,
		RepoMaxExtractedMB:  repoMaxExtracted,
		RepoMaxFileCount:    repoMaxFiles,
		RepoMaxSingleFileKB: repoMaxSingleKB,
		RepoExcludeGlobs:    repoGlobs,
		PrivacyLevel:        in.PrivacyLevel,
		AllowAutoRegister:   allowAutoReg,
		ConsentPolicy:       consentPolicy,
	}, nil
}

func normalizeMethods(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		m := strings.TrimSpace(raw)
		if _, ok := allowedMethodsSet[m]; !ok {
			return nil, ErrValidation
		}
		if _, exists := seen[m]; exists {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, ErrValidation
	}
	return out, nil
}

func normalizePaths(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if !utf8.ValidString(raw) || raw == "" || len(raw) > maxPathLen {
			return nil, ErrValidation
		}
		for _, r := range raw {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return nil, ErrValidation
			}
		}
		lower := strings.ToLower(raw)
		if strings.Contains(raw, "\\") ||
			strings.Contains(raw, "..") ||
			strings.Contains(lower, "%2e") ||
			strings.Contains(raw, "://") {
			return nil, &PolicyRejection{
				ReasonCode: "PATH_TRAVERSAL_FORBIDDEN",
				Message:    "scope path must not contain traversal sequences, backslashes, or URI schemes",
			}
		}
		if strings.ContainsAny(raw, "?#") || !strings.HasPrefix(raw, "/") {
			return nil, ErrValidation
		}
		if _, exists := seen[raw]; exists {
			continue
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	return out, nil
}

func normalizeExcludeGlobs(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || !utf8.ValidString(trimmed) || len(trimmed) > maxGlobLen {
			return nil, ErrValidation
		}
		for _, r := range trimmed {
			if unicode.IsControl(r) {
				return nil, ErrValidation
			}
		}
		if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "..") || strings.Contains(trimmed, "\\") {
			return nil, &PolicyRejection{
				ReasonCode: "INVALID_REPO_EXCLUDE_GLOB",
				Message:    "repo_exclude_globs must be relative patterns without traversal or backslashes",
			}
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out, nil
}

func normalizeAndVerifyHosts(tgt target.Target, rawHosts []string, policy ssrf.IPPolicy) ([]string, error) {
	seen := make(map[string]struct{}, len(rawHosts))
	out := make([]string, 0, len(rawHosts))

	var webCanon ssrf.CanonicalTarget
	var normEndpoints []ssrf.LabEndpoint
	switch tgt.TargetType {
	case target.TypeWebURL:
		if tgt.WebURL == nil {
			return nil, ErrValidation
		}
		var err error
		if tgt.IsPrivateLab {
			normEndpoints, err = policy.ValidatePrivateLabEndpoints(tgt.PrivateLabEndpoints)
			if err != nil {
				return nil, wrapPolicy(err)
			}
		}
		webCanon, err = ssrf.ValidateWebsiteURL(*tgt.WebURL, policy, tgt.IsPrivateLab, normEndpoints)
		if err != nil {
			return nil, wrapPolicy(err)
		}
	case target.TypeGitHubRepo:
		if tgt.RepoURL == nil {
			return nil, ErrValidation
		}
		if _, err := ssrf.ValidateGitHubRepoURL(*tgt.RepoURL); err != nil {
			return nil, wrapPolicy(err)
		}
	}

	for _, raw := range rawHosts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || !utf8.ValidString(trimmed) {
			return nil, ErrValidation
		}
		for _, r := range trimmed {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return nil, ErrValidation
			}
		}
		if strings.Contains(trimmed, "*") {
			return nil, &PolicyRejection{
				ReasonCode: "WILDCARD_HOST_FORBIDDEN",
				Message:    "wildcard hosts are not permitted in allowed_hosts",
			}
		}
		if strings.ContainsAny(trimmed, "/?#@\\") {
			return nil, &PolicyRejection{
				ReasonCode: "INVALID_SCOPE_HOST",
				Message:    "allowed_hosts entries must only specify host or host:port",
			}
		}

		hostPart, portNum, hasPort, err := parseScopeHostPort(trimmed)
		if err != nil {
			return nil, err
		}
		if hasPort {
			if err := policy.ValidatePort(portNum); err != nil {
				return nil, wrapPolicy(err)
			}
		}

		normHost, err := validateHostAgainstSSRF(hostPart, tgt.IsPrivateLab, policy)
		if err != nil {
			return nil, err
		}

		var canonicalEntry string
		switch tgt.TargetType {
		case target.TypeGitHubRepo:
			if hasPort && portNum != 443 {
				return nil, &PolicyRejection{
					ReasonCode: "HOST_OUTSIDE_TARGET",
					Message:    "github_repo allowed_hosts only permit HTTPS port 443",
				}
			}
			if _, ok := githubAllowedHostsSet[normHost]; !ok {
				return nil, &PolicyRejection{
					ReasonCode: "HOST_OUTSIDE_TARGET",
					Message:    "allowed_hosts entry is outside permitted GitHub hosts",
				}
			}
			canonicalEntry = normHost

		case target.TypeWebURL:
			if tgt.IsPrivateLab {
				matched := false
				for _, ep := range normEndpoints {
					if ep.Host != normHost && ep.IP != normHost {
						continue
					}
					if hasPort && portNum != ep.Port {
						continue
					}
					canonicalEntry = net.JoinHostPort(normHost, strconv.Itoa(int(ep.Port)))
					matched = true
					break
				}
				if !matched {
					return nil, &PolicyRejection{
						ReasonCode: "HOST_OUTSIDE_TARGET",
						Message:    "allowed_hosts entry does not match registered private_lab_endpoints",
					}
				}
			} else {
				if normHost != webCanon.Host {
					return nil, &PolicyRejection{
						ReasonCode: "HOST_OUTSIDE_TARGET",
						Message:    "allowed_hosts entry does not match target host",
					}
				}
				if hasPort && portNum != webCanon.Port {
					return nil, &PolicyRejection{
						ReasonCode: "HOST_OUTSIDE_TARGET",
						Message:    "allowed_hosts port does not match target port",
					}
				}
				if webCanon.HasExplicitPort {
					canonicalEntry = net.JoinHostPort(normHost, strconv.Itoa(int(webCanon.Port)))
				} else {
					canonicalEntry = normHost
				}
			}
		}

		if _, exists := seen[canonicalEntry]; exists {
			continue
		}
		seen[canonicalEntry] = struct{}{}
		out = append(out, canonicalEntry)
	}

	if len(out) == 0 {
		return nil, ErrValidation
	}
	return out, nil
}

func parseScopeHostPort(raw string) (host string, port uint16, hasPort bool, err error) {
	// Reject bare URLs parsed with portless authority confusion cleanly using url.Parse.
	if strings.Contains(raw, ":") && !strings.HasPrefix(raw, "[") && strings.Count(raw, ":") > 1 {
		// Unbracketed IPv6 literal (e.g. ::1 or ::ffff:127.0.0.1)
		return raw, 0, false, nil
	}
	u, parseErr := url.Parse("http://" + raw)
	if parseErr != nil || u.Host == "" || u.User != nil {
		return "", 0, false, ErrValidation
	}
	h := u.Hostname()
	pStr := u.Port()
	if h == "" {
		return "", 0, false, ErrValidation
	}
	if pStr == "" {
		return h, 0, false, nil
	}
	p64, convErr := strconv.ParseUint(pStr, 10, 16)
	if convErr != nil || p64 == 0 {
		return "", 0, false, &PolicyRejection{
			ReasonCode: "FORBIDDEN_PORT",
			Message:    "allowed_hosts port must be between 1 and 65535",
		}
	}
	return h, uint16(p64), true, nil
}

func validateHostAgainstSSRF(host string, isPrivateLab bool, policy ssrf.IPPolicy) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		if isPrivateLab {
			if err := policy.ValidatePrivateLabIP(unmapped); err != nil {
				return "", wrapPolicy(err)
			}
			return unmapped.String(), nil
		}
		if err := policy.ValidatePublicIP(unmapped); err != nil {
			return "", wrapPolicy(err)
		}
		return unmapped.String(), nil
	}
	norm, err := ssrf.ValidateAndNormalizeHostname(host, isPrivateLab)
	if err != nil {
		return "", wrapPolicy(err)
	}
	return norm, nil
}

func wrapPolicy(err error) error {
	var pe *ssrf.PolicyError
	if errors.As(err, &pe) {
		return &PolicyRejection{
			ReasonCode: pe.ReasonCode,
			Message:    pe.Message,
		}
	}
	return &PolicyRejection{
		ReasonCode: "SSRF_POLICY_VIOLATION",
		Message:    "scope violated SSRF security policy",
	}
}
