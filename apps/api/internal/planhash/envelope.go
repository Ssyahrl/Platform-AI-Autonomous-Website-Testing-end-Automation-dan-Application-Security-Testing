package planhash

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

const (
	// SchemaVersionStatic is the RFC 8785 canonical snapshot version for static plans.
	SchemaVersionStatic = "1.2"
	// SchemaVersionAutonomous is the RFC 8785 canonical snapshot version binding an autonomous_envelope.
	SchemaVersionAutonomous = "1.3"

	// ErrCodeEnvelopeExpansionRequiresApproval is the canonical HTTP 409 error code for ADR-016 envelope violations.
	ErrCodeEnvelopeExpansionRequiresApproval = "ENVELOPE_EXPANSION_REQUIRES_APPROVAL"

	// EnvelopeModeDiscovery bounds autonomous surface discovery sessions.
	EnvelopeModeDiscovery = "autonomous_discovery"
	// EnvelopeModeTesting bounds autonomous functional testing loops.
	EnvelopeModeTesting = "autonomous_testing"
	// EnvelopeModeHybrid bounds combined autonomous discovery and testing loops.
	EnvelopeModeHybrid = "autonomous_hybrid"

	// MutationPolicyReadOnly restricts autonomous loops to non-mutating HTTP methods/actions.
	MutationPolicyReadOnly = "read_only"
	// MutationPolicyFormTestBounded permits bounded form interactions within approved HTTP methods.
	MutationPolicyFormTestBounded = "form_test_bounded"
)

var (
	// ErrInvalidEnvelope indicates malformed or incomplete autonomous_envelope configuration.
	ErrInvalidEnvelope = errors.New("planhash: invalid autonomous envelope")
	// ErrEnvelopeExpansionRequiresApproval indicates an action or candidate envelope expands approved bounds (HTTP 409).
	ErrEnvelopeExpansionRequiresApproval = errors.New("planhash: autonomous envelope expansion requires new QA approval")
)

var validHTTPMethods = map[string]struct{}{
	"GET":     {},
	"POST":    {},
	"PUT":     {},
	"PATCH":   {},
	"DELETE":  {},
	"HEAD":    {},
	"OPTIONS": {},
}

// AutonomousEnvelope defines the immutable ADR-016 authorization and budget boundary
// hashed into canonical plan_snapshot schema_version="1.3".
type AutonomousEnvelope struct {
	Mode                 string   `json:"mode"`
	AllowedHosts         []string `json:"allowed_hosts"`
	IncludePaths         []string `json:"include_paths"`
	ExcludePaths         []string `json:"exclude_paths"`
	AllowedMethods       []string `json:"allowed_methods"`
	MutationPolicy       string   `json:"mutation_policy"`
	MaxPages             int      `json:"max_pages"`
	MaxReasoningSteps    int      `json:"max_reasoning_steps"`
	MaxReplans           int      `json:"max_replans"`
	RepeatStateLimit     int      `json:"repeat_state_limit"`
	AuthorizedAccountIDs []string `json:"authorized_account_ids"`
}

// ActionEnvelopeCheck represents a runtime tool call or navigation target evaluated against AutonomousEnvelope.
type ActionEnvelopeCheck struct {
	TargetURL        string
	Method           string
	IsMutating       bool
	AccountID        string
	CurrentPages     int
	ReasoningStep    int
	ReplanCount      int
	RepeatStateCount int
}

// IsValidEnvelopeMode reports whether m is one of the 3 autonomous envelope modes.
func IsValidEnvelopeMode(m string) bool {
	switch strings.TrimSpace(m) {
	case EnvelopeModeDiscovery, EnvelopeModeTesting, EnvelopeModeHybrid:
		return true
	default:
		return false
	}
}

// IsValidMutationPolicy reports whether p is a valid ADR-016 mutation policy.
func IsValidMutationPolicy(p string) bool {
	switch strings.TrimSpace(p) {
	case MutationPolicyReadOnly, MutationPolicyFormTestBounded:
		return true
	default:
		return false
	}
}

// NormalizeAndValidateEnvelope canonicalizes slice ordering/casing (preserving RFC 8785 determinism)
// and validates all structural bounds of an AutonomousEnvelope.
func NormalizeAndValidateEnvelope(env AutonomousEnvelope) (AutonomousEnvelope, error) {
	mode := strings.TrimSpace(env.Mode)
	if !IsValidEnvelopeMode(mode) {
		return AutonomousEnvelope{}, fmt.Errorf("%w: unsupported mode %q", ErrInvalidEnvelope, env.Mode)
	}

	policy := strings.TrimSpace(env.MutationPolicy)
	if !IsValidMutationPolicy(policy) {
		return AutonomousEnvelope{}, fmt.Errorf("%w: unsupported mutation_policy %q", ErrInvalidEnvelope, env.MutationPolicy)
	}

	if env.MaxPages < 1 {
		return AutonomousEnvelope{}, fmt.Errorf("%w: max_pages must be >= 1", ErrInvalidEnvelope)
	}
	if env.MaxReasoningSteps < 1 {
		return AutonomousEnvelope{}, fmt.Errorf("%w: max_reasoning_steps must be >= 1", ErrInvalidEnvelope)
	}
	if env.MaxReplans < 0 {
		return AutonomousEnvelope{}, fmt.Errorf("%w: max_replans must be >= 0", ErrInvalidEnvelope)
	}
	if env.RepeatStateLimit < 1 {
		return AutonomousEnvelope{}, fmt.Errorf("%w: repeat_state_limit must be >= 1", ErrInvalidEnvelope)
	}

	hosts, err := normalizeSortedSet(env.AllowedHosts, func(s string) (string, error) {
		h := strings.ToLower(strings.TrimSpace(s))
		if h == "" || strings.ContainsAny(h, "/?# \t\r\n") {
			return "", fmt.Errorf("%w: invalid allowed_hosts entry %q", ErrInvalidEnvelope, s)
		}
		return h, nil
	})
	if err != nil {
		return AutonomousEnvelope{}, err
	}
	if len(hosts) == 0 {
		return AutonomousEnvelope{}, fmt.Errorf("%w: allowed_hosts must not be empty", ErrInvalidEnvelope)
	}

	includes, err := normalizeSortedSet(env.IncludePaths, normalizeEnvelopePathPattern)
	if err != nil {
		return AutonomousEnvelope{}, fmt.Errorf("%w: include_paths: %v", ErrInvalidEnvelope, err)
	}
	if len(includes) == 0 {
		return AutonomousEnvelope{}, fmt.Errorf("%w: include_paths must not be empty", ErrInvalidEnvelope)
	}

	excludes, err := normalizeSortedSet(env.ExcludePaths, normalizeEnvelopePathPattern)
	if err != nil {
		return AutonomousEnvelope{}, fmt.Errorf("%w: exclude_paths: %v", ErrInvalidEnvelope, err)
	}

	methods, err := normalizeSortedSet(env.AllowedMethods, func(s string) (string, error) {
		m := strings.ToUpper(strings.TrimSpace(s))
		if _, ok := validHTTPMethods[m]; !ok {
			return "", fmt.Errorf("%w: invalid HTTP method %q", ErrInvalidEnvelope, s)
		}
		return m, nil
	})
	if err != nil {
		return AutonomousEnvelope{}, err
	}
	if len(methods) == 0 {
		return AutonomousEnvelope{}, fmt.Errorf("%w: allowed_methods must not be empty", ErrInvalidEnvelope)
	}
	if policy == MutationPolicyReadOnly {
		for _, m := range methods {
			if m != "GET" && m != "HEAD" && m != "OPTIONS" {
				return AutonomousEnvelope{}, fmt.Errorf("%w: mutation_policy %q forbids method %s", ErrInvalidEnvelope, policy, m)
			}
		}
	}

	accountIDs, err := normalizeSortedSet(env.AuthorizedAccountIDs, func(s string) (string, error) {
		id := strings.ToLower(strings.TrimSpace(s))
		if !isCanonicalUUIDHex(id) {
			return "", fmt.Errorf("%w: invalid authorized_account_ids UUID %q", ErrInvalidEnvelope, s)
		}
		return id, nil
	})
	if err != nil {
		return AutonomousEnvelope{}, err
	}

	return AutonomousEnvelope{
		Mode:                 mode,
		AllowedHosts:         hosts,
		IncludePaths:         includes,
		ExcludePaths:         excludes,
		AllowedMethods:       methods,
		MutationPolicy:       policy,
		MaxPages:             env.MaxPages,
		MaxReasoningSteps:    env.MaxReasoningSteps,
		MaxReplans:           env.MaxReplans,
		RepeatStateLimit:     env.RepeatStateLimit,
		AuthorizedAccountIDs: accountIDs,
	}, nil
}

// ValidateEnvelopeWithinScope enforces ADR-016 containment: every boundary in env MUST be a subset
// of sc (and exclude_paths must retain every exclusion defined in sc).
func ValidateEnvelopeWithinScope(env AutonomousEnvelope, sc ScopeSnapshot) error {
	normEnv, err := NormalizeAndValidateEnvelope(env)
	if err != nil {
		return err
	}

	scopeHosts := normalizeHostList(sc.AllowedHosts)
	if len(scopeHosts) == 0 {
		return fmt.Errorf("%w: scope allowed_hosts is empty", ErrEnvelopeExpansionRequiresApproval)
	}
	for _, h := range normEnv.AllowedHosts {
		if !hostEntryCoveredBy(h, scopeHosts) {
			return fmt.Errorf("%w: envelope host %q exceeds scope.allowed_hosts", ErrEnvelopeExpansionRequiresApproval, h)
		}
	}

	scopeIncludes := normalizePathList(sc.IncludePaths)
	if len(scopeIncludes) == 0 {
		return fmt.Errorf("%w: scope include_paths is empty", ErrEnvelopeExpansionRequiresApproval)
	}
	for _, p := range normEnv.IncludePaths {
		if !pathPatternCoveredByAny(p, scopeIncludes) {
			return fmt.Errorf("%w: envelope include_path %q exceeds scope.include_paths", ErrEnvelopeExpansionRequiresApproval, p)
		}
	}

	scopeExcludes := normalizePathList(sc.ExcludePaths)
	for _, reqExcl := range scopeExcludes {
		if !pathPatternCoveredByAny(reqExcl, normEnv.ExcludePaths) {
			return fmt.Errorf("%w: envelope exclude_paths omits required scope exclusion %q", ErrEnvelopeExpansionRequiresApproval, reqExcl)
		}
	}

	scopeMethods := make(map[string]struct{}, len(sc.AllowedMethods))
	for _, m := range sc.AllowedMethods {
		up := strings.ToUpper(strings.TrimSpace(m))
		if up != "" {
			scopeMethods[up] = struct{}{}
		}
	}
	for _, m := range normEnv.AllowedMethods {
		if _, ok := scopeMethods[m]; !ok {
			return fmt.Errorf("%w: envelope method %q exceeds scope.allowed_methods", ErrEnvelopeExpansionRequiresApproval, m)
		}
	}

	return nil
}

// CheckEnvelopeExpansion verifies that candidate does not widen any authorization boundary or
// execution budget relative to an already-approved AutonomousEnvelope (ADR-016).
func CheckEnvelopeExpansion(approved, candidate AutonomousEnvelope) error {
	normApproved, err := NormalizeAndValidateEnvelope(approved)
	if err != nil {
		return err
	}
	normCand, err := NormalizeAndValidateEnvelope(candidate)
	if err != nil {
		return err
	}

	if envelopeModeRank(normCand.Mode) > envelopeModeRank(normApproved.Mode) ||
		(normApproved.Mode != EnvelopeModeHybrid && normCand.Mode != normApproved.Mode) {
		return fmt.Errorf("%w: cannot change envelope mode from %q to %q", ErrEnvelopeExpansionRequiresApproval, normApproved.Mode, normCand.Mode)
	}
	if normApproved.MutationPolicy == MutationPolicyReadOnly && normCand.MutationPolicy != MutationPolicyReadOnly {
		return fmt.Errorf("%w: cannot elevate mutation_policy from %q to %q", ErrEnvelopeExpansionRequiresApproval, normApproved.MutationPolicy, normCand.MutationPolicy)
	}

	for _, h := range normCand.AllowedHosts {
		if !hostEntryCoveredBy(h, normApproved.AllowedHosts) {
			return fmt.Errorf("%w: candidate host %q expands approved allowed_hosts", ErrEnvelopeExpansionRequiresApproval, h)
		}
	}
	for _, p := range normCand.IncludePaths {
		if !pathPatternCoveredByAny(p, normApproved.IncludePaths) {
			return fmt.Errorf("%w: candidate include_path %q expands approved include_paths", ErrEnvelopeExpansionRequiresApproval, p)
		}
	}
	for _, ex := range normApproved.ExcludePaths {
		if !pathPatternCoveredByAny(ex, normCand.ExcludePaths) {
			return fmt.Errorf("%w: candidate exclude_paths drops approved exclusion %q", ErrEnvelopeExpansionRequiresApproval, ex)
		}
	}

	approvedMethods := make(map[string]struct{}, len(normApproved.AllowedMethods))
	for _, m := range normApproved.AllowedMethods {
		approvedMethods[m] = struct{}{}
	}
	for _, m := range normCand.AllowedMethods {
		if _, ok := approvedMethods[m]; !ok {
			return fmt.Errorf("%w: candidate method %q expands approved allowed_methods", ErrEnvelopeExpansionRequiresApproval, m)
		}
	}

	if normCand.MaxPages > normApproved.MaxPages {
		return fmt.Errorf("%w: max_pages %d exceeds approved %d", ErrEnvelopeExpansionRequiresApproval, normCand.MaxPages, normApproved.MaxPages)
	}
	if normCand.MaxReasoningSteps > normApproved.MaxReasoningSteps {
		return fmt.Errorf("%w: max_reasoning_steps %d exceeds approved %d", ErrEnvelopeExpansionRequiresApproval, normCand.MaxReasoningSteps, normApproved.MaxReasoningSteps)
	}
	if normCand.MaxReplans > normApproved.MaxReplans {
		return fmt.Errorf("%w: max_replans %d exceeds approved %d", ErrEnvelopeExpansionRequiresApproval, normCand.MaxReplans, normApproved.MaxReplans)
	}
	if normCand.RepeatStateLimit > normApproved.RepeatStateLimit {
		return fmt.Errorf("%w: repeat_state_limit %d exceeds approved %d", ErrEnvelopeExpansionRequiresApproval, normCand.RepeatStateLimit, normApproved.RepeatStateLimit)
	}

	approvedAccts := make(map[string]struct{}, len(normApproved.AuthorizedAccountIDs))
	for _, id := range normApproved.AuthorizedAccountIDs {
		approvedAccts[id] = struct{}{}
	}
	for _, id := range normCand.AuthorizedAccountIDs {
		if _, ok := approvedAccts[id]; !ok {
			return fmt.Errorf("%w: account %q is not in approved authorized_account_ids", ErrEnvelopeExpansionRequiresApproval, id)
		}
	}

	return nil
}

// ValidateActionWithinEnvelope verifies a single autonomous loop step against an approved
// AutonomousEnvelope and parent ScopeSnapshot, failing closed with ErrEnvelopeExpansionRequiresApproval.
func ValidateActionWithinEnvelope(env AutonomousEnvelope, sc ScopeSnapshot, act ActionEnvelopeCheck) error {
	if err := ValidateEnvelopeWithinScope(env, sc); err != nil {
		return err
	}
	normEnv, err := NormalizeAndValidateEnvelope(env)
	if err != nil {
		return err
	}

	if act.CurrentPages > normEnv.MaxPages {
		return fmt.Errorf("%w: page count %d exceeds max_pages %d", ErrEnvelopeExpansionRequiresApproval, act.CurrentPages, normEnv.MaxPages)
	}
	if act.ReasoningStep > normEnv.MaxReasoningSteps {
		return fmt.Errorf("%w: reasoning step %d exceeds max_reasoning_steps %d", ErrEnvelopeExpansionRequiresApproval, act.ReasoningStep, normEnv.MaxReasoningSteps)
	}
	if act.ReplanCount > normEnv.MaxReplans {
		return fmt.Errorf("%w: replan count %d exceeds max_replans %d", ErrEnvelopeExpansionRequiresApproval, act.ReplanCount, normEnv.MaxReplans)
	}
	if act.RepeatStateCount > normEnv.RepeatStateLimit {
		return fmt.Errorf("%w: repeat state count %d exceeds repeat_state_limit %d", ErrEnvelopeExpansionRequiresApproval, act.RepeatStateCount, normEnv.RepeatStateLimit)
	}

	if acct := strings.ToLower(strings.TrimSpace(act.AccountID)); acct != "" {
		found := false
		for _, allowedAcct := range normEnv.AuthorizedAccountIDs {
			if allowedAcct == acct {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: account %q is outside authorized_account_ids", ErrEnvelopeExpansionRequiresApproval, acct)
		}
	}

	if strings.TrimSpace(act.TargetURL) != "" {
		parsed, err := url.Parse(strings.TrimSpace(act.TargetURL))
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return fmt.Errorf("%w: invalid target URL %q", ErrEnvelopeExpansionRequiresApproval, act.TargetURL)
		}
		fullHost := strings.ToLower(parsed.Host)
		hostname := strings.ToLower(parsed.Hostname())
		if !hostTargetAllowed(fullHost, hostname, parsed.Port(), normEnv.AllowedHosts) ||
			!hostTargetAllowed(fullHost, hostname, parsed.Port(), normalizeHostList(sc.AllowedHosts)) {
			return fmt.Errorf("%w: target host %q outside allowed_hosts", ErrEnvelopeExpansionRequiresApproval, parsed.Host)
		}

		reqPath := parsed.EscapedPath()
		if reqPath == "" {
			reqPath = "/"
		}
		if pathMatchesAny(reqPath, normEnv.ExcludePaths) || pathMatchesAny(reqPath, normalizePathList(sc.ExcludePaths)) {
			return fmt.Errorf("%w: path %q matches exclude_paths", ErrEnvelopeExpansionRequiresApproval, reqPath)
		}
		if !pathMatchesAny(reqPath, normEnv.IncludePaths) || !pathMatchesAny(reqPath, normalizePathList(sc.IncludePaths)) {
			return fmt.Errorf("%w: path %q outside include_paths", ErrEnvelopeExpansionRequiresApproval, reqPath)
		}
	}

	if method := strings.ToUpper(strings.TrimSpace(act.Method)); method != "" {
		allowed := false
		for _, m := range normEnv.AllowedMethods {
			if m == method {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: HTTP method %q outside allowed_methods", ErrEnvelopeExpansionRequiresApproval, method)
		}
		if normEnv.MutationPolicy == MutationPolicyReadOnly && (act.IsMutating || (method != "GET" && method != "HEAD" && method != "OPTIONS")) {
			return fmt.Errorf("%w: mutating action/method %q forbidden under read_only mutation_policy", ErrEnvelopeExpansionRequiresApproval, method)
		}
	} else if act.IsMutating && normEnv.MutationPolicy == MutationPolicyReadOnly {
		return fmt.Errorf("%w: mutating UI action forbidden under read_only mutation_policy", ErrEnvelopeExpansionRequiresApproval)
	}

	return nil
}

func envelopeModeRank(mode string) int {
	switch mode {
	case EnvelopeModeDiscovery:
		return 1
	case EnvelopeModeTesting:
		return 2
	case EnvelopeModeHybrid:
		return 3
	default:
		return 99
	}
}

func normalizeSortedSet(in []string, normFn func(string) (string, error)) ([]string, error) {
	if len(in) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		norm, err := normFn(item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeEnvelopePathPattern(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\r\n") {
		return "", fmt.Errorf("invalid path pattern %q", raw)
	}
	return p, nil
}

func normalizeHostList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		h := strings.ToLower(strings.TrimSpace(item))
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}

func normalizePathList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		p := strings.TrimSpace(item)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hostEntryCoveredBy(candidate string, allowed []string) bool {
	cHost, cHostname, cPort := splitHostPortLower(candidate)
	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if e == cHost || (cPort == "" && e == cHostname) {
			return true
		}
		// Wildcard "*.example.test" covers concrete subdomains "app.example.test" and narrower "*.sub.example.test".
		if strings.HasPrefix(e, "*.") {
			suffix := e[1:] // ".example.test"
			if strings.HasPrefix(cHostname, "*.") {
				if strings.HasSuffix(cHostname[1:], suffix) && len(cHostname[1:]) >= len(suffix) {
					return true
				}
				continue
			}
			if strings.HasSuffix(cHostname, suffix) && len(cHostname) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func hostTargetAllowed(fullHost, hostname, port string, allowed []string) bool {
	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if e == fullHost || (port == "" && e == hostname) {
			return true
		}
		if strings.HasPrefix(e, "*.") {
			suffix := e[1:]
			if strings.HasSuffix(hostname, suffix) && len(hostname) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func splitHostPortLower(raw string) (full string, hostname string, port string) {
	full = strings.ToLower(strings.TrimSpace(raw))
	u, err := url.Parse("http://" + full)
	if err == nil && u.Hostname() != "" {
		return full, strings.ToLower(u.Hostname()), u.Port()
	}
	return full, full, ""
}

func pathPatternCoveredByAny(childPattern string, parentPatterns []string) bool {
	for _, parent := range parentPatterns {
		if pathPatternCoveredBy(childPattern, parent) {
			return true
		}
	}
	return false
}

func pathPatternCoveredBy(child, parent string) bool {
	if child == parent || parent == "/*" {
		return true
	}
	if strings.HasSuffix(parent, "/*") {
		parentPrefix := strings.TrimSuffix(parent, "*") // e.g. "/api/"
		if strings.HasSuffix(child, "/*") {
			return strings.HasPrefix(child, parentPrefix)
		}
		return child == strings.TrimSuffix(parentPrefix, "/") || strings.HasPrefix(child, parentPrefix)
	}
	return false
}

func pathMatchesAny(reqPath string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == "/*" || reqPath == pat {
			return true
		}
		if strings.HasSuffix(pat, "/*") {
			prefix := strings.TrimSuffix(pat, "*")
			trimmed := strings.TrimSuffix(prefix, "/")
			if reqPath == trimmed || strings.HasPrefix(reqPath, prefix) {
				return true
			}
		}
	}
	return false
}

func isCanonicalUUIDHex(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
