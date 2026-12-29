// Package secassessment implements SENTRIQ's E7-T01 Autonomous AI Security Assessment
// foundation: fail-closed assessment mode policies (Safe Validation vs Deep Exploitation),
// an extensible global cybersecurity taxonomy with honest coverage statuses, policy-gated
// tool selection, finding verification lifecycle and redaction, and the six modular
// autonomous security agent interfaces orchestrated under PlanHash, SSRF, egress-proxy,
// and audit hash-chain controls.
//
// E7-T01 is strictly the policy, data-model, orchestration, and verification foundation;
// it never executes arbitrary AI-generated shell commands or unapproved offensive probes.
package secassessment

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	sharedssrf "github.com/sentriq/sentriq/packages/ssrf"
)

// AssessmentMode separates non-destructive production-safe validation from lab-only deep verification.
type AssessmentMode string

const (
	// ModeSafeValidation permits only non-destructive, controlled verification against explicitly
	// authorized targets (including approved production targets) without persistence, data mutation,
	// credential theft, or denial of service.
	ModeSafeValidation AssessmentMode = "SAFE_VALIDATION"

	// ModeDeepExploitation permits isolated proof-of-execution and controlled impact verification
	// strictly against isolated labs or disposable replicas — never against production targets.
	ModeDeepExploitation AssessmentMode = "DEEP_EXPLOITATION"
)

// EnvironmentClass describes the operational risk class of the target environment.
type EnvironmentClass string

const (
	EnvProduction        EnvironmentClass = "production"
	EnvStaging           EnvironmentClass = "staging"
	EnvIsolatedLab       EnvironmentClass = "isolated_lab"
	EnvDisposableReplica EnvironmentClass = "disposable_replica"
)

const (
	DefaultSafeMaxRPS = 5
	MaxSafeRPS        = 20
	MaxDeepLabRPS     = 50
)

var (
	ErrPolicyDenied        = errors.New("secassessment: policy denied")
	ErrUnauthorizedTarget  = errors.New("secassessment: target authorization not verified")
	ErrDeepModeForbidden   = errors.New("secassessment: DEEP_EXPLOITATION forbidden on non-isolated target")
	ErrScopeViolation      = errors.New("secassessment: action violates approved scope")
	ErrApprovalInvalid     = errors.New("secassessment: approval or plan hash invalid")
	ErrToolForbidden       = errors.New("secassessment: tool not permitted by policy")
	ErrArbitraryCommand    = errors.New("secassessment: arbitrary AI-generated commands are prohibited")
	ErrEvidenceRequired    = errors.New("secassessment: CONFIRMED finding requires evidence and impact")
	ErrDestructiveAction   = errors.New("secassessment: destructive action prohibited in SAFE_VALIDATION")
	ErrInvalidAssessmentOp = errors.New("secassessment: invalid assessment input")

	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// PolicyRequest carries the immutable approval-bound inputs required before any security action executes.
type PolicyRequest struct {
	Mode                       AssessmentMode
	Environment                EnvironmentClass
	PlanHash                   string
	ApprovalID                 string
	ApprovalExpiresAt          time.Time
	ApprovalStatus             string // Optional strict check; when set must equal "Approved"
	ApprovedPlanHash           string // Optional strict binding; when set must equal PlanHash
	ApprovedProjectID          string // Optional strict tenant binding; when set must equal Snapshot.ProjectID
	ApprovedTargetID           string // Optional strict target binding; when set must equal Snapshot.Target.ID
	ApprovedModule             string // Optional strict activity binding; when set must be "security" or "source_audit"
	ExecutionsUsed             int
	MaxExecutions              int
	Now                        time.Time
	Snapshot                   planhash.PlanSnapshot
	CleanupRequired            bool
	EvidenceCollectionRequired bool
	AllowPersistence           bool
	AllowDataDestruction       bool
	AllowCredentialTheft       bool
	AllowDenialOfService       bool
	AllowRealUserDataAccess    bool
	AllowInternalDBAccess      bool
}

// PolicyDecision records the validated runtime bounds enforced on downstream agents and proxy leases.
type PolicyDecision struct {
	Mode                       AssessmentMode   `json:"mode"`
	Environment                EnvironmentClass `json:"environment"`
	PlanHash                   string           `json:"plan_hash"`
	ApprovalID                 string           `json:"approval_id"`
	MaxRequestsPerSec          int              `json:"max_requests_per_sec"`
	ProxyOnly                  bool             `json:"proxy_only"`
	CleanupRequired            bool             `json:"cleanup_required"`
	EvidenceCollectionRequired bool             `json:"evidence_collection_required"`
	CanaryOnly                 bool             `json:"canary_only"`
	ActiveScanPermitted        bool             `json:"active_scan_permitted"`
	AllowedHosts               []string         `json:"allowed_hosts"`
	IncludePaths               []string         `json:"include_paths"`
	ExcludePaths               []string         `json:"exclude_paths"`
	AllowedMethods             []string         `json:"allowed_methods"`
}

// EgressPolicyConfig captures the proxy-only outbound configuration derived from a PolicyDecision.
// Direct outbound connections are always prohibited.
type EgressPolicyConfig struct {
	ProxyOnly         bool     `json:"proxy_only"`
	DirectAllowed     bool     `json:"direct_allowed"`
	AllowedHosts      []string `json:"allowed_hosts"`
	IncludePaths      []string `json:"include_paths"`
	ExcludePaths      []string `json:"exclude_paths"`
	AllowedMethods    []string `json:"allowed_methods"`
	MaxRequestsPerSec int      `json:"max_requests_per_sec"`
	IsPrivateLab      bool     `json:"is_private_lab"`
	AllowActiveScan   bool     `json:"allow_active_scan"`
}

// IsValidAssessmentMode reports whether mode is supported.
func IsValidAssessmentMode(mode AssessmentMode) bool {
	return mode == ModeSafeValidation || mode == ModeDeepExploitation
}

// IsValidEnvironmentClass reports whether env is recognized.
func IsValidEnvironmentClass(env EnvironmentClass) bool {
	switch env {
	case EnvProduction, EnvStaging, EnvIsolatedLab, EnvDisposableReplica:
		return true
	default:
		return false
	}
}

// EvaluateAssessmentPolicy enforces fail-closed authorization, PlanHash, SSRF, environment,
// and mode invariants before planning or executing any security assessment activity.
func EvaluateAssessmentPolicy(req PolicyRequest) (PolicyDecision, error) {
	if !IsValidAssessmentMode(req.Mode) {
		return PolicyDecision{}, fmt.Errorf("%w: unsupported assessment mode %q", ErrPolicyDenied, req.Mode)
	}
	if !IsValidEnvironmentClass(req.Environment) {
		return PolicyDecision{}, fmt.Errorf("%w: unsupported environment class %q", ErrPolicyDenied, req.Environment)
	}

	// 1. Approval & PlanHash binding.
	ph := strings.ToLower(strings.TrimSpace(req.PlanHash))
	if !sha256HexRe.MatchString(ph) {
		return PolicyDecision{}, fmt.Errorf("%w: plan_hash must be lowercase 64-hex SHA-256", ErrApprovalInvalid)
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		return PolicyDecision{}, fmt.Errorf("%w: approval_id is required", ErrApprovalInvalid)
	}
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if req.ApprovalExpiresAt.IsZero() || !now.Before(req.ApprovalExpiresAt.UTC()) {
		return PolicyDecision{}, fmt.Errorf("%w: approval expired or missing expiry", ErrApprovalInvalid)
	}
	if st := strings.TrimSpace(req.ApprovalStatus); st != "" && st != "Approved" {
		return PolicyDecision{}, fmt.Errorf("%w: approval status %q is not Approved", ErrApprovalInvalid, st)
	}
	if req.MaxExecutions > 0 && req.ExecutionsUsed >= req.MaxExecutions {
		return PolicyDecision{}, fmt.Errorf("%w: approval quota consumed (%d/%d)", ErrApprovalInvalid, req.ExecutionsUsed, req.MaxExecutions)
	}
	if aph := strings.ToLower(strings.TrimSpace(req.ApprovedPlanHash)); aph != "" && !planhash.EqualHash(aph, ph) {
		return PolicyDecision{}, fmt.Errorf("%w: approved plan_hash mismatch", ErrApprovalInvalid)
	}
	if ap := strings.TrimSpace(req.ApprovedProjectID); ap != "" && !strings.EqualFold(ap, strings.TrimSpace(req.Snapshot.ProjectID)) {
		return PolicyDecision{}, fmt.Errorf("%w: approval project_id mismatch (cross-tenant denied)", ErrPolicyDenied)
	}
	if at := strings.TrimSpace(req.ApprovedTargetID); at != "" && !strings.EqualFold(at, strings.TrimSpace(req.Snapshot.Target.ID)) {
		return PolicyDecision{}, fmt.Errorf("%w: approval target_id mismatch", ErrScopeViolation)
	}
	if am := strings.ToLower(strings.TrimSpace(req.ApprovedModule)); am != "" && am != "security" && am != "source_audit" {
		return PolicyDecision{}, fmt.Errorf("%w: approval module %q is not authorized for security validation", ErrPolicyDenied, am)
	}

	// 2. Target authorization must be explicitly verified.
	snap := req.Snapshot
	if !strings.EqualFold(strings.TrimSpace(snap.Target.AuthorizationStatus), "verified") {
		return PolicyDecision{}, fmt.Errorf("%w: authorization_status=%q", ErrUnauthorizedTarget, snap.Target.AuthorizationStatus)
	}

	// 3. Scope completeness & internal/DB/metadata deny-list (fail closed).
	if len(snap.Scope.AllowedHosts) == 0 || len(snap.Scope.IncludePaths) == 0 || len(snap.Scope.AllowedMethods) == 0 {
		return PolicyDecision{}, fmt.Errorf("%w: allowed_hosts, include_paths, and allowed_methods must be non-empty", ErrScopeViolation)
	}
	for _, hostEntry := range snap.Scope.AllowedHosts {
		if bad, reason := isForbiddenInternalOrDBHostPort(hostEntry); bad {
			return PolicyDecision{}, fmt.Errorf("%w: allowed_hosts entry %q forbidden (%s)", ErrScopeViolation, hostEntry, reason)
		}
	}

	// 4. Universal absolute prohibitions (neither mode permits these).
	if req.AllowCredentialTheft || req.AllowDenialOfService || req.AllowDataDestruction || req.AllowInternalDBAccess {
		return PolicyDecision{}, fmt.Errorf("%w: credential theft, DoS, data destruction, and internal/DB access are unconditionally forbidden", ErrPolicyDenied)
	}

	// 5. Centralized SSRF validation against target URL & lab endpoints.
	if strings.TrimSpace(snap.Target.TargetType) != "github_repo" {
		ipPol, err := ssrf.NewIPPolicy(sharedssrf.DefaultLabSubnetCIDR, sharedssrf.DefaultWorkerInternalSubnetCIDR)
		if err != nil {
			return PolicyDecision{}, fmt.Errorf("%w: failed to initialize IP policy: %v", ErrPolicyDenied, err)
		}
		labEndpoints := make([]sharedssrf.LabEndpoint, 0, len(snap.Target.PrivateLabEndpoints))
		for _, ep := range snap.Target.PrivateLabEndpoints {
			labEndpoints = append(labEndpoints, sharedssrf.LabEndpoint{
				Host: ep.Host,
				IP:   ep.IP,
				Port: ep.Port,
			})
		}
		if _, err := sharedssrf.ValidateWebsiteURL(snap.Target.CanonicalURL, ipPol, snap.Target.IsPrivateLab, labEndpoints); err != nil {
			return PolicyDecision{}, fmt.Errorf("%w: SSRF target validation failed: %v", ErrScopeViolation, err)
		}
	}

	// 6. Mode-specific enforcement.
	rps := snap.Scope.MaxRequestsPerSec
	if rps <= 0 {
		rps = DefaultSafeMaxRPS
	}

	var decision PolicyDecision
	switch req.Mode {
	case ModeSafeValidation:
		if req.AllowPersistence || req.AllowRealUserDataAccess {
			return PolicyDecision{}, fmt.Errorf("%w: persistence and real user data access are forbidden in SAFE_VALIDATION", ErrDestructiveAction)
		}
		if rps > MaxSafeRPS {
			rps = MaxSafeRPS
		}
		// Safe validation restricts methods to non-destructive defaults unless explicitly approved and never allows DELETE/PUT/PATCH.
		safeMethods := make([]string, 0, len(snap.Scope.AllowedMethods))
		for _, m := range snap.Scope.AllowedMethods {
			up := strings.ToUpper(strings.TrimSpace(m))
			if up == "DELETE" || up == "PUT" || up == "PATCH" {
				return PolicyDecision{}, fmt.Errorf("%w: mutating method %q forbidden in SAFE_VALIDATION", ErrDestructiveAction, up)
			}
			safeMethods = append(safeMethods, up)
		}
		decision = PolicyDecision{
			Mode:                       ModeSafeValidation,
			Environment:                req.Environment,
			PlanHash:                   ph,
			ApprovalID:                 approvalID,
			MaxRequestsPerSec:          rps,
			ProxyOnly:                  true,
			CleanupRequired:            req.CleanupRequired,
			EvidenceCollectionRequired: true,
			CanaryOnly:                 true,
			ActiveScanPermitted:        false,
			AllowedHosts:               append([]string(nil), snap.Scope.AllowedHosts...),
			IncludePaths:               append([]string(nil), snap.Scope.IncludePaths...),
			ExcludePaths:               append([]string(nil), snap.Scope.ExcludePaths...),
			AllowedMethods:             safeMethods,
		}

	case ModeDeepExploitation:
		if req.Environment != EnvIsolatedLab && req.Environment != EnvDisposableReplica {
			return PolicyDecision{}, fmt.Errorf("%w: environment=%q", ErrDeepModeForbidden, req.Environment)
		}
		if !snap.Target.IsPrivateLab || len(snap.Target.PrivateLabEndpoints) == 0 {
			return PolicyDecision{}, fmt.Errorf("%w: target must be an explicit private lab with pinned endpoints", ErrDeepModeForbidden)
		}
		if !snap.Scope.AllowActiveScan {
			return PolicyDecision{}, fmt.Errorf("%w: DEEP_EXPLOITATION requires scope.allow_active_scan=true", ErrPolicyDenied)
		}
		if !req.CleanupRequired || !req.EvidenceCollectionRequired {
			return PolicyDecision{}, fmt.Errorf("%w: DEEP_EXPLOITATION requires automatic cleanup and evidence collection", ErrPolicyDenied)
		}
		if req.AllowRealUserDataAccess {
			return PolicyDecision{}, fmt.Errorf("%w: unauthorized access to real user data is prohibited even in DEEP_EXPLOITATION", ErrPolicyDenied)
		}
		if rps > MaxDeepLabRPS {
			rps = MaxDeepLabRPS
		}
		methods := make([]string, 0, len(snap.Scope.AllowedMethods))
		for _, m := range snap.Scope.AllowedMethods {
			methods = append(methods, strings.ToUpper(strings.TrimSpace(m)))
		}
		decision = PolicyDecision{
			Mode:                       ModeDeepExploitation,
			Environment:                req.Environment,
			PlanHash:                   ph,
			ApprovalID:                 approvalID,
			MaxRequestsPerSec:          rps,
			ProxyOnly:                  true,
			CleanupRequired:            true,
			EvidenceCollectionRequired: true,
			CanaryOnly:                 false,
			ActiveScanPermitted:        true,
			AllowedHosts:               append([]string(nil), snap.Scope.AllowedHosts...),
			IncludePaths:               append([]string(nil), snap.Scope.IncludePaths...),
			ExcludePaths:               append([]string(nil), snap.Scope.ExcludePaths...),
			AllowedMethods:             methods,
		}
	}

	return decision, nil
}

// ValidateTargetAction checks that a planned target URL and HTTP method remain strictly
// within the approved PolicyDecision and (when present) the AutonomousEnvelope.
func ValidateTargetAction(decision PolicyDecision, snap planhash.PlanSnapshot, rawURL, method string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%w: invalid target URL %q", ErrScopeViolation, rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: disallowed scheme %q", ErrScopeViolation, scheme)
	}

	upMethod := strings.ToUpper(strings.TrimSpace(method))
	methodOK := false
	for _, m := range decision.AllowedMethods {
		if m == upMethod {
			methodOK = true
			break
		}
	}
	if !methodOK {
		return fmt.Errorf("%w: method %q not allowed under %s policy", ErrScopeViolation, upMethod, decision.Mode)
	}

	reqHost := strings.ToLower(u.Host)
	reqHostname := strings.ToLower(u.Hostname())
	if bad, reason := isForbiddenInternalOrDBHostPort(reqHost); bad {
		return fmt.Errorf("%w: target host %q forbidden (%s)", ErrScopeViolation, reqHost, reason)
	}
	hostOK := false
	for _, allowed := range decision.AllowedHosts {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == reqHost || a == reqHostname {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return fmt.Errorf("%w: host %q outside allowed_hosts", ErrScopeViolation, reqHost)
	}

	reqPath := u.Path
	if reqPath == "" {
		reqPath = "/"
	}
	for _, exc := range decision.ExcludePaths {
		if matchScopePathPattern(reqPath, exc) {
			return fmt.Errorf("%w: path %q matches exclude_paths %q", ErrScopeViolation, reqPath, exc)
		}
	}
	included := false
	for _, inc := range decision.IncludePaths {
		if matchScopePathPattern(reqPath, inc) {
			included = true
			break
		}
	}
	if !included {
		return fmt.Errorf("%w: path %q outside include_paths", ErrScopeViolation, reqPath)
	}

	if snap.Plan.AutonomousEnvelope != nil {
		isMutating := upMethod != "GET" && upMethod != "HEAD" && upMethod != "OPTIONS"
		if err := planhash.ValidateActionWithinEnvelope(*snap.Plan.AutonomousEnvelope, snap.Scope, planhash.ActionEnvelopeCheck{
			TargetURL:  rawURL,
			Method:     upMethod,
			IsMutating: isMutating,
		}); err != nil {
			return fmt.Errorf("%w: envelope check failed: %v", ErrScopeViolation, err)
		}
	}
	return nil
}

// BuildEgressPolicyConfig translates a validated PolicyDecision into a proxy-only egress config.
func BuildEgressPolicyConfig(decision PolicyDecision, isPrivateLab bool) EgressPolicyConfig {
	return EgressPolicyConfig{
		ProxyOnly:         true,
		DirectAllowed:     false,
		AllowedHosts:      append([]string(nil), decision.AllowedHosts...),
		IncludePaths:      append([]string(nil), decision.IncludePaths...),
		ExcludePaths:      append([]string(nil), decision.ExcludePaths...),
		AllowedMethods:    append([]string(nil), decision.AllowedMethods...),
		MaxRequestsPerSec: decision.MaxRequestsPerSec,
		IsPrivateLab:      isPrivateLab,
		AllowActiveScan:   decision.ActiveScanPermitted,
	}
}

func matchScopePathPattern(reqPath, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if p == "/*" || p == "*" {
		return true
	}
	if strings.HasSuffix(p, "/*") {
		prefix := strings.TrimSuffix(p, "/*")
		return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(reqPath, strings.TrimSuffix(p, "*"))
	}
	return reqPath == p
}

var forbiddenInternalHosts = map[string]string{
	"169.254.169.254":          "cloud metadata endpoint",
	"metadata.google.internal": "cloud metadata endpoint",
	"metadata.goog":            "cloud metadata endpoint",
	"fd00:ec2::254":            "cloud metadata IPv6 endpoint",
}

var forbiddenInternalPorts = map[string]string{
	"5432":  "PostgreSQL database port",
	"5433":  "SENTRIQ dev PostgreSQL port",
	"3306":  "MySQL database port",
	"6379":  "Redis internal port",
	"27017": "MongoDB database port",
	"9200":  "Elasticsearch internal port",
	"11434": "Ollama internal AI port",
	"2375":  "Docker daemon unencrypted port",
	"2376":  "Docker daemon TLS port",
	"8090":  "SENTRIQ control-plane API port",
}

// IsForbiddenInternalOrDBHostPort reports whether hostPort targets a prohibited
// cloud metadata endpoint or internal database/control-plane port.
func IsForbiddenInternalOrDBHostPort(hostPort string) (bool, string) {
	return isForbiddenInternalOrDBHostPort(hostPort)
}

func isForbiddenInternalOrDBHostPort(hostPort string) (bool, string) {
	hp := strings.ToLower(strings.TrimSpace(hostPort))
	if hp == "" {
		return true, "empty host"
	}
	host := hp
	port := ""
	if strings.HasPrefix(hp, "[") {
		if idx := strings.Index(hp, "]"); idx > 0 {
			host = hp[1:idx]
			if idx+1 < len(hp) && hp[idx+1] == ':' {
				port = hp[idx+2:]
			}
		}
	} else if idx := strings.LastIndex(hp, ":"); idx > 0 {
		host = hp[:idx]
		port = hp[idx+1:]
	}
	if reason, bad := forbiddenInternalHosts[host]; bad {
		return true, reason
	}
	if port != "" {
		if reason, bad := forbiddenInternalPorts[port]; bad {
			return true, reason
		}
	}
	return false, ""
}
