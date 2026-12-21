package planhash

import (
	"fmt"
	"strings"
)

// SchemaVersion is the canonical plan_snapshot schema revision aligned with ADR-014.
const SchemaVersion = "1.2"

// PlanSnapshot is the canonical approval-locked payload hashed into
// test_plans.plan_hash, approvals.plan_hash, and execution_jobs.verified_plan_hash.
// Every field that governs target, scope, plan parameters, or enabled test cases
// is represented deterministically without runtime timestamps or mutable secrets.
type PlanSnapshot struct {
	SchemaVersion string             `json:"schema_version"`
	ProjectID     string             `json:"project_id"`
	Target        TargetSnapshot     `json:"target"`
	Scope         ScopeSnapshot      `json:"scope"`
	Plan          PlanDetailSnapshot `json:"plan"`
}

// TargetSnapshot captures all security-relevant fields of a project_targets row.
type TargetSnapshot struct {
	ID                  string                `json:"id"`
	TargetType          string                `json:"target_type"`
	CanonicalURL        string                `json:"canonical_url"`
	DefaultBranch       *string               `json:"default_branch"`
	IsPrivateLab        bool                  `json:"is_private_lab"`
	PrivateLabEndpoints []LabEndpointSnapshot `json:"private_lab_endpoints"`
	AuthorizationStatus string                `json:"authorization_status"`
	HasAuthConfig       bool                  `json:"has_auth_config"`
}

// LabEndpointSnapshot identifies one explicitly registered private lab tuple.
type LabEndpointSnapshot struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// ScopeSnapshot captures all operational & security boundaries from target_scopes.
type ScopeSnapshot struct {
	AllowedHosts        []string `json:"allowed_hosts"`
	IncludePaths        []string `json:"include_paths"`
	ExcludePaths        []string `json:"exclude_paths"`
	AllowedMethods      []string `json:"allowed_methods"`
	AllowActiveScan     bool     `json:"allow_active_scan"`
	MaxRequestsPerSec   int      `json:"max_requests_per_sec"`
	MaxCrawlDepth       int      `json:"max_crawl_depth"`
	RepoMaxSizeMB       int      `json:"repo_max_size_mb"`
	RepoMaxExtractedMB  int      `json:"repo_max_extracted_mb"`
	RepoMaxFileCount    int      `json:"repo_max_file_count"`
	RepoMaxSingleFileKB int      `json:"repo_max_single_file_kb"`
	RepoExcludeGlobs    []string `json:"repo_exclude_globs"`
	PrivacyLevel        string   `json:"privacy_level"`
	AllowAutoRegister   bool     `json:"allow_auto_register"`
	ConsentPolicy       string   `json:"consent_policy"`
}

// PlanDetailSnapshot captures test_plans fields and the canonical digest of bundled test cases.
type PlanDetailSnapshot struct {
	ID                 string              `json:"id"`
	Version            int                 `json:"version"`
	Module             string              `json:"module"`
	ScanMode           string              `json:"scan_mode"`
	Tools              []string            `json:"tools"`
	Parameters         map[string]any      `json:"parameters"`
	TestCasesDigest    string              `json:"test_cases_digest"`
	AutonomousEnvelope *AutonomousEnvelope `json:"autonomous_envelope,omitempty"`
}

// TestCaseSnapshot captures every execution-relevant attribute of a bundled test_cases row.
// Non-execution presentation metadata such as created_at/updated_at are intentionally omitted;
// editing steps, test_data, assertions, order, enablement, or review_status alters TestCasesDigest.
type TestCaseSnapshot struct {
	ID             string         `json:"id"`
	TargetID       string         `json:"target_id"`
	TestCaseCode   string         `json:"test_case_code"`
	Classification string         `json:"classification"`
	Title          string         `json:"title"`
	Objective      string         `json:"objective"`
	SourceType     string         `json:"source_type"`
	ReviewStatus   string         `json:"review_status"`
	Priority       string         `json:"priority"`
	Preconditions  string         `json:"preconditions"`
	TestData       map[string]any `json:"test_data"`
	Steps          []any          `json:"steps"`
	ExpectedResult string         `json:"expected_result"`
	Assertions     []any          `json:"assertions"`
	Dependencies   []string       `json:"dependencies"`
	IsEnabled      bool           `json:"is_enabled"`
	OrderIndex     int            `json:"order_index"`
}

// Result bundles the RFC 8785 canonical JSON snapshot bytes and its 64-hex SHA-256 digest.
type Result struct {
	CanonicalSnapshot []byte
	PlanHash          string
}

// ComputeTestCasesDigest computes the deterministic SHA-256 hex digest over an ordered
// slice of TestCaseSnapshot records using RFC 8785 canonicalization.
func ComputeTestCasesDigest(cases []TestCaseSnapshot) (string, error) {
	norm := make([]TestCaseSnapshot, len(cases))
	for i, tc := range cases {
		norm[i] = normalizeTestCaseSnapshot(tc)
	}
	_, digest, err := HashValue(norm)
	if err != nil {
		return "", fmt.Errorf("compute test_cases_digest: %w", err)
	}
	return digest, nil
}

// BuildPlanHash normalizes snap (converting nil slices/maps into canonical empty JSON
// arrays/objects, computing TestCasesDigest when bundledCases is provided or non-nil),
// serializes via RFC 8785 JCS, and returns the canonical snapshot bytes + SHA-256 hex hash.
func BuildPlanHash(snap PlanSnapshot, bundledCases []TestCaseSnapshot) (Result, error) {
	if strings.TrimSpace(snap.ProjectID) == "" {
		return Result{}, fmt.Errorf("%w: project_id is required", ErrInvalidSnapshot)
	}
	if strings.TrimSpace(snap.Target.ID) == "" || strings.TrimSpace(snap.Target.CanonicalURL) == "" {
		return Result{}, fmt.Errorf("%w: target id and canonical_url are required", ErrInvalidSnapshot)
	}
	if strings.TrimSpace(snap.Plan.ID) == "" || strings.TrimSpace(snap.Plan.Module) == "" || strings.TrimSpace(snap.Plan.ScanMode) == "" {
		return Result{}, fmt.Errorf("%w: plan id, module, and scan_mode are required", ErrInvalidSnapshot)
	}
	if snap.Plan.Version < 1 {
		return Result{}, fmt.Errorf("%w: plan version must be >= 1", ErrInvalidSnapshot)
	}

	norm, err := normalizeAndValidatePlanSnapshot(snap)
	if err != nil {
		return Result{}, err
	}
	if bundledCases != nil || norm.Plan.TestCasesDigest == "" {
		digest, err := ComputeTestCasesDigest(bundledCases)
		if err != nil {
			return Result{}, err
		}
		norm.Plan.TestCasesDigest = digest
	} else if !IsValidSHA256Hex(norm.Plan.TestCasesDigest) {
		return Result{}, fmt.Errorf("%w: test_cases_digest must be a 64-hex sha256 string", ErrInvalidSnapshot)
	}

	canonical, digest, err := HashValue(norm)
	if err != nil {
		return Result{}, fmt.Errorf("hash plan snapshot: %w", err)
	}
	return Result{
		CanonicalSnapshot: canonical,
		PlanHash:          digest,
	}, nil
}

func normalizeAndValidatePlanSnapshot(s PlanSnapshot) (PlanSnapshot, error) {
	norm := normalizePlanSnapshot(s)
	switch norm.SchemaVersion {
	case SchemaVersionStatic:
		if norm.Plan.AutonomousEnvelope != nil {
			return PlanSnapshot{}, fmt.Errorf("%w: schema_version %q cannot carry autonomous_envelope", ErrInvalidSnapshot, SchemaVersionStatic)
		}
	case SchemaVersionAutonomous:
		if norm.Plan.AutonomousEnvelope == nil {
			return PlanSnapshot{}, fmt.Errorf("%w: schema_version %q requires autonomous_envelope", ErrInvalidSnapshot, SchemaVersionAutonomous)
		}
		normEnv, err := NormalizeAndValidateEnvelope(*norm.Plan.AutonomousEnvelope)
		if err != nil {
			return PlanSnapshot{}, err
		}
		if err := ValidateEnvelopeWithinScope(normEnv, norm.Scope); err != nil {
			return PlanSnapshot{}, err
		}
		norm.Plan.AutonomousEnvelope = &normEnv
	default:
		return PlanSnapshot{}, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidSnapshot, norm.SchemaVersion)
	}
	return norm, nil
}

func normalizePlanSnapshot(s PlanSnapshot) PlanSnapshot {
	s.SchemaVersion = strings.TrimSpace(s.SchemaVersion)
	if s.SchemaVersion == "" {
		if s.Plan.AutonomousEnvelope != nil {
			s.SchemaVersion = SchemaVersionAutonomous
		} else {
			s.SchemaVersion = SchemaVersionStatic
		}
	}
	s.Target.PrivateLabEndpoints = nonNilEndpoints(s.Target.PrivateLabEndpoints)
	s.Scope.AllowedHosts = nonNilStrings(s.Scope.AllowedHosts)
	s.Scope.IncludePaths = nonNilStrings(s.Scope.IncludePaths)
	s.Scope.ExcludePaths = nonNilStrings(s.Scope.ExcludePaths)
	s.Scope.AllowedMethods = nonNilStrings(s.Scope.AllowedMethods)
	s.Scope.RepoExcludeGlobs = nonNilStrings(s.Scope.RepoExcludeGlobs)
	s.Plan.Tools = nonNilStrings(s.Plan.Tools)
	if s.Plan.Parameters == nil {
		s.Plan.Parameters = map[string]any{}
	}
	return s
}

func normalizeTestCaseSnapshot(tc TestCaseSnapshot) TestCaseSnapshot {
	if tc.TestData == nil {
		tc.TestData = map[string]any{}
	}
	if tc.Steps == nil {
		tc.Steps = []any{}
	}
	if tc.Assertions == nil {
		tc.Assertions = []any{}
	}
	tc.Dependencies = nonNilStrings(tc.Dependencies)
	return tc
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func nonNilEndpoints(in []LabEndpointSnapshot) []LabEndpointSnapshot {
	if len(in) == 0 {
		return []LabEndpointSnapshot{}
	}
	out := make([]LabEndpointSnapshot, len(in))
	copy(out, in)
	return out
}
