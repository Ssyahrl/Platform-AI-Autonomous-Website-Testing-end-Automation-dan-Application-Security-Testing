// Package plan implements SENTRIQ test_plans domain validation, canonical RFC 8785
// snapshot assembly via internal/planhash, PostgreSQL persistence, approval-readiness
// checks, lifecycle/execution locking, and atomic audit trail recording.
package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// ModuleExploration discovers routes, forms, and DOM selectors via Playwright.
	ModuleExploration = "exploration"
	// ModuleAutomation executes approved Playwright functional or auto-registration flows.
	ModuleAutomation = "automation"
	// ModuleSecurity runs passive or active ZAP/Nuclei security assessments.
	ModuleSecurity = "security"
	// ModuleSourceAudit audits read-only GitHub repositories via Gitleaks/Semgrep/AI.
	ModuleSourceAudit = "source_audit"

	// ScanModeExploration is the exploration module scan mode.
	ScanModeExploration = "exploration"
	// ScanModeFunctional executes approved functional Playwright test cases.
	ScanModeFunctional = "functional"
	// ScanModeAutoRegistration runs automated target test-account registration flows.
	ScanModeAutoRegistration = "auto_registration"
	// ScanModePassive runs passive dynamic security scans.
	ScanModePassive = "passive"
	// ScanModeActive runs active dynamic security scans (requires allow_active_scan).
	ScanModeActive = "active"
	// ScanModeStaticAI runs static source audit analyzers.
	ScanModeStaticAI = "static_ai"

	// StatusDraft indicates an editable draft test plan.
	StatusDraft = "draft"
	// StatusReady indicates a finalized plan ready for approval submission.
	StatusReady = "ready"
	// StatusArchived indicates a retired test plan that cannot be edited.
	StatusArchived = "archived"

	// MinTitleLength is the minimum trimmed rune length for plan titles.
	MinTitleLength = 3
	// MaxTitleLength is the maximum trimmed rune length for plan titles.
	MaxTitleLength = 200
	// MinTimeoutSeconds is the minimum allowed worker execution timeout.
	MinTimeoutSeconds = 30
	// MaxTimeoutSeconds is the maximum allowed worker execution timeout.
	MaxTimeoutSeconds = 3600

	// DefaultPage is the 1-based default page index for test plan listing.
	DefaultPage = project.DefaultPage
	// DefaultLimit is the default page size for test plan listing.
	DefaultLimit = project.DefaultLimit
	// MaxLimit is the maximum permitted page size for test plan listing.
	MaxLimit = project.MaxLimit
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied to a constructor.
	ErrNilDB = errors.New("plan: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied to a transactional method.
	ErrNilTx = errors.New("plan: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logging service was supplied.
	ErrNilAuditService = errors.New("plan: audit service must not be nil")
	// ErrNilTargetRepository indicates a nil target repository was supplied.
	ErrNilTargetRepository = errors.New("plan: target repository must not be nil")
	// ErrNilScopeRepository indicates a nil scope repository was supplied.
	ErrNilScopeRepository = errors.New("plan: scope repository must not be nil")
	// ErrValidation indicates syntactic/structural input validation failure (HTTP 400).
	ErrValidation = errors.New("plan: validation failed")
	// ErrPolicyRejected indicates domain/scope/target/module policy failure (HTTP 422).
	ErrPolicyRejected = errors.New("plan: policy validation rejected test plan")
	// ErrNotFound indicates the requested project, target, or test plan does not exist (HTTP 404).
	ErrNotFound = errors.New("plan: resource not found")
	// ErrForbidden indicates the authenticated caller does not own the parent project (HTTP 403).
	ErrForbidden = errors.New("plan: caller does not own project")
	// ErrProjectArchived indicates mutations cannot be performed inside an archived project (HTTP 409).
	ErrProjectArchived = errors.New("plan: archived project cannot be modified")
	// ErrPlanArchived indicates an archived test plan cannot be edited or unarchived (HTTP 409).
	ErrPlanArchived = errors.New("plan: archived test plan cannot be modified")
	// ErrPlanLockedByApproval indicates the plan has an active approval binding and cannot be modified or deleted (HTTP 409).
	ErrPlanLockedByApproval = errors.New("plan: test plan is bound to an active approval")
	// ErrPlanLockedByExecution indicates execution history exists and blocks mutation/deletion (HTTP 409).
	ErrPlanLockedByExecution = errors.New("plan: test plan has execution history")
)

// PolicyRejection carries a safe, non-sensitive semantic rejection code and message (HTTP 422).
type PolicyRejection struct {
	ReasonCode string
	Message    string
}

// Error returns the rejection message.
func (p *PolicyRejection) Error() string {
	if p == nil || p.Message == "" {
		return ErrPolicyRejected.Error()
	}
	return p.Message
}

// Unwrap lets errors.Is(err, ErrPolicyRejected) match PolicyRejection.
func (p *PolicyRejection) Unwrap() error {
	return ErrPolicyRejected
}

// Pagination re-exports project.Pagination for consistent pagination metadata.
type Pagination = project.Pagination

// ActorContext re-exports project.ActorContext for consistent actor attribution.
type ActorContext = project.ActorContext

// Plan represents a row in test_plans persisted in PostgreSQL.
type Plan struct {
	ID          string         `json:"id"`
	ProjectID   string         `json:"project_id"`
	TargetID    string         `json:"target_id"`
	AISessionID *string        `json:"ai_session_id"`
	Title       string         `json:"title"`
	Module      string         `json:"module"`
	ScanMode    string         `json:"scan_mode"`
	Tools       []string       `json:"tools"`
	Parameters  map[string]any `json:"parameters"`
	PlanHash    string         `json:"plan_hash"`
	Version     int            `json:"version"`
	Status      string         `json:"status"`
	CreatedBy   string         `json:"created_by"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// ApprovalSummary summarizes an approvals row linked to the test plan.
type ApprovalSummary struct {
	ID             string     `json:"id"`
	PlanVersion    int        `json:"plan_version"`
	PlanHash       string     `json:"plan_hash"`
	Status         string     `json:"status"`
	ExecutionsUsed int        `json:"executions_used"`
	RequestedAt    time.Time  `json:"requested_at"`
	DecidedAt      *time.Time `json:"decided_at"`
	ExpiresAt      *time.Time `json:"expires_at"`
	InvalidatedAt  *time.Time `json:"invalidated_at"`
}

// ApprovalReadiness exposes non-mutating approval submission readiness and hash verification status.
type ApprovalReadiness struct {
	ReadyForApproval         bool             `json:"ready_for_approval"`
	PlanHashMatchesLiveState bool             `json:"plan_hash_matches_live_state"`
	CanonicalSnapshotHash    string           `json:"canonical_snapshot_hash"`
	ActiveApprovalID         *string          `json:"active_approval_id"`
	LatestApproval           *ApprovalSummary `json:"latest_approval"`
	BlockingReasons          []string         `json:"blocking_reasons"`
}

// Detail extends Plan with its target, scope, RFC 8785 canonical snapshot, linked test cases, and approval readiness.
type Detail struct {
	Plan
	Target            planhash.TargetSnapshot     `json:"target"`
	Scope             planhash.ScopeSnapshot      `json:"scope"`
	CanonicalSnapshot json.RawMessage             `json:"canonical_snapshot"`
	TestCases         []planhash.TestCaseSnapshot `json:"test_cases"`
	ApprovalReadiness ApprovalReadiness           `json:"approval_readiness"`
}

// CreateInput holds parameters for creating a test plan.
type CreateInput struct {
	TargetID    string
	AISessionID *string
	Title       string
	Module      string
	ScanMode    string
	Tools       []string
	Parameters  map[string]any
	TestCaseIDs []string
	Status      string
}

// UpdateInput holds optional patch parameters for updating an existing test plan.
type UpdateInput struct {
	Title       *string
	ScanMode    *string
	Tools       *[]string
	Parameters  *map[string]any
	TestCaseIDs *[]string
	Status      *string
}

// ListFilter configures pagination and filtering for List.
type ListFilter struct {
	Module   *string
	Status   *string
	TargetID *string
	Page     int
	Limit    int
}

// ListResult holds one page of test plans and pagination metadata.
type ListResult struct {
	Items      []Plan     `json:"items"`
	Pagination Pagination `json:"pagination"`
}

var validModules = map[string]struct{}{
	ModuleExploration: {},
	ModuleAutomation:  {},
	ModuleSecurity:    {},
	ModuleSourceAudit: {},
}

var validScanModesByModule = map[string]map[string]struct{}{
	ModuleExploration: {
		ScanModeExploration: {},
	},
	ModuleAutomation: {
		ScanModeFunctional:       {},
		ScanModeAutoRegistration: {},
	},
	ModuleSecurity: {
		ScanModePassive: {},
		ScanModeActive:  {},
	},
	ModuleSourceAudit: {
		ScanModeStaticAI: {},
	},
}

var defaultScanModeByModule = map[string]string{
	ModuleExploration: ScanModeExploration,
	ModuleAutomation:  ScanModeFunctional,
	ModuleSecurity:    ScanModePassive,
	ModuleSourceAudit: ScanModeStaticAI,
}

var allowedToolsByModule = map[string]map[string]struct{}{
	ModuleExploration: {"playwright": {}},
	ModuleAutomation:  {"playwright": {}},
	ModuleSecurity:    {"zap": {}, "nuclei": {}},
	ModuleSourceAudit: {"gitleaks": {}, "semgrep": {}, "ai_audit_hybrid": {}},
}

var defaultToolsByModule = map[string][]string{
	ModuleExploration: {"playwright"},
	ModuleAutomation:  {"playwright"},
}

// IsValidModule reports whether m is one of the 4 ADR-014 modules.
func IsValidModule(m string) bool {
	_, ok := validModules[m]
	return ok
}

// IsValidScanMode reports whether scanMode is permitted for module under ADR-014 / migration 00009.
func IsValidScanMode(module, scanMode string) bool {
	modes, ok := validScanModesByModule[strings.TrimSpace(module)]
	if !ok {
		return false
	}
	_, valid := modes[strings.TrimSpace(scanMode)]
	return valid
}

// IsValidStatus reports whether s is a valid test_plans status.
func IsValidStatus(s string) bool {
	return s == StatusDraft || s == StatusReady || s == StatusArchived
}

// NormalizeTitle validates and trims a test plan title (3..200 UTF-8 non-control runes).
func NormalizeTitle(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return "", ErrValidation
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", ErrValidation
		}
	}
	length := utf8.RuneCountInString(trimmed)
	if length < MinTitleLength || length > MaxTitleLength {
		return "", ErrValidation
	}
	return trimmed, nil
}

// NormalizeOptionalUUID validates an optional UUID pointer, rejecting empty strings.
func NormalizeOptionalUUID(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	norm, ok := project.NormalizeUUID(*raw)
	if !ok {
		return nil, ErrValidation
	}
	return &norm, nil
}

// NormalizeUUIDSlice trims, validates, and deduplicates a slice of UUID strings preserving order.
func NormalizeUUIDSlice(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		norm, ok := project.NormalizeUUID(raw)
		if !ok {
			return nil, ErrValidation
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

// NormalizeToolsForModule validates and deduplicates tools allowed for module.
func NormalizeToolsForModule(module string, rawTools []string, useDefaultIfEmpty bool) ([]string, error) {
	allowed, ok := allowedToolsByModule[module]
	if !ok {
		return nil, &PolicyRejection{ReasonCode: "INVALID_MODULE", Message: "Unsupported test plan module"}
	}
	if len(rawTools) == 0 {
		if useDefaultIfEmpty {
			if def, hasDef := defaultToolsByModule[module]; hasDef {
				out := make([]string, len(def))
				copy(out, def)
				return out, nil
			}
		}
		return nil, &PolicyRejection{ReasonCode: "TOOLS_REQUIRED", Message: fmt.Sprintf("Module %q requires at least one allowed tool", module)}
	}

	seen := make(map[string]struct{}, len(rawTools))
	out := make([]string, 0, len(rawTools))
	for _, item := range rawTools {
		tool := strings.ToLower(strings.TrimSpace(item))
		if tool == "" {
			return nil, ErrValidation
		}
		if _, permitted := allowed[tool]; !permitted {
			return nil, &PolicyRejection{
				ReasonCode: "TOOL_NOT_ALLOWED_FOR_MODULE",
				Message:    fmt.Sprintf("Tool %q is not allowed for module %q", tool, module),
			}
		}
		if _, dup := seen[tool]; dup {
			continue
		}
		seen[tool] = struct{}{}
		out = append(out, tool)
	}
	return out, nil
}

// ValidateModuleScanMode verifies module and scan_mode match chk_test_plans_module_scan_mode.
func ValidateModuleScanMode(module, rawScanMode string, defaultIfEmpty bool) (string, error) {
	modes, ok := validScanModesByModule[module]
	if !ok {
		return "", &PolicyRejection{ReasonCode: "INVALID_MODULE", Message: "Unsupported test plan module"}
	}
	mode := strings.TrimSpace(rawScanMode)
	if mode == "" && defaultIfEmpty {
		return defaultScanModeByModule[module], nil
	}
	if _, valid := modes[mode]; !valid {
		return "", &PolicyRejection{
			ReasonCode: "INVALID_SCAN_MODE",
			Message:    fmt.Sprintf("Scan mode %q is not valid for module %q", mode, module),
		}
	}
	return mode, nil
}

// NormalizeParameters clones and validates plan parameters (timeout_seconds bounds, JSON safety).
func NormalizeParameters(raw map[string]any) (map[string]any, error) {
	if raw == nil {
		return map[string]any{}, nil
	}
	// Round-trip through JSON with UseNumber to reject non-JSON values (NaN/Inf/funcs) and normalize maps cleanly.
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, ErrValidation
	}
	var cloned map[string]any
	if err := json.Unmarshal(b, &cloned); err != nil {
		return nil, ErrValidation
	}
	if cloned == nil {
		cloned = map[string]any{}
	}
	if rawTimeout, exists := cloned["timeout_seconds"]; exists && rawTimeout != nil {
		num, ok := rawTimeout.(float64)
		if !ok || num != float64(int(num)) || int(num) < MinTimeoutSeconds || int(num) > MaxTimeoutSeconds {
			return nil, &PolicyRejection{
				ReasonCode: "INVALID_TIMEOUT_SECONDS",
				Message:    fmt.Sprintf("parameters.timeout_seconds must be an integer between %d and %d", MinTimeoutSeconds, MaxTimeoutSeconds),
			}
		}
	}
	return cloned, nil
}

// NormalizeCreateInput validates syntactic/module/tool/parameter constraints on CreateInput.
func NormalizeCreateInput(in CreateInput) (CreateInput, error) {
	targetID, ok := project.NormalizeUUID(in.TargetID)
	if !ok {
		return CreateInput{}, ErrValidation
	}
	aiSessionID, err := NormalizeOptionalUUID(in.AISessionID)
	if err != nil {
		return CreateInput{}, err
	}
	title, err := NormalizeTitle(in.Title)
	if err != nil {
		return CreateInput{}, err
	}

	module := strings.TrimSpace(in.Module)
	if !IsValidModule(module) {
		return CreateInput{}, ErrValidation
	}
	scanMode, err := ValidateModuleScanMode(module, in.ScanMode, true)
	if err != nil {
		return CreateInput{}, err
	}
	tools, err := NormalizeToolsForModule(module, in.Tools, true)
	if err != nil {
		return CreateInput{}, err
	}
	params, err := NormalizeParameters(in.Parameters)
	if err != nil {
		return CreateInput{}, err
	}
	tcIDs, err := NormalizeUUIDSlice(in.TestCaseIDs)
	if err != nil {
		return CreateInput{}, err
	}
	if len(tcIDs) > 0 && module != ModuleAutomation {
		return CreateInput{}, &PolicyRejection{
			ReasonCode: "TEST_CASES_MODULE_MISMATCH",
			Message:    "test_case_ids can only be attached to automation test plans",
		}
	}

	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = StatusDraft
	}
	if status != StatusDraft && status != StatusReady {
		return CreateInput{}, ErrValidation
	}

	return CreateInput{
		TargetID:    targetID,
		AISessionID: aiSessionID,
		Title:       title,
		Module:      module,
		ScanMode:    scanMode,
		Tools:       tools,
		Parameters:  params,
		TestCaseIDs: tcIDs,
		Status:      status,
	}, nil
}

// NormalizeListFilter validates and applies defaults on ListFilter.
func NormalizeListFilter(in ListFilter) (ListFilter, error) {
	out := ListFilter{
		Page:  in.Page,
		Limit: in.Limit,
	}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return ListFilter{}, ErrValidation
	}
	if in.Module != nil {
		m := strings.TrimSpace(*in.Module)
		if !IsValidModule(m) {
			return ListFilter{}, ErrValidation
		}
		out.Module = &m
	}
	if in.Status != nil {
		s := strings.TrimSpace(*in.Status)
		if !IsValidStatus(s) {
			return ListFilter{}, ErrValidation
		}
		out.Status = &s
	}
	if in.TargetID != nil {
		tid, ok := project.NormalizeUUID(*in.TargetID)
		if !ok {
			return ListFilter{}, ErrValidation
		}
		out.TargetID = &tid
	}
	return out, nil
}
