// Package defect implements SENTRIQ functional defect management, idempotent
// automated defect creation from failed functional test executions, manual QA
// defect logging, triage workflows, and evidence/test-case linkage.
package defect

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/feature"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// SourceAutomated denotes a defect created automatically from a failed functional test_case_execution.
	SourceAutomated = "automated"
	// SourceManual denotes a defect created manually by a QA Engineer.
	SourceManual = "manual"

	DefectTypeUI           = "ui"
	DefectTypeNavigation   = "navigation"
	DefectTypeForm         = "form"
	DefectTypeValidation   = "validation"
	DefectTypeAPI          = "api"
	DefectTypeAssertion    = "assertion"
	DefectTypeRuntimeError = "runtime_error"

	PriorityBlocker = "Blocker"
	PriorityHigh    = "High"
	PriorityMedium  = "Medium"
	PriorityLow     = "Low"

	StatusOpen          = "open"
	StatusTriaged       = "triaged"
	StatusResolved      = "resolved"
	StatusFalsePositive = "false_positive"

	MinTitleLength  = 3
	MaxTitleLength  = 250
	MaxTextLength   = 4000
	MaxNoteLength   = 2000
	MaxSearchLength = 100

	DefaultPage  = project.DefaultPage
	DefaultLimit = project.DefaultLimit
	MaxLimit     = project.MaxLimit
)

var (
	ErrNilDB           = errors.New("defect: database handle must not be nil")
	ErrNilTx           = errors.New("defect: transaction handle must not be nil")
	ErrNilAuditService = errors.New("defect: audit service must not be nil")
	ErrValidation      = errors.New("defect: validation failed")
	ErrPolicyRejected  = errors.New("defect: policy validation rejected defect")
	ErrNotFound        = errors.New("defect: resource not found")
	ErrForbidden       = errors.New("defect: caller does not own project")
	ErrProjectArchived = errors.New("defect: archived project cannot be modified")
	ErrDuplicateDefect = errors.New("defect: duplicate automated defect for execution")
)

type Pagination = project.Pagination
type ActorContext = project.ActorContext

// PolicyRejection carries a domain policy failure reason mapped to HTTP 422.
type PolicyRejection struct {
	ReasonCode string
	Message    string
}

func (p *PolicyRejection) Error() string {
	return fmt.Sprintf("%s: %s (%s)", ErrPolicyRejected.Error(), p.Message, p.ReasonCode)
}

func (p *PolicyRejection) Unwrap() error {
	return ErrPolicyRejected
}

// Defect mirrors a row of the PostgreSQL defects table.
type Defect struct {
	ID                  string     `json:"id"`
	ProjectID           string     `json:"project_id"`
	ExecutionResultID   *string    `json:"execution_result_id"`
	TestCaseID          *string    `json:"test_case_id"`
	TestCaseExecutionID *string    `json:"test_case_execution_id"`
	SourceType          string     `json:"source_type"`
	Title               string     `json:"title"`
	Description         string     `json:"description"`
	DefectType          string     `json:"defect_type"`
	Priority            string     `json:"priority"`
	ExpectedBehavior    string     `json:"expected_behavior"`
	ActualBehavior      string     `json:"actual_behavior"`
	StepIndex           *int       `json:"step_index"`
	Status              string     `json:"status"`
	TriageNote          string     `json:"triage_note"`
	AIRecommendation    string     `json:"ai_recommendation"`
	CreatedBy           *string    `json:"created_by"`
	UpdatedBy           *string    `json:"updated_by"`
	TriagedAt           *time.Time `json:"triaged_at"`
	ResolvedAt          *time.Time `json:"resolved_at"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// Detail extends Defect with linked test case metadata and verified evidence items.
type Detail struct {
	Defect
	TestCaseCode  *string         `json:"test_case_code"`
	TestCaseTitle *string         `json:"test_case_title"`
	Evidence      []evidence.Item `json:"evidence"`
}

// CreateManualInput holds inputs for QA Engineer manual defect creation.
type CreateManualInput struct {
	ExecutionResultID   *string
	TestCaseID          *string
	TestCaseExecutionID *string
	Title               string
	Description         string
	DefectType          string
	Priority            string
	ExpectedBehavior    string
	ActualBehavior      string
	StepIndex           *int
	TriageNote          string
}

// CreateAutomatedInput holds verified fields for idempotent automated defect creation from a FAIL functional test_case_execution.
type CreateAutomatedInput struct {
	ProjectID           string
	ExecutionResultID   string
	TestCaseID          string
	TestCaseExecutionID string
	Title               string
	Description         string
	DefectType          string
	Priority            string
	ExpectedBehavior    string
	ActualBehavior      string
	StepIndex           *int
	CreatedBy           *string
}

// UpdateInput holds optional fields for patching/triaging a defect.
type UpdateInput struct {
	Status           *string
	Priority         *string
	DefectType       *string
	Title            *string
	Description      *string
	ExpectedBehavior *string
	ActualBehavior   *string
	TriageNote       *string
}

// ListFilter configures filtering and pagination for List and Export.
type ListFilter struct {
	Status            *string
	Priority          *string
	DefectType        *string
	SourceType        *string
	TestCaseID        *string
	ExecutionResultID *string
	Search            *string
	Page              int
	Limit             int
}

// ListResult bundles paginated defects, summary counts by status, and pagination metadata.
type ListResult struct {
	Items      []Defect       `json:"items"`
	Summary    map[string]int `json:"summary"`
	Pagination Pagination     `json:"pagination"`
}

var (
	validDefectTypes = map[string]struct{}{
		DefectTypeUI: {}, DefectTypeNavigation: {}, DefectTypeForm: {},
		DefectTypeValidation: {}, DefectTypeAPI: {}, DefectTypeAssertion: {}, DefectTypeRuntimeError: {},
	}
	validPriorities = map[string]struct{}{
		PriorityBlocker: {}, PriorityHigh: {}, PriorityMedium: {}, PriorityLow: {},
	}
	validStatuses = map[string]struct{}{
		StatusOpen: {}, StatusTriaged: {}, StatusResolved: {}, StatusFalsePositive: {},
	}
	validSources = map[string]struct{}{
		SourceAutomated: {}, SourceManual: {},
	}
)

func IsValidDefectType(v string) bool { _, ok := validDefectTypes[v]; return ok }
func IsValidPriority(v string) bool   { _, ok := validPriorities[v]; return ok }
func IsValidStatus(v string) bool     { _, ok := validStatuses[v]; return ok }
func IsValidSourceType(v string) bool { _, ok := validSources[v]; return ok }

func NormalizeTitle(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: title must be valid UTF-8", ErrValidation)
	}
	trimmed := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(trimmed)
	if n < MinTitleLength || n > MaxTitleLength {
		return "", fmt.Errorf("%w: title must be %d..%d characters", ErrValidation, MinTitleLength, MaxTitleLength)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: title contains control characters", ErrValidation)
		}
	}
	return trimmed, nil
}

func NormalizeText(raw string, maxLen int) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: text field must be valid UTF-8", ErrValidation)
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: text field must not contain NUL bytes", ErrValidation)
	}
	if utf8.RuneCountInString(raw) > maxLen {
		return "", fmt.Errorf("%w: text field exceeds %d characters", ErrValidation, maxLen)
	}
	return strings.TrimSpace(raw), nil
}

func NormalizeOptionalUUID(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, nil
	}
	norm, ok := project.NormalizeUUID(trimmed)
	if !ok {
		return nil, fmt.Errorf("%w: invalid UUID identifier", ErrValidation)
	}
	return &norm, nil
}

func NormalizeCreateManualInput(in CreateManualInput) (CreateManualInput, error) {
	var out CreateManualInput
	var err error
	if out.ExecutionResultID, err = NormalizeOptionalUUID(in.ExecutionResultID); err != nil {
		return CreateManualInput{}, err
	}
	if out.TestCaseID, err = NormalizeOptionalUUID(in.TestCaseID); err != nil {
		return CreateManualInput{}, err
	}
	if out.TestCaseExecutionID, err = NormalizeOptionalUUID(in.TestCaseExecutionID); err != nil {
		return CreateManualInput{}, err
	}
	if out.Title, err = NormalizeTitle(in.Title); err != nil {
		return CreateManualInput{}, err
	}
	if out.Description, err = NormalizeText(in.Description, MaxTextLength); err != nil {
		return CreateManualInput{}, err
	}
	dt := strings.TrimSpace(in.DefectType)
	if !IsValidDefectType(dt) {
		return CreateManualInput{}, fmt.Errorf("%w: invalid defect_type", ErrValidation)
	}
	out.DefectType = dt

	pr := strings.TrimSpace(in.Priority)
	if pr == "" {
		pr = PriorityHigh
	}
	if !IsValidPriority(pr) {
		return CreateManualInput{}, fmt.Errorf("%w: invalid priority", ErrValidation)
	}
	out.Priority = pr

	if out.ExpectedBehavior, err = NormalizeText(in.ExpectedBehavior, MaxTextLength); err != nil {
		return CreateManualInput{}, err
	}
	if out.ActualBehavior, err = NormalizeText(in.ActualBehavior, MaxTextLength); err != nil {
		return CreateManualInput{}, err
	}
	if in.StepIndex != nil {
		if *in.StepIndex < 1 {
			return CreateManualInput{}, fmt.Errorf("%w: step_index must be >= 1", ErrValidation)
		}
		v := *in.StepIndex
		out.StepIndex = &v
	}
	if out.TriageNote, err = NormalizeText(in.TriageNote, MaxNoteLength); err != nil {
		return CreateManualInput{}, err
	}
	return out, nil
}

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
	var err error
	if out.TestCaseID, err = NormalizeOptionalUUID(in.TestCaseID); err != nil {
		return ListFilter{}, err
	}
	if out.ExecutionResultID, err = NormalizeOptionalUUID(in.ExecutionResultID); err != nil {
		return ListFilter{}, err
	}
	if in.Status != nil {
		v := strings.TrimSpace(*in.Status)
		if !IsValidStatus(v) {
			return ListFilter{}, fmt.Errorf("%w: invalid status filter", ErrValidation)
		}
		out.Status = &v
	}
	if in.Priority != nil {
		v := strings.TrimSpace(*in.Priority)
		if !IsValidPriority(v) {
			return ListFilter{}, fmt.Errorf("%w: invalid priority filter", ErrValidation)
		}
		out.Priority = &v
	}
	if in.DefectType != nil {
		v := strings.TrimSpace(*in.DefectType)
		if !IsValidDefectType(v) {
			return ListFilter{}, fmt.Errorf("%w: invalid defect_type filter", ErrValidation)
		}
		out.DefectType = &v
	}
	if in.SourceType != nil {
		v := strings.TrimSpace(*in.SourceType)
		if !IsValidSourceType(v) {
			return ListFilter{}, fmt.Errorf("%w: invalid source_type filter", ErrValidation)
		}
		out.SourceType = &v
	}
	if in.Search != nil {
		s := strings.TrimSpace(*in.Search)
		if s != "" {
			if !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxSearchLength {
				return ListFilter{}, ErrValidation
			}
			for _, r := range s {
				if unicode.IsControl(r) {
					return ListFilter{}, ErrValidation
				}
			}
			out.Search = &s
		}
	}
	return out, nil
}

// EscapeLikePattern reuses feature.EscapeLikePattern for safe ILIKE matching.
func EscapeLikePattern(raw string) string {
	return feature.EscapeLikePattern(raw)
}
