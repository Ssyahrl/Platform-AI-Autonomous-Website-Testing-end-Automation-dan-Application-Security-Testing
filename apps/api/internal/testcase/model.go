// Package testcase implements SENTRIQ unified QA test_cases CRUD, manual &
// AI-observed provenance verification, review & enable/disable lifecycles,
// execution history preservation, and synchronized plan_hash updates.
package testcase

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/feature"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// ClassificationPositive verifies happy-path behavior.
	ClassificationPositive = "Positive"
	// ClassificationNegative verifies error/validation rejections.
	ClassificationNegative = "Negative"
	// ClassificationBoundary verifies boundary conditions.
	ClassificationBoundary = "Boundary"

	// SourceObserved represents a test case grounded in an exploration observation.
	SourceObserved = "observed"
	// SourceAIRecommended represents an AI-proposed test case without direct observation.
	SourceAIRecommended = "ai_recommended"
	// SourceManual represents a manually authored QA test case.
	SourceManual = "manual"

	// ReviewAISuggested is the initial unapproved review state for all new or materially edited cases.
	ReviewAISuggested = "ai_suggested"
	// ReviewApproved marks a test case approved by the QA Engineer for execution.
	ReviewApproved = "approved"
	// ReviewRejected marks a test case rejected during review.
	ReviewRejected = "rejected"

	// PriorityCritical represents critical priority.
	PriorityCritical = "Critical"
	// PriorityHigh represents high priority.
	PriorityHigh = "High"
	// PriorityMedium represents medium priority.
	PriorityMedium = "Medium"
	// PriorityLow represents low priority.
	PriorityLow = "Low"

	// MinCodeLength is the minimum trimmed rune length for test_case_code.
	MinCodeLength = 2
	// MaxCodeLength is the maximum trimmed rune length for test_case_code.
	MaxCodeLength = 40
	// MinTitleLength is the minimum trimmed rune length for test case title.
	MinTitleLength = 3
	// MaxTitleLength is the maximum trimmed rune length for test case title.
	MaxTitleLength = 250
	// MaxTextLength is the maximum rune length for objective/preconditions/expected_result/notes.
	MaxTextLength = 4000
	// MaxAssigneeLength is the maximum rune length for assignee_1 and assignee_2.
	MaxAssigneeLength = 120
	// MaxReviewNoteLength is the maximum rune length for review notes recorded in audit logs.
	MaxReviewNoteLength = 1000
	// MaxSearchLength is the maximum rune length for list search filters.
	MaxSearchLength = 100

	// DefaultPage is the 1-based default list page.
	DefaultPage = project.DefaultPage
	// DefaultLimit is the default list page size.
	DefaultLimit = project.DefaultLimit
	// MaxLimit is the maximum list page size.
	MaxLimit = project.MaxLimit
)

var (
	// ErrNilDB indicates a nil *sql.DB was passed to a constructor.
	ErrNilDB = errors.New("testcase: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was passed to a transactional repository method.
	ErrNilTx = errors.New("testcase: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil auditlog recorder was passed.
	ErrNilAuditService = errors.New("testcase: audit service must not be nil")
	// ErrNilPlanRepository indicates a nil plan repository was passed.
	ErrNilPlanRepository = errors.New("testcase: plan repository must not be nil")
	// ErrNilTargetRepository indicates a nil target repository was passed.
	ErrNilTargetRepository = errors.New("testcase: target repository must not be nil")
	// ErrNilScopeRepository indicates a nil scope repository was passed.
	ErrNilScopeRepository = errors.New("testcase: scope repository must not be nil")
	// ErrValidation indicates syntactic/structural input validation failure (HTTP 400).
	ErrValidation = errors.New("testcase: validation failed")
	// ErrPolicyRejected indicates provenance/target/plan/review domain policy rejection (HTTP 422).
	ErrPolicyRejected = errors.New("testcase: policy validation rejected test case")
	// ErrNotFound indicates the requested project or test case does not exist (HTTP 404).
	ErrNotFound = errors.New("testcase: resource not found")
	// ErrForbidden indicates the authenticated caller does not own the parent project (HTTP 403).
	ErrForbidden = errors.New("testcase: caller does not own project")
	// ErrDuplicateCode indicates the project already uses test_case_code (HTTP 409).
	ErrDuplicateCode = errors.New("testcase: duplicate test_case_code in project")
	// ErrProjectArchived indicates mutations cannot proceed on an archived project (HTTP 409).
	ErrProjectArchived = errors.New("testcase: archived project cannot be modified")
	// ErrTestCaseHasExecutions indicates hard delete is blocked when test_case_executions exist (HTTP 409).
	ErrTestCaseHasExecutions = errors.New("testcase: cannot delete test case with execution history")
	// ErrExecutionInFlight indicates mutation is blocked while an execution is QUEUED or RUNNING (HTTP 409).
	ErrExecutionInFlight = errors.New("testcase: test case currently has an active execution")
	// ErrBoundToActiveApproval indicates mutation is blocked because its plan has an active approval (HTTP 409).
	ErrBoundToActiveApproval = errors.New("testcase: test case belongs to a plan bound to an active approval")
	// ErrPlanLocked indicates linking/unlinking against an archived or execution-locked plan was rejected (HTTP 409).
	ErrPlanLocked = errors.New("testcase: target test plan is archived or locked")
)

// PolicyRejection carries a safe semantic rejection code and explanation (HTTP 422).
type PolicyRejection struct {
	ReasonCode string
	Message    string
}

// Error returns the safe message.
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

// Pagination re-exports project.Pagination.
type Pagination = project.Pagination

// ActorContext re-exports project.ActorContext.
type ActorContext = project.ActorContext

// TestCase represents a persisted row in test_cases.
type TestCase struct {
	ID                    string         `json:"id"`
	ProjectID             string         `json:"project_id"`
	TargetID              string         `json:"target_id"`
	FeatureID             *string        `json:"feature_id"`
	TestPlanID            *string        `json:"test_plan_id"`
	ObservationID         *string        `json:"observation_id"`
	TestCaseCode          string         `json:"test_case_code"`
	Classification        string         `json:"classification"`
	Title                 string         `json:"title"`
	Objective             string         `json:"objective"`
	SourceType            string         `json:"source_type"`
	ReviewStatus          string         `json:"review_status"`
	Priority              string         `json:"priority"`
	Preconditions         string         `json:"preconditions"`
	TestData              map[string]any `json:"test_data"`
	Steps                 []any          `json:"steps"`
	ExpectedResult        string         `json:"expected_result"`
	Assertions            []any          `json:"assertions"`
	Dependencies          []string       `json:"dependencies"`
	Assignee1             string         `json:"assignee_1"`
	Assignee2             string         `json:"assignee_2"`
	Notes                 string         `json:"notes"`
	IsEnabled             bool           `json:"is_enabled"`
	OrderIndex            int            `json:"order_index"`
	LatestExecutionStatus string         `json:"latest_execution_status"`
	LatestExecutionCaseID *string        `json:"latest_execution_case_id"`
	CreatedBy             string         `json:"created_by"`
	CreatedAt             time.Time      `json:"created_at"`
	UpdatedAt             time.Time      `json:"updated_at"`
}

// ObservationSummary summarizes linked exploration_observations provenance.
type ObservationSummary struct {
	ID              string    `json:"id"`
	ExplorationID   string    `json:"exploration_id"`
	TargetID        string    `json:"target_id"`
	ObservationType string    `json:"observation_type"`
	ObservedURL     string    `json:"observed_url"`
	PageTitle       string    `json:"page_title"`
	ObservedAt      time.Time `json:"observed_at"`
}

// ReviewSummary summarizes the latest immutable test_case.reviewed audit record.
type ReviewSummary struct {
	Decision   string    `json:"decision"`
	ReviewedBy string    `json:"reviewed_by"`
	ReviewedAt time.Time `json:"reviewed_at"`
	ReviewNote string    `json:"review_note"`
}

// ExecutionSummary summarizes one immutable row in test_case_executions.
type ExecutionSummary struct {
	ID             string     `json:"id"`
	ExecutionJobID string     `json:"execution_job_id"`
	Status         string     `json:"status"`
	ActualResult   string     `json:"actual_result"`
	DurationMS     int64      `json:"duration_ms"`
	TriggeredBy    string     `json:"triggered_by"`
	StartedAt      *time.Time `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at"`
	CreatedAt      time.Time  `json:"created_at"`
}

// Detail extends TestCase with provenance, review, and execution history summaries.
type Detail struct {
	TestCase
	FeatureName     *string             `json:"feature_name"`
	TestPlanTitle   *string             `json:"test_plan_title"`
	Observation     *ObservationSummary `json:"observation"`
	LatestReview    *ReviewSummary      `json:"latest_review"`
	ExecutionsCount int                 `json:"executions_count"`
	Executions      []ExecutionSummary  `json:"executions"`
}

// ListSummary holds dynamic counts across the filtered/project dataset.
type ListSummary struct {
	ClassificationSummary map[string]int `json:"classification_summary"`
	ExecutionSummary      map[string]int `json:"execution_summary"`
	ReviewSummary         map[string]int `json:"review_summary"`
}

// CreateInput holds normalized fields for creating a test case.
type CreateInput struct {
	TargetID       string
	FeatureID      *string
	TestPlanID     *string
	ObservationID  *string
	ExplorationID  *string
	TestCaseCode   *string
	Classification string
	Title          string
	Objective      string
	SourceType     string
	Priority       string
	Preconditions  string
	TestData       map[string]any
	Steps          []any
	ExpectedResult string
	Assertions     []any
	Dependencies   []string
	Assignee1      string
	Assignee2      string
	Notes          string
	IsEnabled      *bool
	OrderIndex     int
}

// UpdateInput holds optional fields for patching a test case.
type UpdateInput struct {
	FeatureID       *string
	ClearFeatureID  bool
	TestPlanID      *string
	ClearTestPlanID bool
	TestCaseCode    *string
	Classification  *string
	Title           *string
	Objective       *string
	Priority        *string
	Preconditions   *string
	TestData        *map[string]any
	Steps           *[]any
	ExpectedResult  *string
	Assertions      *[]any
	Dependencies    *[]string
	Assignee1       *string
	Assignee2       *string
	Notes           *string
	IsEnabled       *bool
	OrderIndex      *int
}

// ReviewInput holds decision parameters for approving or rejecting a test case.
type ReviewInput struct {
	Decision   string
	ReviewNote string
}

// ListFilter configures pagination and filtering for List.
type ListFilter struct {
	FeatureID             *string
	TestPlanID            *string
	TargetID              *string
	Classification        *string
	SourceType            *string
	ReviewStatus          *string
	LatestExecutionStatus *string
	IsEnabled             *bool
	Search                *string
	Page                  int
	Limit                 int
}

// ListResult bundles paginated test cases and dynamic summary counters.
type ListResult struct {
	Items      []TestCase  `json:"items"`
	Summary    ListSummary `json:"summary"`
	Pagination Pagination  `json:"pagination"`
}

var validClassifications = map[string]struct{}{
	ClassificationPositive: {},
	ClassificationNegative: {},
	ClassificationBoundary: {},
}

var validSourceTypes = map[string]struct{}{
	SourceObserved:      {},
	SourceAIRecommended: {},
	SourceManual:        {},
}

var validReviewStatuses = map[string]struct{}{
	ReviewAISuggested: {},
	ReviewApproved:    {},
	ReviewRejected:    {},
}

var validPriorities = map[string]struct{}{
	PriorityCritical: {},
	PriorityHigh:     {},
	PriorityMedium:   {},
	PriorityLow:      {},
}

var validExecutionStatuses = map[string]struct{}{
	"NOT EXECUTED": {},
	"QUEUED":       {},
	"RUNNING":      {},
	"PASS":         {},
	"FAIL":         {},
	"BLOCKED":      {},
	"SKIPPED":      {},
	"ERROR":        {},
}

// IsValidClassification reports whether c is Positive, Negative, or Boundary.
func IsValidClassification(c string) bool {
	_, ok := validClassifications[c]
	return ok
}

// IsValidSourceType reports whether s is observed, ai_recommended, or manual.
func IsValidSourceType(s string) bool {
	_, ok := validSourceTypes[s]
	return ok
}

// IsValidReviewStatus reports whether s is ai_suggested, approved, or rejected.
func IsValidReviewStatus(s string) bool {
	_, ok := validReviewStatuses[s]
	return ok
}

// IsValidPriority reports whether p is Critical, High, Medium, or Low.
func IsValidPriority(p string) bool {
	_, ok := validPriorities[p]
	return ok
}

// IsValidExecutionStatus reports whether s is one of the 8 execution statuses in migration 00010.
func IsValidExecutionStatus(s string) bool {
	_, ok := validExecutionStatuses[s]
	return ok
}

// NormalizeCode validates test_case_code (2..40 non-control printable chars without spaces).
func NormalizeCode(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return "", ErrValidation
	}
	length := utf8.RuneCountInString(trimmed)
	if length < MinCodeLength || length > MaxCodeLength {
		return "", ErrValidation
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", ErrValidation
		}
	}
	return trimmed, nil
}

// NormalizeTitle validates test case title (3..250 UTF-8 non-control runes).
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

// NormalizeText validates multi-line text fields with explicit min/max trimmed rune constraints.
func NormalizeText(raw string, minTrimmed, maxTotal int, trim bool) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrValidation
	}
	for _, r := range raw {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return "", ErrValidation
		}
	}
	val := raw
	if trim {
		val = strings.TrimSpace(raw)
	}
	if utf8.RuneCountInString(strings.TrimSpace(val)) < minTrimmed {
		return "", ErrValidation
	}
	if utf8.RuneCountInString(val) > maxTotal {
		return "", ErrValidation
	}
	return val, nil
}

// NormalizeJSONObject ensures m is a non-nil JSON-serializable map[string]any.
func NormalizeJSONObject(m map[string]any) (map[string]any, error) {
	if m == nil {
		return map[string]any{}, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, ErrValidation
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, ErrValidation
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// NormalizeJSONArray ensures s is a non-nil JSON-serializable []any.
func NormalizeJSONArray(s []any) ([]any, error) {
	if s == nil {
		return []any{}, nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, ErrValidation
	}
	var out []any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, ErrValidation
	}
	if out == nil {
		out = []any{}
	}
	return out, nil
}

// NormalizeStringSlice validates a non-nil string slice for dependencies.
func NormalizeStringSlice(s []string) ([]string, error) {
	if s == nil {
		return []string{}, nil
	}
	out := make([]string, 0, len(s))
	for _, item := range s {
		val, err := NormalizeText(item, 1, 200, true)
		if err != nil {
			return nil, ErrValidation
		}
		out = append(out, val)
	}
	return out, nil
}

// NormalizeOptionalUUID validates an optional pointer UUID string.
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

// NormalizeCreateInput validates and normalizes CreateInput.
func NormalizeCreateInput(in CreateInput) (CreateInput, error) {
	targetID, ok := project.NormalizeUUID(in.TargetID)
	if !ok {
		return CreateInput{}, ErrValidation
	}
	featID, err := NormalizeOptionalUUID(in.FeatureID)
	if err != nil {
		return CreateInput{}, err
	}
	planID, err := NormalizeOptionalUUID(in.TestPlanID)
	if err != nil {
		return CreateInput{}, err
	}
	obsID, err := NormalizeOptionalUUID(in.ObservationID)
	if err != nil {
		return CreateInput{}, err
	}
	expID, err := NormalizeOptionalUUID(in.ExplorationID)
	if err != nil {
		return CreateInput{}, err
	}

	var codePtr *string
	if in.TestCaseCode != nil && strings.TrimSpace(*in.TestCaseCode) != "" {
		c, err := NormalizeCode(*in.TestCaseCode)
		if err != nil {
			return CreateInput{}, err
		}
		codePtr = &c
	}

	cls := strings.TrimSpace(in.Classification)
	if !IsValidClassification(cls) {
		return CreateInput{}, ErrValidation
	}
	title, err := NormalizeTitle(in.Title)
	if err != nil {
		return CreateInput{}, err
	}
	objective, err := NormalizeText(in.Objective, 0, MaxTextLength, false)
	if err != nil {
		return CreateInput{}, err
	}
	src := strings.TrimSpace(in.SourceType)
	if !IsValidSourceType(src) {
		return CreateInput{}, ErrValidation
	}
	if src == SourceObserved && obsID == nil {
		return CreateInput{}, &PolicyRejection{
			ReasonCode: "OBSERVATION_REQUIRED",
			Message:    "Test cases with source_type='observed' require observation_id",
		}
	}

	priority := strings.TrimSpace(in.Priority)
	if priority == "" {
		priority = PriorityMedium
	}
	if !IsValidPriority(priority) {
		return CreateInput{}, ErrValidation
	}

	precond, err := NormalizeText(in.Preconditions, 0, MaxTextLength, false)
	if err != nil {
		return CreateInput{}, err
	}
	testData, err := NormalizeJSONObject(in.TestData)
	if err != nil {
		return CreateInput{}, err
	}
	steps, err := NormalizeJSONArray(in.Steps)
	if err != nil {
		return CreateInput{}, err
	}
	expected, err := NormalizeText(in.ExpectedResult, 1, MaxTextLength, true)
	if err != nil {
		return CreateInput{}, err
	}
	assertions, err := NormalizeJSONArray(in.Assertions)
	if err != nil {
		return CreateInput{}, err
	}
	deps, err := NormalizeStringSlice(in.Dependencies)
	if err != nil {
		return CreateInput{}, err
	}
	a1, err := NormalizeText(in.Assignee1, 0, MaxAssigneeLength, true)
	if err != nil {
		return CreateInput{}, err
	}
	a2, err := NormalizeText(in.Assignee2, 0, MaxAssigneeLength, true)
	if err != nil {
		return CreateInput{}, err
	}
	notes, err := NormalizeText(in.Notes, 0, MaxTextLength, false)
	if err != nil {
		return CreateInput{}, err
	}
	if in.OrderIndex < 0 {
		return CreateInput{}, ErrValidation
	}

	enabledVal := true
	if in.IsEnabled != nil {
		enabledVal = *in.IsEnabled
	}

	return CreateInput{
		TargetID:       targetID,
		FeatureID:      featID,
		TestPlanID:     planID,
		ObservationID:  obsID,
		ExplorationID:  expID,
		TestCaseCode:   codePtr,
		Classification: cls,
		Title:          title,
		Objective:      objective,
		SourceType:     src,
		Priority:       priority,
		Preconditions:  precond,
		TestData:       testData,
		Steps:          steps,
		ExpectedResult: expected,
		Assertions:     assertions,
		Dependencies:   deps,
		Assignee1:      a1,
		Assignee2:      a2,
		Notes:          notes,
		IsEnabled:      &enabledVal,
		OrderIndex:     in.OrderIndex,
	}, nil
}

// NormalizeReviewInput validates ReviewInput.
func NormalizeReviewInput(in ReviewInput) (ReviewInput, error) {
	decision := strings.TrimSpace(in.Decision)
	if decision != ReviewApproved && decision != ReviewRejected {
		return ReviewInput{}, ErrValidation
	}
	note, err := NormalizeText(in.ReviewNote, 0, MaxReviewNoteLength, true)
	if err != nil {
		return ReviewInput{}, err
	}
	return ReviewInput{
		Decision:   decision,
		ReviewNote: note,
	}, nil
}

// NormalizeListFilter validates and applies defaults on ListFilter.
func NormalizeListFilter(in ListFilter) (ListFilter, error) {
	out := ListFilter{
		IsEnabled: in.IsEnabled,
		Page:      in.Page,
		Limit:     in.Limit,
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
	if out.FeatureID, err = NormalizeOptionalUUID(in.FeatureID); err != nil {
		return ListFilter{}, err
	}
	if out.TestPlanID, err = NormalizeOptionalUUID(in.TestPlanID); err != nil {
		return ListFilter{}, err
	}
	if out.TargetID, err = NormalizeOptionalUUID(in.TargetID); err != nil {
		return ListFilter{}, err
	}

	if in.Classification != nil {
		c := strings.TrimSpace(*in.Classification)
		if !IsValidClassification(c) {
			return ListFilter{}, ErrValidation
		}
		out.Classification = &c
	}
	if in.SourceType != nil {
		s := strings.TrimSpace(*in.SourceType)
		if !IsValidSourceType(s) {
			return ListFilter{}, ErrValidation
		}
		out.SourceType = &s
	}
	if in.ReviewStatus != nil {
		r := strings.TrimSpace(*in.ReviewStatus)
		if !IsValidReviewStatus(r) {
			return ListFilter{}, ErrValidation
		}
		out.ReviewStatus = &r
	}
	if in.LatestExecutionStatus != nil {
		e := strings.TrimSpace(*in.LatestExecutionStatus)
		if !IsValidExecutionStatus(e) {
			return ListFilter{}, ErrValidation
		}
		out.LatestExecutionStatus = &e
	}
	if in.Search != nil {
		trimmed := strings.TrimSpace(*in.Search)
		if trimmed != "" {
			if !utf8.ValidString(trimmed) || utf8.RuneCountInString(trimmed) > MaxSearchLength {
				return ListFilter{}, ErrValidation
			}
			for _, r := range trimmed {
				if unicode.IsControl(r) {
					return ListFilter{}, ErrValidation
				}
			}
			out.Search = &trimmed
		}
	}
	return out, nil
}

// AutoGenerateCode derives a deterministic default TC code from a generated UUID.
func AutoGenerateCode(uuidStr string) string {
	clean := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(uuidStr)), "-", "")
	if len(clean) >= 8 {
		return fmt.Sprintf("TC-%s", clean[:8])
	}
	return "TC-MANUAL"
}

// EscapeLikePattern reuses feature.EscapeLikePattern for safe ILIKE matching.
func EscapeLikePattern(raw string) string {
	return feature.EscapeLikePattern(raw)
}
