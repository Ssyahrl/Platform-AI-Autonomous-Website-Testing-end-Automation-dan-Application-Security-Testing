// Package feature implements the SENTRIQ application feature/module domain model,
// PostgreSQL repository, and transactional service with project ownership isolation,
// provenance checks, test-case association safeguards, and audit trail recording.
package feature

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// MinNameLength is the minimum trimmed character length for feature names.
	MinNameLength = 2
	// MaxNameLength is the maximum trimmed character length for feature names.
	MaxNameLength = 150
	// MaxDescriptionLength is the maximum character length for feature descriptions.
	MaxDescriptionLength = 2000
	// MaxSearchLength is the maximum trimmed character length for feature search queries.
	MaxSearchLength = 100

	// DefaultPage is the 1-based default page index for feature listing.
	DefaultPage = project.DefaultPage
	// DefaultLimit is the default page size for feature listing.
	DefaultLimit = project.DefaultLimit
	// MaxLimit is the maximum permitted page size for feature listing.
	MaxLimit = project.MaxLimit
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied to a constructor.
	ErrNilDB = errors.New("feature: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied to a transactional repository method.
	ErrNilTx = errors.New("feature: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logging service was supplied.
	ErrNilAuditService = errors.New("feature: audit service must not be nil")
	// ErrValidation indicates request or query input failed domain validation.
	ErrValidation = errors.New("feature: validation failed")
	// ErrNotFound indicates the requested project or feature does not exist.
	ErrNotFound = errors.New("feature: resource not found")
	// ErrForbidden indicates the authenticated caller does not own the parent project.
	ErrForbidden = errors.New("feature: caller does not own project")
	// ErrDuplicateName indicates the project already has a feature with the same name.
	ErrDuplicateName = errors.New("feature: duplicate feature name in project")
	// ErrProjectArchived indicates mutations cannot be performed on an archived project.
	ErrProjectArchived = errors.New("feature: archived project cannot be modified")
	// ErrFeatureHasTestCases indicates hard delete is blocked while test cases reference the feature.
	ErrFeatureHasTestCases = errors.New("feature: cannot delete feature while linked test cases exist")
	// ErrInvalidProvenance indicates exploration_id or source_observation_id is invalid or not in the project.
	ErrInvalidProvenance = errors.New("feature: invalid or cross-project exploration/observation provenance")
)

// Pagination re-exports project.Pagination for consistent pagination metadata.
type Pagination = project.Pagination

// ActorContext re-exports project.ActorContext for consistent actor audit attribution.
type ActorContext = project.ActorContext

// Feature represents an application module / feature persisted in PostgreSQL.
type Feature struct {
	ID                  string    `json:"id"`
	ProjectID           string    `json:"project_id"`
	ExplorationID       *string   `json:"exploration_id"`
	SourceObservationID *string   `json:"source_observation_id"`
	Name                string    `json:"name"`
	Description         string    `json:"description"`
	TestCasesCount      int       `json:"test_cases_count"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// TestCaseSummary summarizes a test case linked to a feature without leaking heavy execution blobs.
type TestCaseSummary struct {
	ID                    string    `json:"id"`
	TargetID              string    `json:"target_id"`
	TestPlanID            *string   `json:"test_plan_id"`
	TestCaseCode          string    `json:"test_case_code"`
	Classification        string    `json:"classification"`
	Title                 string    `json:"title"`
	SourceType            string    `json:"source_type"`
	ReviewStatus          string    `json:"review_status"`
	Priority              string    `json:"priority"`
	IsEnabled             bool      `json:"is_enabled"`
	OrderIndex            int       `json:"order_index"`
	LatestExecutionStatus string    `json:"latest_execution_status"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// Detail extends Feature with its linked test cases inside the same project.
type Detail struct {
	Feature
	TestCases []TestCaseSummary `json:"test_cases"`
}

// CreateInput holds normalized inputs for creating a feature.
type CreateInput struct {
	Name                string
	Description         string
	ExplorationID       *string
	SourceObservationID *string
}

// UpdateInput holds optional fields for patching an existing feature.
type UpdateInput struct {
	Name        *string
	Description *string
}

// ListFilter configures pagination and optional search/exploration filtering.
type ListFilter struct {
	Search        *string
	ExplorationID *string
	Page          int
	Limit         int
}

// ListResult holds one page of features and pagination metadata.
type ListResult struct {
	Items      []Feature  `json:"items"`
	Pagination Pagination `json:"pagination"`
}

// ProjectOwnerState captures parent project ownership and lifecycle status.
type ProjectOwnerState struct {
	OwnerID string
	Status  string
}

// NormalizeName trims and validates a feature name (2..150 UTF-8 non-control runes).
func NormalizeName(raw string) (string, error) {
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
	if length < MinNameLength || length > MaxNameLength {
		return "", ErrValidation
	}
	return trimmed, nil
}

// NormalizeDescription validates a feature description (0..2000 UTF-8 runes, no disallowed control chars).
func NormalizeDescription(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrValidation
	}
	for _, r := range raw {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return "", ErrValidation
		}
	}
	if utf8.RuneCountInString(raw) > MaxDescriptionLength {
		return "", ErrValidation
	}
	return raw, nil
}

// NormalizeOptionalUUID validates an optional pointer UUID string, normalizing empty strings to nil.
func NormalizeOptionalUUID(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, ErrValidation
	}
	norm, ok := project.NormalizeUUID(trimmed)
	if !ok {
		return nil, ErrValidation
	}
	return &norm, nil
}

// NormalizeCreateInput validates and normalizes CreateInput.
func NormalizeCreateInput(in CreateInput) (CreateInput, error) {
	name, err := NormalizeName(in.Name)
	if err != nil {
		return CreateInput{}, err
	}
	desc, err := NormalizeDescription(in.Description)
	if err != nil {
		return CreateInput{}, err
	}
	expID, err := NormalizeOptionalUUID(in.ExplorationID)
	if err != nil {
		return CreateInput{}, err
	}
	obsID, err := NormalizeOptionalUUID(in.SourceObservationID)
	if err != nil {
		return CreateInput{}, err
	}
	return CreateInput{
		Name:                name,
		Description:         desc,
		ExplorationID:       expID,
		SourceObservationID: obsID,
	}, nil
}

// NormalizeUpdateInput validates and normalizes UpdateInput, requiring at least one field.
func NormalizeUpdateInput(in UpdateInput) (UpdateInput, error) {
	if in.Name == nil && in.Description == nil {
		return UpdateInput{}, ErrValidation
	}
	var out UpdateInput
	if in.Name != nil {
		name, err := NormalizeName(*in.Name)
		if err != nil {
			return UpdateInput{}, err
		}
		out.Name = &name
	}
	if in.Description != nil {
		desc, err := NormalizeDescription(*in.Description)
		if err != nil {
			return UpdateInput{}, err
		}
		out.Description = &desc
	}
	return out, nil
}

// NormalizeListFilter validates and fills defaults on a ListFilter.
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
	if in.Search != nil {
		trimmed := strings.TrimSpace(*in.Search)
		if trimmed != "" {
			if !utf8.ValidString(trimmed) {
				return ListFilter{}, ErrValidation
			}
			for _, r := range trimmed {
				if unicode.IsControl(r) {
					return ListFilter{}, ErrValidation
				}
			}
			if utf8.RuneCountInString(trimmed) > MaxSearchLength {
				return ListFilter{}, ErrValidation
			}
			out.Search = &trimmed
		}
	}
	if in.ExplorationID != nil {
		expID, err := NormalizeOptionalUUID(in.ExplorationID)
		if err != nil {
			return ListFilter{}, err
		}
		out.ExplorationID = expID
	}
	return out, nil
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// EscapeLikePattern escapes LIKE/ILIKE metacharacters (`\`, `%`, `_`) and wraps with `%...%`.
func EscapeLikePattern(raw string) string {
	return "%" + likeEscaper.Replace(raw) + "%"
}
