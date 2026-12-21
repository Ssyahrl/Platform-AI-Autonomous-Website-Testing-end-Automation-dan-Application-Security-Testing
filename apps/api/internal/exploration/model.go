// Package exploration implements PostgreSQL persistence, lifecycle management,
// and tenant-isolated read queries for explorations and exploration_observations.
package exploration

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// Persisted exploration statuses aligned with migration 00010 CHECK constraint.
const (
	StatusQueued    = "QUEUED"
	StatusRunning   = "RUNNING"
	StatusCompleted = "COMPLETED"
	StatusBlocked   = "BLOCKED"
	StatusFailed    = "FAILED"
)

// Observation types aligned with migration 00010 CHECK constraint.
const (
	ObsTypeRoute              = "route"
	ObsTypeNav                = "nav"
	ObsTypeForm               = "form"
	ObsTypeAuthFlow           = "auth_flow"
	ObsTypeRegisterFlow       = "register_flow"
	ObsTypeValidation         = "validation"
	ObsTypeInteractiveElement = "interactive_element"
	ObsTypeBarrier            = "barrier"
)

// Pagination bounds for read APIs.
const (
	DefaultPage  = 1
	DefaultLimit = 20
	MaxLimit     = 100

	MaxPageTitleRunes        = 250
	MaxObservedURLLength     = 4096
	MaxObservationsPerResult = 500
)

var validStatuses = map[string]struct{}{
	StatusQueued:    {},
	StatusRunning:   {},
	StatusCompleted: {},
	StatusBlocked:   {},
	StatusFailed:    {},
}

var validObservationTypes = map[string]struct{}{
	ObsTypeRoute:              {},
	ObsTypeNav:                {},
	ObsTypeForm:               {},
	ObsTypeAuthFlow:           {},
	ObsTypeRegisterFlow:       {},
	ObsTypeValidation:         {},
	ObsTypeInteractiveElement: {},
	ObsTypeBarrier:            {},
}

// IsValidStatus reports whether s is a valid persisted exploration status.
func IsValidStatus(s string) bool {
	_, ok := validStatuses[s]
	return ok
}

// IsValidObservationType reports whether t is a valid observation_type under migration 00010.
func IsValidObservationType(t string) bool {
	_, ok := validObservationTypes[t]
	return ok
}

// Exploration represents one persisted explorations row.
type Exploration struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id"`
	TargetID       string     `json:"target_id"`
	ExecutionJobID string     `json:"execution_job_id"`
	Status         string     `json:"status"`
	PagesVisited   int        `json:"pages_visited"`
	FormsDetected  int        `json:"forms_detected"`
	Summary        string     `json:"summary"`
	BlockedReason  *string    `json:"blocked_reason"`
	CreatedBy      string     `json:"created_by"`
	StartedAt      *time.Time `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at"`
	CreatedAt      time.Time  `json:"created_at"`
}

// Detail extends Exploration with aggregated observation counts per type.
type Detail struct {
	Exploration
	ObservationsCount  int            `json:"observations_count"`
	ObservationSummary map[string]int `json:"observation_summary"`
}

// Observation represents one persisted exploration_observations row.
type Observation struct {
	ID                    string    `json:"id"`
	ProjectID             string    `json:"project_id"`
	ExplorationID         string    `json:"exploration_id"`
	ObservationType       string    `json:"observation_type"`
	ObservedURL           string    `json:"observed_url"`
	PageTitle             string    `json:"page_title"`
	DOMSelectorCandidates []any     `json:"dom_selector_candidates"`
	FormFields            []any     `json:"form_fields"`
	ObservationNotes      string    `json:"observation_notes"`
	ScreenshotEvidenceID  *string   `json:"screenshot_evidence_id"`
	DOMSnapshotEvidenceID *string   `json:"dom_snapshot_evidence_id"`
	ObservedAt            time.Time `json:"observed_at"`
}

// Pagination holds offset pagination metadata.
type Pagination struct {
	Page       int `json:"page"`
	Limit      int `json:"limit"`
	TotalItems int `json:"total_items"`
	TotalPages int `json:"total_pages"`
}

// ListFilter filters paginated explorations scoped to a project.
type ListFilter struct {
	TargetID       *string
	ExecutionJobID *string
	Status         *string
	Page           int
	Limit          int
}

// ListResult holds paginated explorations.
type ListResult struct {
	Items      []Exploration `json:"items"`
	Pagination Pagination    `json:"pagination"`
}

// ObservationFilter filters paginated observations scoped to an exploration.
type ObservationFilter struct {
	ObservationType *string
	Search          *string
	Page            int
	Limit           int
}

// ObservationListResult holds paginated exploration_observations.
type ObservationListResult struct {
	Items      []Observation `json:"items"`
	Pagination Pagination    `json:"pagination"`
}

// CreateQueuedInput specifies fields to seed an exploration when its execution job is queued.
type CreateQueuedInput struct {
	ProjectID      string
	TargetID       string
	ExecutionJobID string
	CreatedBy      string
}

// ObservationInput carries validated observation fields + resolved evidence IDs for persistence.
type ObservationInput struct {
	ObservationType       string
	ObservedURL           string
	PageTitle             string
	DOMSelectorCandidates []any
	FormFields            []any
	ObservationNotes      string
	ScreenshotEvidenceID  *string
	DOMSnapshotEvidenceID *string
	ObservedAt            time.Time
}

// CompleteInput persists terminal exploration metrics, status, and observations atomically.
type CompleteInput struct {
	ProjectID           string
	ExecutionJobID      string
	Status              string
	PagesVisited        int
	FormsDetected       int
	Summary             string
	BlockedReason       *string
	Observations        []ObservationInput
	ReplaceObservations bool
	StartedAt           *time.Time
	FinishedAt          time.Time
}

// NormalizeListFilter validates and applies pagination defaults to ListFilter.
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
	if in.TargetID != nil {
		id, ok := project.NormalizeUUID(*in.TargetID)
		if !ok {
			return ListFilter{}, fmt.Errorf("%w: invalid target_id", ErrValidation)
		}
		out.TargetID = &id
	}
	if in.ExecutionJobID != nil {
		id, ok := project.NormalizeUUID(*in.ExecutionJobID)
		if !ok {
			return ListFilter{}, fmt.Errorf("%w: invalid execution_job_id", ErrValidation)
		}
		out.ExecutionJobID = &id
	}
	if in.Status != nil {
		st := strings.ToUpper(strings.TrimSpace(*in.Status))
		if !IsValidStatus(st) {
			return ListFilter{}, fmt.Errorf("%w: invalid status %q", ErrValidation, *in.Status)
		}
		out.Status = &st
	}
	return out, nil
}

// NormalizeObservationFilter validates and applies defaults to ObservationFilter.
func NormalizeObservationFilter(in ObservationFilter) (ObservationFilter, error) {
	out := ObservationFilter{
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
		return ObservationFilter{}, ErrValidation
	}
	if in.ObservationType != nil {
		ot := strings.TrimSpace(*in.ObservationType)
		if !IsValidObservationType(ot) {
			return ObservationFilter{}, fmt.Errorf("%w: invalid observation_type %q", ErrValidation, ot)
		}
		out.ObservationType = &ot
	}
	if in.Search != nil {
		s := strings.TrimSpace(*in.Search)
		if !utf8.ValidString(s) || utf8.RuneCountInString(s) > 200 {
			return ObservationFilter{}, fmt.Errorf("%w: invalid search query", ErrValidation)
		}
		if s != "" {
			out.Search = &s
		}
	}
	return out, nil
}

// EscapeLikePattern escapes LIKE/ILIKE wildcards for safe substring matching.
func EscapeLikePattern(raw string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`%`, `\%`,
		`_`, `\_`,
	)
	return "%" + replacer.Replace(raw) + "%"
}

// NewEmptyObservationSummary initializes all valid observation types with zero counts.
func NewEmptyObservationSummary() map[string]int {
	return map[string]int{
		ObsTypeRoute:              0,
		ObsTypeNav:                0,
		ObsTypeForm:               0,
		ObsTypeAuthFlow:           0,
		ObsTypeRegisterFlow:       0,
		ObsTypeValidation:         0,
		ObsTypeInteractiveElement: 0,
		ObsTypeBarrier:            0,
	}
}
