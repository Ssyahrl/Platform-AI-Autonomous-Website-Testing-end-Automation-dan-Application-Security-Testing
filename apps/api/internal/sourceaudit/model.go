// Package sourceaudit implements SENTRIQ source-code audit findings data management
// (persistence, repository/file reference linkage, triage, filtering, and evidence linkage).
package sourceaudit

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/feature"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	CategoryRiskyPattern      = "risky_pattern"
	CategorySecurityConfig    = "security_config"
	CategoryHardcodedSecret   = "hardcoded_secret"
	CategoryDependencyRisk    = "dependency_risk"
	CategoryBoundaryViolation = "boundary_violation"

	VerdictConfirmed       = "confirmed"
	VerdictNeedsValidation = "needs_validation"
	VerdictRejected        = "rejected"

	SeverityCritical      = "Critical"
	SeverityHigh          = "High"
	SeverityMedium        = "Medium"
	SeverityLow           = "Low"
	SeverityInformational = "Informational"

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
	ErrNilDB           = errors.New("sourceaudit: database handle must not be nil")
	ErrNilTx           = errors.New("sourceaudit: transaction handle must not be nil")
	ErrNilAuditService = errors.New("sourceaudit: audit service must not be nil")
	ErrValidation      = errors.New("sourceaudit: validation failed")
	ErrNotFound        = errors.New("sourceaudit: resource not found")
	ErrForbidden       = errors.New("sourceaudit: caller does not own project")
	ErrProjectArchived = errors.New("sourceaudit: archived project cannot be modified")

	commitSHARegex = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256HexRegex = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Pagination = project.Pagination
type ActorContext = project.ActorContext

// Finding mirrors a row of PostgreSQL source_audit_findings.
type Finding struct {
	ID                  string    `json:"id"`
	ProjectID           string    `json:"project_id"`
	ExecutionResultID   string    `json:"execution_result_id"`
	TargetID            *string   `json:"target_id"`
	CommitSHA           string    `json:"commit_sha"`
	AnalyzerSource      string    `json:"analyzer_source"`
	FindingCategory     string    `json:"finding_category"`
	Verdict             string    `json:"verdict"`
	Severity            *string   `json:"severity"`
	Title               string    `json:"title"`
	Rationale           string    `json:"rationale"`
	FilePath            string    `json:"file_path"`
	LineStart           *int      `json:"line_start"`
	LineEnd             *int      `json:"line_end"`
	CodeSnippetRedacted string    `json:"code_snippet_redacted"`
	Remediation         string    `json:"remediation"`
	Status              string    `json:"status"`
	TriageNote          string    `json:"triage_note"`
	Fingerprint         *string   `json:"fingerprint"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// Detail extends Finding with repository target reference metadata and linked evidence.
type Detail struct {
	Finding
	TargetName *string         `json:"target_name"`
	RepoURL    *string         `json:"repo_url"`
	Evidence   []evidence.Item `json:"evidence"`
}

// CreateInput captures verified source-audit finding fields.
type CreateInput struct {
	ProjectID           string
	ExecutionResultID   string
	TargetID            *string
	CommitSHA           string
	AnalyzerSource      string
	FindingCategory     string
	Verdict             string
	Severity            *string
	Title               string
	Rationale           string
	FilePath            string
	LineStart           *int
	LineEnd             *int
	CodeSnippetRedacted string
	Remediation         string
	Fingerprint         *string
}

// UpdateInput holds triage updates allowed via PATCH /source-audit-findings/{findingId}.
type UpdateInput struct {
	Status     string
	TriageNote *string
}

// ListFilter configures filtering and pagination for source-audit findings.
type ListFilter struct {
	Verdict           *string
	Severity          *string
	Status            *string
	FindingCategory   *string
	ExecutionResultID *string
	TargetID          *string
	Search            *string
	Page              int
	Limit             int
}

// ListResult holds paginated source-audit findings, status summary counts, and pagination metadata.
type ListResult struct {
	Items      []Finding      `json:"items"`
	Summary    map[string]int `json:"summary"`
	Pagination Pagination     `json:"pagination"`
}

var (
	validCategories = map[string]struct{}{
		CategoryRiskyPattern: {}, CategorySecurityConfig: {}, CategoryHardcodedSecret: {},
		CategoryDependencyRisk: {}, CategoryBoundaryViolation: {},
	}
	validVerdicts = map[string]struct{}{
		VerdictConfirmed: {}, VerdictNeedsValidation: {}, VerdictRejected: {},
	}
	validSeverities = map[string]struct{}{
		SeverityCritical: {}, SeverityHigh: {}, SeverityMedium: {}, SeverityLow: {}, SeverityInformational: {},
	}
	validStatuses = map[string]struct{}{
		StatusOpen: {}, StatusTriaged: {}, StatusResolved: {}, StatusFalsePositive: {},
	}
)

func IsValidCategory(v string) bool { _, ok := validCategories[v]; return ok }
func IsValidVerdict(v string) bool  { _, ok := validVerdicts[v]; return ok }
func IsValidSeverity(v string) bool { _, ok := validSeverities[v]; return ok }
func IsValidStatus(v string) bool   { _, ok := validStatuses[v]; return ok }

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

func NormalizeCreateInput(in CreateInput) (CreateInput, error) {
	var out CreateInput
	projID, ok := project.NormalizeUUID(in.ProjectID)
	if !ok {
		return CreateInput{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	erID, ok := project.NormalizeUUID(in.ExecutionResultID)
	if !ok {
		return CreateInput{}, fmt.Errorf("%w: invalid execution_result_id", ErrValidation)
	}
	out.ProjectID = projID
	out.ExecutionResultID = erID

	if in.TargetID != nil && strings.TrimSpace(*in.TargetID) != "" {
		tid, ok := project.NormalizeUUID(*in.TargetID)
		if !ok {
			return CreateInput{}, fmt.Errorf("%w: invalid target_id", ErrValidation)
		}
		out.TargetID = &tid
	}

	sha := strings.ToLower(strings.TrimSpace(in.CommitSHA))
	if !commitSHARegex.MatchString(sha) {
		return CreateInput{}, fmt.Errorf("%w: commit_sha must be 40-char hex", ErrValidation)
	}
	out.CommitSHA = sha

	analyzer, err := NormalizeText(in.AnalyzerSource, 60)
	if err != nil || analyzer == "" {
		return CreateInput{}, fmt.Errorf("%w: analyzer_source is required", ErrValidation)
	}
	out.AnalyzerSource = analyzer

	cat := strings.TrimSpace(in.FindingCategory)
	if !IsValidCategory(cat) {
		return CreateInput{}, fmt.Errorf("%w: invalid finding_category", ErrValidation)
	}
	out.FindingCategory = cat

	verdict := strings.TrimSpace(in.Verdict)
	if !IsValidVerdict(verdict) {
		return CreateInput{}, fmt.Errorf("%w: invalid verdict", ErrValidation)
	}
	out.Verdict = verdict

	if in.Severity != nil && strings.TrimSpace(*in.Severity) != "" {
		sev := strings.TrimSpace(*in.Severity)
		if !IsValidSeverity(sev) {
			return CreateInput{}, fmt.Errorf("%w: invalid severity", ErrValidation)
		}
		if verdict == VerdictNeedsValidation {
			return CreateInput{}, fmt.Errorf("%w: severity must be null when verdict is needs_validation", ErrValidation)
		}
		out.Severity = &sev
	}

	title, err := NormalizeText(in.Title, MaxTitleLength)
	if err != nil || utf8.RuneCountInString(title) < MinTitleLength {
		return CreateInput{}, fmt.Errorf("%w: title must be %d..%d chars", ErrValidation, MinTitleLength, MaxTitleLength)
	}
	out.Title = title

	fp, err := NormalizeText(in.FilePath, 1000)
	if err != nil || fp == "" || strings.HasPrefix(fp, "/") || strings.Contains(fp, "..") || strings.Contains(fp, "\\") {
		return CreateInput{}, fmt.Errorf("%w: invalid repository relative file_path", ErrValidation)
	}
	out.FilePath = fp

	if in.LineStart != nil {
		if *in.LineStart < 1 {
			return CreateInput{}, fmt.Errorf("%w: line_start must be >= 1", ErrValidation)
		}
		v := *in.LineStart
		out.LineStart = &v
	}
	if in.LineEnd != nil {
		if out.LineStart == nil || *in.LineEnd < *out.LineStart {
			return CreateInput{}, fmt.Errorf("%w: line_end must be >= line_start", ErrValidation)
		}
		v := *in.LineEnd
		out.LineEnd = &v
	}

	if out.Rationale, err = NormalizeText(in.Rationale, MaxTextLength); err != nil {
		return CreateInput{}, err
	}
	if out.CodeSnippetRedacted, err = NormalizeText(in.CodeSnippetRedacted, MaxTextLength); err != nil {
		return CreateInput{}, err
	}
	if out.Remediation, err = NormalizeText(in.Remediation, MaxTextLength); err != nil {
		return CreateInput{}, err
	}
	if in.Fingerprint != nil && strings.TrimSpace(*in.Fingerprint) != "" {
		fpx := strings.ToLower(strings.TrimSpace(*in.Fingerprint))
		if !sha256HexRegex.MatchString(fpx) {
			return CreateInput{}, fmt.Errorf("%w: fingerprint must be 64-char hex", ErrValidation)
		}
		out.Fingerprint = &fpx
	}
	return out, nil
}

func NormalizeListFilter(in ListFilter) (ListFilter, error) {
	out := ListFilter{Page: in.Page, Limit: in.Limit}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return ListFilter{}, ErrValidation
	}
	if in.ExecutionResultID != nil && strings.TrimSpace(*in.ExecutionResultID) != "" {
		id, ok := project.NormalizeUUID(*in.ExecutionResultID)
		if !ok {
			return ListFilter{}, fmt.Errorf("%w: invalid execution_result_id", ErrValidation)
		}
		out.ExecutionResultID = &id
	}
	if in.TargetID != nil && strings.TrimSpace(*in.TargetID) != "" {
		id, ok := project.NormalizeUUID(*in.TargetID)
		if !ok {
			return ListFilter{}, fmt.Errorf("%w: invalid target_id", ErrValidation)
		}
		out.TargetID = &id
	}
	if in.Verdict != nil {
		v := strings.TrimSpace(*in.Verdict)
		if !IsValidVerdict(v) {
			return ListFilter{}, ErrValidation
		}
		out.Verdict = &v
	}
	if in.Severity != nil {
		v := strings.TrimSpace(*in.Severity)
		if !IsValidSeverity(v) {
			return ListFilter{}, ErrValidation
		}
		out.Severity = &v
	}
	if in.Status != nil {
		v := strings.TrimSpace(*in.Status)
		if !IsValidStatus(v) {
			return ListFilter{}, ErrValidation
		}
		out.Status = &v
	}
	if in.FindingCategory != nil {
		v := strings.TrimSpace(*in.FindingCategory)
		if !IsValidCategory(v) {
			return ListFilter{}, ErrValidation
		}
		out.FindingCategory = &v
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

func EscapeLikePattern(raw string) string {
	return feature.EscapeLikePattern(raw)
}
