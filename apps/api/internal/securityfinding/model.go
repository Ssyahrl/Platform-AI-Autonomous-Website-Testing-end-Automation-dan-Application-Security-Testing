// Package securityfinding implements SENTRIQ dynamic security finding management
// (ZAP / Nuclei persistence, project-scoped filtering, triage lifecycle, and evidence linkage).
package securityfinding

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
	ToolZAP    = "zap"
	ToolNuclei = "nuclei"

	SeverityCritical      = "Critical"
	SeverityHigh          = "High"
	SeverityMedium        = "Medium"
	SeverityLow           = "Low"
	SeverityInformational = "Informational"

	ConfidenceConfirmed     = "Confirmed"
	ConfidenceHigh          = "High"
	ConfidenceMedium        = "Medium"
	ConfidenceLow           = "Low"
	ConfidenceFalsePositive = "FalsePositive"

	StatusOpen          = "open"
	StatusConfirmed     = "confirmed"
	StatusMitigated     = "mitigated"
	StatusAcceptedRisk  = "accepted_risk"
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
	ErrNilDB           = errors.New("securityfinding: database handle must not be nil")
	ErrNilTx           = errors.New("securityfinding: transaction handle must not be nil")
	ErrNilAuditService = errors.New("securityfinding: audit service must not be nil")
	ErrValidation      = errors.New("securityfinding: validation failed")
	ErrNotFound        = errors.New("securityfinding: resource not found")
	ErrForbidden       = errors.New("securityfinding: caller does not own project")
	ErrProjectArchived = errors.New("securityfinding: archived project cannot be modified")

	sha256HexRegex = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Pagination = project.Pagination
type ActorContext = project.ActorContext

// Finding mirrors a row in PostgreSQL security_findings.
type Finding struct {
	ID                string    `json:"id"`
	ProjectID         string    `json:"project_id"`
	ExecutionResultID string    `json:"execution_result_id"`
	ToolSource        string    `json:"tool_source"`
	RuleOrTemplateID  string    `json:"rule_or_template_id"`
	Title             string    `json:"title"`
	Description       string    `json:"description"`
	Severity          string    `json:"severity"`
	Confidence        string    `json:"confidence"`
	CWEID             *string   `json:"cwe_id"`
	OWASPCategory     *string   `json:"owasp_category"`
	AffectedURL       string    `json:"affected_url"`
	HTTPMethod        *string   `json:"http_method"`
	AffectedParameter *string   `json:"affected_parameter"`
	EvidenceSnippet   string    `json:"evidence_snippet"`
	Remediation       string    `json:"remediation"`
	Status            string    `json:"status"`
	TriageNote        string    `json:"triage_note"`
	Fingerprint       *string   `json:"fingerprint"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Detail extends Finding with verified linked evidence references.
type Detail struct {
	Finding
	Evidence []evidence.Item `json:"evidence"`
}

// CreateInput captures verified security finding fields bound to an execution_result_id.
type CreateInput struct {
	ProjectID         string
	ExecutionResultID string
	ToolSource        string
	RuleOrTemplateID  string
	Title             string
	Description       string
	Severity          string
	Confidence        string
	CWEID             *string
	OWASPCategory     *string
	AffectedURL       string
	HTTPMethod        *string
	AffectedParameter *string
	EvidenceSnippet   string
	Remediation       string
	Fingerprint       *string
}

// UpdateInput holds triage updates allowed via PATCH /security-findings/{findingId}.
type UpdateInput struct {
	Status     *string
	Confidence *string
	TriageNote *string
}

// ListFilter configures filtering and pagination for security findings.
type ListFilter struct {
	Severity          *string
	ToolSource        *string
	Status            *string
	Confidence        *string
	ExecutionResultID *string
	Search            *string
	Page              int
	Limit             int
}

// ListResult holds paginated findings, status summary counts, and pagination metadata.
type ListResult struct {
	Items      []Finding      `json:"items"`
	Summary    map[string]int `json:"summary"`
	Pagination Pagination     `json:"pagination"`
}

var (
	validTools      = map[string]struct{}{ToolZAP: {}, ToolNuclei: {}}
	validSeverities = map[string]struct{}{
		SeverityCritical: {}, SeverityHigh: {}, SeverityMedium: {}, SeverityLow: {}, SeverityInformational: {},
	}
	validConfidences = map[string]struct{}{
		ConfidenceConfirmed: {}, ConfidenceHigh: {}, ConfidenceMedium: {}, ConfidenceLow: {}, ConfidenceFalsePositive: {},
	}
	validStatuses = map[string]struct{}{
		StatusOpen: {}, StatusConfirmed: {}, StatusMitigated: {}, StatusAcceptedRisk: {}, StatusFalsePositive: {},
	}
)

func IsValidToolSource(v string) bool { _, ok := validTools[v]; return ok }
func IsValidSeverity(v string) bool   { _, ok := validSeverities[v]; return ok }
func IsValidConfidence(v string) bool { _, ok := validConfidences[v]; return ok }
func IsValidStatus(v string) bool     { _, ok := validStatuses[v]; return ok }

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

	ts := strings.TrimSpace(in.ToolSource)
	if !IsValidToolSource(ts) {
		return CreateInput{}, fmt.Errorf("%w: invalid tool_source", ErrValidation)
	}
	out.ToolSource = ts

	ruleID, err := NormalizeText(in.RuleOrTemplateID, 200)
	if err != nil || ruleID == "" {
		return CreateInput{}, fmt.Errorf("%w: rule_or_template_id must be 1..200 chars", ErrValidation)
	}
	out.RuleOrTemplateID = ruleID

	title, err := NormalizeText(in.Title, MaxTitleLength)
	if err != nil || utf8.RuneCountInString(title) < MinTitleLength {
		return CreateInput{}, fmt.Errorf("%w: title must be %d..%d chars", ErrValidation, MinTitleLength, MaxTitleLength)
	}
	out.Title = title

	sev := strings.TrimSpace(in.Severity)
	if !IsValidSeverity(sev) {
		return CreateInput{}, fmt.Errorf("%w: invalid severity", ErrValidation)
	}
	out.Severity = sev

	conf := strings.TrimSpace(in.Confidence)
	if !IsValidConfidence(conf) {
		return CreateInput{}, fmt.Errorf("%w: invalid confidence", ErrValidation)
	}
	out.Confidence = conf

	urlStr, err := NormalizeText(in.AffectedURL, MaxTextLength)
	if err != nil || urlStr == "" {
		return CreateInput{}, fmt.Errorf("%w: affected_url is required", ErrValidation)
	}
	out.AffectedURL = urlStr

	if out.Description, err = NormalizeText(in.Description, MaxTextLength); err != nil {
		return CreateInput{}, err
	}
	if out.EvidenceSnippet, err = NormalizeText(in.EvidenceSnippet, MaxTextLength); err != nil {
		return CreateInput{}, err
	}
	if out.Remediation, err = NormalizeText(in.Remediation, MaxTextLength); err != nil {
		return CreateInput{}, err
	}
	out.CWEID = cleanOptPtr(in.CWEID, 40)
	out.OWASPCategory = cleanOptPtr(in.OWASPCategory, 120)
	out.HTTPMethod = cleanOptPtr(in.HTTPMethod, 16)
	out.AffectedParameter = cleanOptPtr(in.AffectedParameter, 255)
	if in.Fingerprint != nil && strings.TrimSpace(*in.Fingerprint) != "" {
		fp := strings.ToLower(strings.TrimSpace(*in.Fingerprint))
		if !sha256HexRegex.MatchString(fp) {
			return CreateInput{}, fmt.Errorf("%w: fingerprint must be 64-char hex", ErrValidation)
		}
		out.Fingerprint = &fp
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
	if in.Severity != nil {
		v := strings.TrimSpace(*in.Severity)
		if !IsValidSeverity(v) {
			return ListFilter{}, ErrValidation
		}
		out.Severity = &v
	}
	if in.ToolSource != nil {
		v := strings.TrimSpace(*in.ToolSource)
		if !IsValidToolSource(v) {
			return ListFilter{}, ErrValidation
		}
		out.ToolSource = &v
	}
	if in.Status != nil {
		v := strings.TrimSpace(*in.Status)
		if !IsValidStatus(v) {
			return ListFilter{}, ErrValidation
		}
		out.Status = &v
	}
	if in.Confidence != nil {
		v := strings.TrimSpace(*in.Confidence)
		if !IsValidConfidence(v) {
			return ListFilter{}, ErrValidation
		}
		out.Confidence = &v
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

func cleanOptPtr(raw *string, maxLen int) *string {
	if raw == nil {
		return nil
	}
	s := strings.TrimSpace(*raw)
	if s == "" {
		return nil
	}
	if utf8.RuneCountInString(s) > maxLen {
		r := []rune(s)
		s = string(r[:maxLen])
	}
	return &s
}

func EscapeLikePattern(raw string) string {
	return feature.EscapeLikePattern(raw)
}
