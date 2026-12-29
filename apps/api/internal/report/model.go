// Package report implements SENTRIQ consolidated project reporting across
// test plans, test cases, executions, defects, security findings, source audit
// findings, and evidence artifacts with strict separation of finding categories.
package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// Report schema, scope modes, export formats, and bounded query limits.
const (
	SchemaVersion = "consolidated_report.v1"

	MinTitleLength        = 3
	MaxTitleLength        = 200
	MaxIncludedExecutions = 100
	MaxSectionItems       = 200
	MaxSnippetRunes       = 240
	DefaultQueryTimeout   = 15 * time.Second

	DefaultPage  = project.DefaultPage
	DefaultLimit = project.DefaultLimit
	MaxLimit     = project.MaxLimit

	ScopeModeProjectAll         = "project_all"
	ScopeModeSelectedExecutions = "selected_executions"

	FormatMarkdown = "markdown"
	FormatJSON     = "json"
	FormatHTML     = "html"
	FormatPDF      = "pdf"
)

// Domain sentinel errors returned by report service and repository operations.
var (
	ErrNilDB                  = errors.New("report: database handle must not be nil")
	ErrNilTx                  = errors.New("report: transaction handle must not be nil")
	ErrNilAuditService        = errors.New("report: audit service must not be nil")
	ErrValidation             = errors.New("report: validation failed")
	ErrNotFound               = errors.New("report: resource not found")
	ErrForbidden              = errors.New("report: caller does not own project")
	ErrProjectArchived        = errors.New("report: archived project cannot be modified")
	ErrUnsupportedFormat      = errors.New("report: export format must be 'markdown', 'json', 'html', or 'pdf'")
	ErrPDFRendererUnavailable = errors.New("report: isolated PDF renderer is not configured or unavailable")
)

// Pagination aliases project pagination metadata.
type Pagination = project.Pagination

// ActorContext aliases project actor identity metadata.
type ActorContext = project.ActorContext

// PolicyRejection represents a domain rule violation mapped to HTTP 422.
type PolicyRejection struct {
	ReasonCode string
	Message    string
}

// Error implements the error interface.
func (e *PolicyRejection) Error() string {
	return e.ReasonCode + ": " + e.Message
}

// PDFRenderer renders self-contained HTML into PDF bytes inside an isolated runtime.
type PDFRenderer interface {
	RenderHTMLToPDF(ctx context.Context, html []byte) ([]byte, error)
}

// Report mirrors a persisted row in PostgreSQL reports.
type Report struct {
	ID                   string       `json:"id"`
	ProjectID            string       `json:"project_id"`
	Title                string       `json:"title"`
	IncludedExecutionIDs []string     `json:"included_execution_ids"`
	SummaryStats         SummaryStats `json:"summary_stats"`
	ExecutiveSummary     string       `json:"executive_summary"`
	ReportBodyMarkdown   string       `json:"report_body_markdown"`
	AISessionID          *string      `json:"ai_session_id"`
	GeneratedBy          string       `json:"generated_by"`
	CreatedAt            time.Time    `json:"created_at"`
}

// SummaryStats stores real database aggregations across all SENTRIQ testing modules.
type SummaryStats struct {
	SchemaVersion       string                     `json:"schema_version"`
	Project             ProjectSnapshot            `json:"project"`
	Scope               ScopeSnapshot              `json:"scope"`
	TestPlans           TestPlanSummary            `json:"test_plans"`
	TestCases           TestCaseSummary            `json:"test_cases"`
	Executions          ExecutionSummary           `json:"executions"`
	Defects             DefectsSummary             `json:"defects"`
	SecurityFindings    SecurityFindingsSummary    `json:"security_findings"`
	SourceAuditFindings SourceAuditFindingsSummary `json:"source_audit_findings"`
	Evidence            EvidenceSummary            `json:"evidence"`
	PageCoverage        PageCoverageSummary        `json:"page_coverage"`
	ElementCoverage     ElementCoverageSummary     `json:"element_coverage"`
}

// PageCoverageSummary captures discovered page counts by scope status (migration 00014).
type PageCoverageSummary struct {
	TotalPages      int `json:"total_pages"`
	InScopePages    int `json:"in_scope_pages"`
	OutOfScopePages int `json:"out_of_scope_pages"`
}

// ElementCoverageSummary captures 100% interactive element disposition accounting (migration 00014).
type ElementCoverageSummary struct {
	TotalElements    int            `json:"total_elements"`
	ActiveInScope    int            `json:"active_in_scope"`
	OutOfScope       int            `json:"out_of_scope"`
	PendingInScope   int            `json:"pending_in_scope"`
	ByDisposition    map[string]int `json:"by_disposition"`
	AccountedPercent float64        `json:"accounted_percent"`
}

// ProjectSnapshot captures project metadata at report generation time.
type ProjectSnapshot struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// ScopeSnapshot records whether the report covers all project data or selected execution IDs.
type ScopeSnapshot struct {
	Mode                 string   `json:"mode"`
	IncludedExecutionIDs []string `json:"included_execution_ids"`
}

// TestPlanSummary aggregates test plan counts by lifecycle status and module.
type TestPlanSummary struct {
	Total    int            `json:"total"`
	ByStatus map[string]int `json:"by_status"`
	ByModule map[string]int `json:"by_module"`
}

// TestCaseSummary aggregates test case counts by review status, classification, and latest outcome.
type TestCaseSummary struct {
	Total            int            `json:"total"`
	EnabledCount     int            `json:"enabled_count"`
	ByReviewStatus   map[string]int `json:"by_review_status"`
	ByClassification map[string]int `json:"by_classification"`
	ByLatestStatus   map[string]int `json:"by_latest_status"`
}

// ExecutionSummary aggregates execution jobs, results, automation outcomes, and pass rate.
type ExecutionSummary struct {
	JobsTotal               int            `json:"jobs_total"`
	ResultsTotal            int            `json:"results_total"`
	JobsByStatus            map[string]int `json:"jobs_by_status"`
	JobsByModule            map[string]int `json:"jobs_by_module"`
	ResultsByOutcome        map[string]int `json:"results_by_outcome"`
	AutomationCasesTotal    int            `json:"automation_cases_total"`
	AutomationCasesByStatus map[string]int `json:"automation_cases_by_status"`
	PassRatePercent         float64        `json:"pass_rate_percent"`
	TotalDurationMs         int64          `json:"total_duration_ms"`
}

// DefectsSummary aggregates functional defects separately from security findings.
type DefectsSummary struct {
	Total        int              `json:"total"`
	OpenCount    int              `json:"open_count"`
	ByStatus     map[string]int   `json:"by_status"`
	ByPriority   map[string]int   `json:"by_priority"`
	BySourceType map[string]int   `json:"by_source_type"`
	Truncated    bool             `json:"truncated"`
	Items        []DefectSnapshot `json:"items"`
}

// DefectSnapshot captures sanitized functional defect fields for a consolidated report.
type DefectSnapshot struct {
	ID                string    `json:"id"`
	Title             string    `json:"title"`
	DefectType        string    `json:"defect_type"`
	Priority          string    `json:"priority"`
	Status            string    `json:"status"`
	SourceType        string    `json:"source_type"`
	ExecutionResultID *string   `json:"execution_result_id"`
	TestCaseID        *string   `json:"test_case_id"`
	StepIndex         *int      `json:"step_index"`
	CreatedAt         time.Time `json:"created_at"`
}

// SecurityFindingsSummary aggregates dynamic security findings separately from functional defects.
type SecurityFindingsSummary struct {
	Total        int                       `json:"total"`
	OpenCount    int                       `json:"open_count"`
	ByStatus     map[string]int            `json:"by_status"`
	BySeverity   map[string]int            `json:"by_severity"`
	ByToolSource map[string]int            `json:"by_tool_source"`
	Truncated    bool                      `json:"truncated"`
	Items        []SecurityFindingSnapshot `json:"items"`
}

// SecurityFindingSnapshot captures sanitized DAST finding fields for a consolidated report.
type SecurityFindingSnapshot struct {
	ID                string    `json:"id"`
	ExecutionResultID string    `json:"execution_result_id"`
	ToolSource        string    `json:"tool_source"`
	RuleOrTemplateID  string    `json:"rule_or_template_id"`
	Title             string    `json:"title"`
	Severity          string    `json:"severity"`
	Confidence        string    `json:"confidence"`
	Status            string    `json:"status"`
	CWEID             *string   `json:"cwe_id"`
	OWASPCategory     *string   `json:"owasp_category"`
	AffectedURL       string    `json:"affected_url"`
	HTTPMethod        *string   `json:"http_method"`
	AffectedParameter *string   `json:"affected_parameter"`
	Remediation       string    `json:"remediation"`
	CreatedAt         time.Time `json:"created_at"`
}

// SourceAuditFindingsSummary aggregates SAST findings separately from DAST and functional defects.
type SourceAuditFindingsSummary struct {
	Total      int                   `json:"total"`
	OpenCount  int                   `json:"open_count"`
	ByStatus   map[string]int        `json:"by_status"`
	ByVerdict  map[string]int        `json:"by_verdict"`
	BySeverity map[string]int        `json:"by_severity"`
	ByCategory map[string]int        `json:"by_category"`
	Truncated  bool                  `json:"truncated"`
	Items      []SourceAuditSnapshot `json:"items"`
}

// SourceAuditSnapshot captures sanitized SAST finding fields for a consolidated report.
type SourceAuditSnapshot struct {
	ID                string    `json:"id"`
	ExecutionResultID string    `json:"execution_result_id"`
	TargetID          *string   `json:"target_id"`
	CommitSHA         string    `json:"commit_sha"`
	AnalyzerSource    string    `json:"analyzer_source"`
	FindingCategory   string    `json:"finding_category"`
	Verdict           string    `json:"verdict"`
	Severity          *string   `json:"severity"`
	Status            string    `json:"status"`
	Title             string    `json:"title"`
	FilePath          string    `json:"file_path"`
	LineStart         *int      `json:"line_start"`
	LineEnd           *int      `json:"line_end"`
	Remediation       string    `json:"remediation"`
	CreatedAt         time.Time `json:"created_at"`
}

// EvidenceSummary aggregates sanitized evidence artifact metadata.
type EvidenceSummary struct {
	TotalCount            int                `json:"total_count"`
	TotalSizeBytes        int64              `json:"total_size_bytes"`
	LinkedToFindingsCount int                `json:"linked_to_findings_count"`
	ByType                map[string]int     `json:"by_type"`
	Truncated             bool               `json:"truncated"`
	Items                 []EvidenceSnapshot `json:"items"`
}

// EvidenceSnapshot exposes only sanitized metadata (never StoragePath).
type EvidenceSnapshot struct {
	ID                 string    `json:"id"`
	ExecutionResultID  string    `json:"execution_result_id"`
	EvidenceType       string    `json:"evidence_type"`
	FileName           string    `json:"file_name"`
	MimeType           string    `json:"mime_type"`
	SizeBytes          int64     `json:"size_bytes"`
	SHA256Digest       string    `json:"sha256_digest"`
	RelatedFindingType *string   `json:"related_finding_type"`
	RelatedFindingID   *string   `json:"related_finding_id"`
	CreatedAt          time.Time `json:"created_at"`
}

// CreateInput holds normalized fields required to generate a consolidated report.
type CreateInput struct {
	Title                string
	IncludedExecutionIDs []string
}

// ListFilter configures pagination for project consolidated report listings.
type ListFilter struct {
	Page  int
	Limit int
}

// ListResult bundles paginated consolidated reports with pagination metadata.
type ListResult struct {
	Items      []Report
	Pagination Pagination
}

// ExportResult holds rendered bytes and HTTP response headers for a report export.
type ExportResult struct {
	Report      Report
	Format      string
	ContentType string
	FileName    string
	Body        []byte
}

// NormalizeCreateInput validates and normalizes report title and execution IDs.
func NormalizeCreateInput(in CreateInput) (CreateInput, error) {
	title := strings.TrimSpace(in.Title)
	if !utf8.ValidString(title) {
		return CreateInput{}, fmt.Errorf("%w: title must be valid UTF-8", ErrValidation)
	}
	if strings.ContainsRune(title, '\x00') || hasDisallowedControlChars(title) {
		return CreateInput{}, fmt.Errorf("%w: title contains disallowed control characters", ErrValidation)
	}
	titleLen := utf8.RuneCountInString(title)
	if titleLen < MinTitleLength || titleLen > MaxTitleLength {
		return CreateInput{}, fmt.Errorf("%w: title must be between %d and %d characters", ErrValidation, MinTitleLength, MaxTitleLength)
	}

	if len(in.IncludedExecutionIDs) > MaxIncludedExecutions {
		return CreateInput{}, fmt.Errorf("%w: included_execution_ids cannot exceed %d entries", ErrValidation, MaxIncludedExecutions)
	}

	seen := make(map[string]struct{}, len(in.IncludedExecutionIDs))
	execIDs := make([]string, 0, len(in.IncludedExecutionIDs))
	for _, rawID := range in.IncludedExecutionIDs {
		normID, ok := project.NormalizeUUID(rawID)
		if !ok {
			return CreateInput{}, fmt.Errorf("%w: included_execution_ids must contain valid UUIDs", ErrValidation)
		}
		if _, dup := seen[normID]; dup {
			continue
		}
		seen[normID] = struct{}{}
		execIDs = append(execIDs, normID)
	}

	return CreateInput{
		Title:                title,
		IncludedExecutionIDs: execIDs,
	}, nil
}

// NormalizeListFilter validates and applies default pagination bounds.
func NormalizeListFilter(f ListFilter) (ListFilter, error) {
	if f.Page == 0 {
		f.Page = DefaultPage
	}
	if f.Limit == 0 {
		f.Limit = DefaultLimit
	}
	if f.Page < 1 {
		return ListFilter{}, fmt.Errorf("%w: page must be >= 1", ErrValidation)
	}
	if f.Limit < 1 || f.Limit > MaxLimit {
		return ListFilter{}, fmt.Errorf("%w: limit must be 1..%d", ErrValidation, MaxLimit)
	}
	return f, nil
}

// NormalizeExportFormat validates and normalizes the requested report export format.
func NormalizeExportFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case FormatMarkdown, "md":
		return FormatMarkdown, nil
	case FormatJSON:
		return FormatJSON, nil
	case FormatHTML:
		return FormatHTML, nil
	case FormatPDF:
		return FormatPDF, nil
	default:
		return "", ErrUnsupportedFormat
	}
}

func hasDisallowedControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) && r != '\t' {
			return true
		}
	}
	return false
}

// MarshalJSONNormalized serializes SummaryStats with initialized non-nil maps and slices.
func (s SummaryStats) MarshalJSONNormalized() ([]byte, error) {
	normalizeSummaryStats(&s)
	return json.Marshal(s)
}

func normalizeSummaryStats(s *SummaryStats) {
	if s.SchemaVersion == "" {
		s.SchemaVersion = SchemaVersion
	}
	if s.Scope.IncludedExecutionIDs == nil {
		s.Scope.IncludedExecutionIDs = []string{}
	}
	if s.TestPlans.ByStatus == nil {
		s.TestPlans.ByStatus = map[string]int{}
	}
	if s.TestPlans.ByModule == nil {
		s.TestPlans.ByModule = map[string]int{}
	}
	if s.TestCases.ByReviewStatus == nil {
		s.TestCases.ByReviewStatus = map[string]int{}
	}
	if s.TestCases.ByClassification == nil {
		s.TestCases.ByClassification = map[string]int{}
	}
	if s.TestCases.ByLatestStatus == nil {
		s.TestCases.ByLatestStatus = map[string]int{}
	}
	if s.Executions.JobsByStatus == nil {
		s.Executions.JobsByStatus = map[string]int{}
	}
	if s.Executions.JobsByModule == nil {
		s.Executions.JobsByModule = map[string]int{}
	}
	if s.Executions.ResultsByOutcome == nil {
		s.Executions.ResultsByOutcome = map[string]int{}
	}
	if s.Executions.AutomationCasesByStatus == nil {
		s.Executions.AutomationCasesByStatus = map[string]int{}
	}
	if s.Defects.ByStatus == nil {
		s.Defects.ByStatus = map[string]int{}
	}
	if s.Defects.ByPriority == nil {
		s.Defects.ByPriority = map[string]int{}
	}
	if s.Defects.BySourceType == nil {
		s.Defects.BySourceType = map[string]int{}
	}
	if s.Defects.Items == nil {
		s.Defects.Items = []DefectSnapshot{}
	}
	if s.SecurityFindings.ByStatus == nil {
		s.SecurityFindings.ByStatus = map[string]int{}
	}
	if s.SecurityFindings.BySeverity == nil {
		s.SecurityFindings.BySeverity = map[string]int{}
	}
	if s.SecurityFindings.ByToolSource == nil {
		s.SecurityFindings.ByToolSource = map[string]int{}
	}
	if s.SecurityFindings.Items == nil {
		s.SecurityFindings.Items = []SecurityFindingSnapshot{}
	}
	if s.SourceAuditFindings.ByStatus == nil {
		s.SourceAuditFindings.ByStatus = map[string]int{}
	}
	if s.SourceAuditFindings.ByVerdict == nil {
		s.SourceAuditFindings.ByVerdict = map[string]int{}
	}
	if s.SourceAuditFindings.BySeverity == nil {
		s.SourceAuditFindings.BySeverity = map[string]int{}
	}
	if s.SourceAuditFindings.ByCategory == nil {
		s.SourceAuditFindings.ByCategory = map[string]int{}
	}
	if s.SourceAuditFindings.Items == nil {
		s.SourceAuditFindings.Items = []SourceAuditSnapshot{}
	}
	if s.Evidence.ByType == nil {
		s.Evidence.ByType = map[string]int{}
	}
	if s.Evidence.Items == nil {
		s.Evidence.Items = []EvidenceSnapshot{}
	}
}
