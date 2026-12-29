package report

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// AuditRecorder records immutable audit entries inside or outside active transactions.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
	Record(ctx context.Context, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ServiceOption customizes optional report Service dependencies.
type ServiceOption func(*Service)

// WithPDFRenderer configures an isolated HTML-to-PDF renderer for report exports.
func WithPDFRenderer(r PDFRenderer) ServiceOption {
	return func(s *Service) {
		s.pdfRenderer = r
	}
}

// WithNarrativeGenerator configures ReportingAgent-backed executive summary generation.
func WithNarrativeGenerator(gen NarrativeGenerator) ServiceOption {
	return func(s *Service) {
		s.narrativeGen = gen
	}
}

// Service orchestrates consolidated report generation, access control, and exports.
type Service struct {
	db           *sql.DB
	repo         *Repository
	audit        AuditRecorder
	pdfRenderer  PDFRenderer
	narrativeGen NarrativeGenerator
}

// NewService constructs a validated consolidated report Service.
func NewService(db *sql.DB, repo *Repository, audit AuditRecorder, opts ...ServiceOption) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("report: repository must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	svc := &Service{
		db:    db,
		repo:  repo,
		audit: audit,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}
	return svc, nil
}

// LookupReportOwnerID returns the owning user UUID for rawReportID.
func (s *Service) LookupReportOwnerID(ctx context.Context, rawReportID string) (string, error) {
	reportID, ok := project.NormalizeUUID(rawReportID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetReportOwnerID(ctx, reportID)
}

// Create generates and persists a consolidated report from actual database records for a project.
func (s *Service) Create(ctx context.Context, actor ActorContext, rawProjectID string, in CreateInput) (Report, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Report{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return Report{}, ErrValidation
	}
	norm, err := NormalizeCreateInput(in)
	if err != nil {
		return Report{}, err
	}

	qCtx, cancel := context.WithTimeout(ctx, DefaultQueryTimeout)
	defer cancel()

	tx, err := s.db.BeginTx(qCtx, nil)
	if err != nil {
		return Report{}, fmt.Errorf("begin create report tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	ps, err := s.repo.LockProjectTx(qCtx, tx, projectID)
	if err != nil {
		return Report{}, err
	}
	if ps.OwnerID != actorID {
		return Report{}, ErrForbidden
	}
	if ps.Status == project.StatusArchived {
		return Report{}, ErrProjectArchived
	}

	if err := s.repo.VerifyProjectExecutionsTx(qCtx, tx, projectID, norm.IncludedExecutionIDs); err != nil {
		return Report{}, err
	}

	rawStats, err := s.repo.GatherConsolidatedDataTx(qCtx, tx, ps, norm.IncludedExecutionIDs)
	if err != nil {
		return Report{}, err
	}
	stats := sanitizeSummaryStats(rawStats)
	title := sanitizeReportText(norm.Title, MaxTitleLength)

	execSummary := BuildExecutiveSummary(stats)
	var aiSessionID *string
	degradedMode := true
	if s.narrativeGen != nil {
		narr := s.narrativeGen.GenerateNarrative(qCtx, actor, stats)
		degradedMode = narr.DegradedMode
		if cleaned := sanitizeReportText(narr.ExecutiveSummary, 2000); cleaned != "" {
			execSummary = cleaned
		}
		if !narr.DegradedMode {
			sessID, sErr := s.repo.InsertReportAISessionTx(qCtx, tx, projectID, actorID, title, narr)
			if sErr == nil && sessID != "" {
				aiSessionID = &sessID
			}
		}
	}

	now := time.Now().UTC()
	bodyMD := RenderMarkdown(title, stats, execSummary, now)

	created, err := s.repo.InsertReportTx(
		qCtx, tx, projectID, actorID, title,
		norm.IncludedExecutionIDs, stats, execSummary, bodyMD, aiSessionID,
	)
	if err != nil {
		return Report{}, err
	}

	auditMeta := map[string]any{
		"title":                    created.Title,
		"scope_mode":               stats.Scope.Mode,
		"included_executions":      len(created.IncludedExecutionIDs),
		"executions_total":         stats.Executions.JobsTotal,
		"defects_total":            stats.Defects.Total,
		"security_findings_total":  stats.SecurityFindings.Total,
		"source_audit_total":       stats.SourceAuditFindings.Total,
		"evidence_artifacts_total": stats.Evidence.TotalCount,
		"narrative_degraded_mode":  degradedMode,
	}
	if created.AISessionID != nil {
		auditMeta["ai_session_id"] = *created.AISessionID
	}

	if _, err := s.audit.RecordTx(qCtx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "report.created",
		EntityType: "reports",
		EntityID:   created.ID,
		ProjectID:  &projectID,
		Metadata:   auditMeta,
	}); err != nil {
		return Report{}, fmt.Errorf("record report.created audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Report{}, fmt.Errorf("commit create report tx: %w", err)
	}
	return created, nil
}

// List returns paginated consolidated reports belonging to projectID after verifying ownership.
func (s *Service) List(ctx context.Context, actorID, rawProjectID string, filter ListFilter) (ListResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return ListResult{}, err
	}

	st, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return ListResult{}, err
	}
	if st.OwnerID != normActor {
		return ListResult{}, ErrForbidden
	}
	return s.repo.ListByProject(ctx, projectID, normFilter)
}

// GetDetail returns a single consolidated report after verifying project ownership.
func (s *Service) GetDetail(ctx context.Context, actorID, rawReportID string) (Report, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Report{}, ErrValidation
	}
	reportID, ok := project.NormalizeUUID(rawReportID)
	if !ok {
		return Report{}, ErrValidation
	}
	rep, ownerID, err := s.repo.GetByIDWithOwner(ctx, reportID)
	if err != nil {
		return Report{}, err
	}
	if ownerID != normActor {
		return Report{}, ErrForbidden
	}
	return rep, nil
}

// Export renders an authorized report into markdown, json, html, or pdf without mutating stored data.
func (s *Service) Export(ctx context.Context, actor ActorContext, rawReportID, rawFormat string) (ExportResult, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ExportResult{}, ErrValidation
	}
	reportID, ok := project.NormalizeUUID(rawReportID)
	if !ok {
		return ExportResult{}, ErrValidation
	}
	format, err := NormalizeExportFormat(rawFormat)
	if err != nil {
		return ExportResult{}, err
	}

	qCtx, cancel := context.WithTimeout(ctx, DefaultQueryTimeout)
	defer cancel()

	rep, ownerID, err := s.repo.GetByIDWithOwner(qCtx, reportID)
	if err != nil {
		return ExportResult{}, err
	}
	if ownerID != actorID {
		return ExportResult{}, ErrForbidden
	}

	var out ExportResult
	out.Report = rep
	out.Format = format

	switch format {
	case FormatMarkdown:
		out.ContentType = "text/markdown; charset=utf-8"
		out.FileName = "report-" + rep.ID + ".md"
		out.Body = []byte(rep.ReportBodyMarkdown)
	case FormatJSON:
		out.ContentType = "application/json; charset=utf-8"
		out.FileName = "report-" + rep.ID + ".json"
		raw, mErr := marshalExportReportJSON(rep)
		if mErr != nil {
			return ExportResult{}, mErr
		}
		out.Body = raw
	case FormatHTML:
		out.ContentType = "text/html; charset=utf-8"
		out.FileName = "report-" + rep.ID + ".html"
		raw, hErr := RenderHTML(rep)
		if hErr != nil {
			return ExportResult{}, hErr
		}
		out.Body = raw
	case FormatPDF:
		if s.pdfRenderer == nil {
			return ExportResult{}, ErrPDFRendererUnavailable
		}
		htmlBytes, hErr := RenderHTML(rep)
		if hErr != nil {
			return ExportResult{}, hErr
		}
		pdfBytes, pErr := s.pdfRenderer.RenderHTMLToPDF(qCtx, htmlBytes)
		if pErr != nil {
			return ExportResult{}, fmt.Errorf("%w: %v", ErrPDFRendererUnavailable, pErr)
		}
		out.ContentType = "application/pdf"
		out.FileName = "report-" + rep.ID + ".pdf"
		out.Body = pdfBytes
	default:
		return ExportResult{}, ErrUnsupportedFormat
	}

	projID := rep.ProjectID
	if _, aErr := s.audit.Record(qCtx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "report.exported",
		EntityType: "reports",
		EntityID:   rep.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"format":     format,
			"size_bytes": len(out.Body),
		},
	}); aErr != nil {
		return ExportResult{}, fmt.Errorf("record report.exported audit: %w", aErr)
	}
	return out, nil
}

type exportReportJSONDTO struct {
	ID                   string       `json:"id"`
	ProjectID            string       `json:"project_id"`
	Title                string       `json:"title"`
	IncludedExecutionIDs []string     `json:"included_execution_ids"`
	SummaryStats         SummaryStats `json:"summary_stats"`
	ExecutiveSummary     string       `json:"executive_summary"`
	ReportBodyMarkdown   string       `json:"report_body_markdown"`
	AISessionID          *string      `json:"ai_session_id"`
	GeneratedBy          string       `json:"generated_by"`
	CreatedAt            string       `json:"created_at"`
}

func marshalExportReportJSON(rep Report) ([]byte, error) {
	stats := sanitizeSummaryStats(rep.SummaryStats)
	dto := exportReportJSONDTO{
		ID:                   rep.ID,
		ProjectID:            rep.ProjectID,
		Title:                sanitizeReportText(rep.Title, MaxTitleLength),
		IncludedExecutionIDs: rep.IncludedExecutionIDs,
		SummaryStats:         stats,
		ExecutiveSummary:     sanitizeReportText(rep.ExecutiveSummary, 2000),
		ReportBodyMarkdown:   rep.ReportBodyMarkdown,
		AISessionID:          rep.AISessionID,
		GeneratedBy:          rep.GeneratedBy,
		CreatedAt:            rep.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.MarshalIndent(dto, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal report export JSON: %w", err)
	}
	return raw, nil
}
