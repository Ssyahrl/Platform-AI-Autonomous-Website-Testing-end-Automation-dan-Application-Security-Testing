package report

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

const reportReturningColumns = `
    id::text,
    project_id::text,
    title,
    included_execution_ids,
    summary_stats,
    executive_summary,
    report_body_markdown,
    ai_session_id::text,
    generated_by::text,
    created_at`

// ProjectOwnerState holds minimal project ownership and lifecycle state.
type ProjectOwnerState struct {
	ID      string
	Name    string
	OwnerID string
	Status  string
}

// Repository manages PostgreSQL persistence and aggregation queries for consolidated reports.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed consolidated report Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// GetProjectOwnerState returns project ownership and archive state without locking.
func (r *Repository) GetProjectOwnerState(ctx context.Context, projectID string) (ProjectOwnerState, error) {
	var st ProjectOwnerState
	err := r.db.QueryRowContext(ctx, `
SELECT id::text, name, created_by::text, status
FROM projects
WHERE id = $1::uuid`, projectID).Scan(&st.ID, &st.Name, &st.OwnerID, &st.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("query report project owner state: %w", err)
	}
	return st, nil
}

// LockProjectTx acquires a row-level lock on projectID and returns its owner state.
func (r *Repository) LockProjectTx(ctx context.Context, tx *sql.Tx, projectID string) (ProjectOwnerState, error) {
	if tx == nil {
		return ProjectOwnerState{}, ErrNilTx
	}
	var st ProjectOwnerState
	err := tx.QueryRowContext(ctx, `
SELECT id::text, name, created_by::text, status
FROM projects
WHERE id = $1::uuid
FOR UPDATE`, projectID).Scan(&st.ID, &st.Name, &st.OwnerID, &st.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("lock report project: %w", err)
	}
	return st, nil
}

// GetReportOwnerID resolves the owning user ID for a report via its parent project.
func (r *Repository) GetReportOwnerID(ctx context.Context, reportID string) (string, error) {
	var ownerID string
	err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM reports rep
JOIN projects p ON p.id = rep.project_id
WHERE rep.id = $1::uuid`, reportID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup report owner: %w", err)
	}
	return ownerID, nil
}

// VerifyProjectExecutionsTx verifies every execution ID belongs to projectID inside tx.
func (r *Repository) VerifyProjectExecutionsTx(ctx context.Context, tx *sql.Tx, projectID string, execIDs []string) error {
	if tx == nil {
		return ErrNilTx
	}
	if len(execIDs) == 0 {
		return nil
	}
	var matched int
	err := tx.QueryRowContext(ctx, `
SELECT COUNT(DISTINCT id)
FROM execution_jobs
WHERE project_id = $1::uuid
  AND id = ANY($2::uuid[])`, projectID, execIDs).Scan(&matched)
	if err != nil {
		return fmt.Errorf("verify project executions: %w", err)
	}
	if matched != len(execIDs) {
		return &PolicyRejection{
			ReasonCode: "INVALID_EXECUTION_REF",
			Message:    "one or more included_execution_ids do not belong to this project",
		}
	}
	return nil
}

// GatherConsolidatedDataTx collects real project-scoped testing metrics and separated
// findings snapshot inside tx without mutating any project/execution/evidence data.
func (r *Repository) GatherConsolidatedDataTx(
	ctx context.Context,
	tx *sql.Tx,
	proj ProjectOwnerState,
	execIDs []string,
) (SummaryStats, error) {
	if tx == nil {
		return SummaryStats{}, ErrNilTx
	}
	scopeMode := ScopeModeProjectAll
	if len(execIDs) > 0 {
		scopeMode = ScopeModeSelectedExecutions
	}
	stats := SummaryStats{
		SchemaVersion: SchemaVersion,
		Project: ProjectSnapshot{
			ID:     proj.ID,
			Name:   proj.Name,
			Status: proj.Status,
		},
		Scope: ScopeSnapshot{
			Mode:                 scopeMode,
			IncludedExecutionIDs: append([]string{}, execIDs...),
		},
	}

	var err error
	if stats.TestPlans, err = queryTestPlanSummaryTx(ctx, tx, proj.ID); err != nil {
		return SummaryStats{}, err
	}
	if stats.TestCases, err = queryTestCaseSummaryTx(ctx, tx, proj.ID); err != nil {
		return SummaryStats{}, err
	}
	if stats.Executions, err = queryExecutionSummaryTx(ctx, tx, proj.ID, execIDs); err != nil {
		return SummaryStats{}, err
	}
	if stats.Defects, err = queryDefectsSummaryTx(ctx, tx, proj.ID, execIDs); err != nil {
		return SummaryStats{}, err
	}
	if stats.SecurityFindings, err = querySecurityFindingsSummaryTx(ctx, tx, proj.ID, execIDs); err != nil {
		return SummaryStats{}, err
	}
	if stats.SourceAuditFindings, err = querySourceAuditSummaryTx(ctx, tx, proj.ID, execIDs); err != nil {
		return SummaryStats{}, err
	}
	if stats.Evidence, err = queryEvidenceSummaryTx(ctx, tx, proj.ID, execIDs); err != nil {
		return SummaryStats{}, err
	}
	stats.PageCoverage, stats.ElementCoverage = queryInventoryCoverageBestEffortTx(ctx, tx, proj.ID)

	normalizeSummaryStats(&stats)
	return stats, nil
}

func queryInventoryCoverageBestEffortTx(ctx context.Context, tx *sql.Tx, projectID string) (PageCoverageSummary, ElementCoverageSummary) {
	pages := PageCoverageSummary{}
	elems := ElementCoverageSummary{ByDisposition: map[string]int{}}

	var hasPages, hasElems bool
	_ = tx.QueryRowContext(ctx, `SELECT to_regclass('public.discovered_pages') IS NOT NULL`).Scan(&hasPages)
	_ = tx.QueryRowContext(ctx, `SELECT to_regclass('public.interactive_elements') IS NOT NULL`).Scan(&hasElems)
	if hasPages {
		_ = tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*)::int,
				COALESCE(COUNT(*) FILTER (WHERE scope_status = 'IN_SCOPE'), 0)::int,
				COALESCE(COUNT(*) FILTER (WHERE scope_status = 'OUT_OF_SCOPE'), 0)::int
			FROM discovered_pages
			WHERE project_id = $1::uuid`, projectID,
		).Scan(&pages.TotalPages, &pages.InScopePages, &pages.OutOfScopePages)
	}
	if hasElems {
		_ = tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*)::int,
				COALESCE(COUNT(*) FILTER (WHERE discovery_status = 'ACTIVE' AND scope_status = 'IN_SCOPE'), 0)::int,
				COALESCE(COUNT(*) FILTER (WHERE scope_status = 'OUT_OF_SCOPE'), 0)::int,
				COALESCE(COUNT(*) FILTER (WHERE discovery_status = 'ACTIVE' AND scope_status = 'IN_SCOPE' AND disposition_status = 'PENDING'), 0)::int
			FROM interactive_elements
			WHERE project_id = $1::uuid`, projectID,
		).Scan(&elems.TotalElements, &elems.ActiveInScope, &elems.OutOfScope, &elems.PendingInScope)

		rows, err := tx.QueryContext(ctx, `
			SELECT disposition_status, COUNT(*)::int
			FROM interactive_elements
			WHERE project_id = $1::uuid AND discovery_status = 'ACTIVE' AND scope_status = 'IN_SCOPE'
			GROUP BY disposition_status`, projectID)
		if err == nil {
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var st string
				var cnt int
				if rows.Scan(&st, &cnt) == nil {
					elems.ByDisposition[st] = cnt
				}
			}
		}
		if elems.ActiveInScope > 0 {
			accounted := elems.ActiveInScope - elems.PendingInScope
			elems.AccountedPercent = math.Round((float64(accounted)/float64(elems.ActiveInScope))*10000) / 100
		}
	}
	return pages, elems
}

// InsertReportAISessionTx persists a report_generation ai_sessions row and its ReportingAgent message inside tx.
func (r *Repository) InsertReportAISessionTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	userID string,
	reportTitle string,
	narr NarrativeResult,
) (string, error) {
	if tx == nil {
		return "", ErrNilTx
	}
	sessTitle := sanitizeReportText("Report Narrative: "+reportTitle, 200)
	if sessTitle == "" {
		sessTitle = "Report Narrative"
	}
	tokensIn := max(0, narr.TokensIn)
	tokensOut := max(0, narr.TokensOut)

	var sessID string
	if err := tx.QueryRowContext(ctx, `
INSERT INTO ai_sessions (
    project_id, user_id, session_purpose, title, privacy_mode, total_tokens_in, total_tokens_out
)
VALUES ($1::uuid, $2::uuid, 'report_generation', $3, 'standard', $4, $5)
RETURNING id::text`,
		projectID, userID, sessTitle, tokensIn, tokensOut,
	).Scan(&sessID); err != nil {
		return "", fmt.Errorf("insert report ai_session: %w", err)
	}

	payloadJSON, _ := json.Marshal(map[string]any{
		"executive_summary": narr.ExecutiveSummary,
		"key_risks":         narr.KeyRisks,
		"recommendations":   narr.Recommendations,
		"degraded_mode":     narr.DegradedMode,
		"fallback_reason":   narr.FallbackReason,
	})
	var provPtr, modelPtr *string
	if narr.ProviderUsed != "" {
		p := narr.ProviderUsed
		provPtr = &p
	}
	if narr.ModelID != "" {
		m := narr.ModelID
		modelPtr = &m
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO ai_messages (
    session_id, role, agent_name, provider_used, model_used, content, structured_payload, referenced_evidence_ids
)
VALUES ($1::uuid, 'agent', 'reporting_agent', $2, $3, $4, $5::jsonb, '[]'::jsonb)`,
		sessID, provPtr, modelPtr, narr.ExecutiveSummary, string(payloadJSON),
	); err != nil {
		return "", fmt.Errorf("insert report ai_message: %w", err)
	}
	return sessID, nil
}

// InsertReportTx persists a generated consolidated report snapshot inside tx.
func (r *Repository) InsertReportTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	generatedBy string,
	title string,
	includedExecIDs []string,
	stats SummaryStats,
	executiveSummary string,
	bodyMarkdown string,
	aiSessionID *string,
) (Report, error) {
	if tx == nil {
		return Report{}, ErrNilTx
	}
	if includedExecIDs == nil {
		includedExecIDs = []string{}
	}
	execJSON, err := json.Marshal(includedExecIDs)
	if err != nil {
		return Report{}, fmt.Errorf("marshal included_execution_ids: %w", err)
	}
	statsJSON, err := stats.MarshalJSONNormalized()
	if err != nil {
		return Report{}, fmt.Errorf("marshal summary_stats: %w", err)
	}

	row := tx.QueryRowContext(ctx, `
INSERT INTO reports (
    project_id,
    title,
    included_execution_ids,
    summary_stats,
    executive_summary,
    report_body_markdown,
    ai_session_id,
    generated_by
)
VALUES ($1::uuid, $2, $3::jsonb, $4::jsonb, $5, $6, $7::uuid, $8::uuid)
RETURNING `+reportReturningColumns,
		projectID, title, string(execJSON), string(statsJSON), executiveSummary, bodyMarkdown, aiSessionID, generatedBy,
	)
	rep, err := scanReport(row)
	if err != nil {
		return Report{}, fmt.Errorf("insert report: %w", err)
	}
	return rep, nil
}

// GetByIDWithOwner fetches a report along with its owning project creator ID.
func (r *Repository) GetByIDWithOwner(ctx context.Context, reportID string) (Report, string, error) {
	row := r.db.QueryRowContext(ctx, `
SELECT
    rep.id::text,
    rep.project_id::text,
    rep.title,
    rep.included_execution_ids,
    rep.summary_stats,
    rep.executive_summary,
    rep.report_body_markdown,
    rep.ai_session_id::text,
    rep.generated_by::text,
    rep.created_at,
    p.created_by::text
FROM reports rep
JOIN projects p ON p.id = rep.project_id
WHERE rep.id = $1::uuid`, reportID)

	var rep Report
	var execRaw, statsRaw []byte
	var aiSess sql.NullString
	var ownerID string
	if err := row.Scan(
		&rep.ID,
		&rep.ProjectID,
		&rep.Title,
		&execRaw,
		&statsRaw,
		&rep.ExecutiveSummary,
		&rep.ReportBodyMarkdown,
		&aiSess,
		&rep.GeneratedBy,
		&rep.CreatedAt,
		&ownerID,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Report{}, "", ErrNotFound
		}
		return Report{}, "", fmt.Errorf("query report detail: %w", err)
	}
	if err := hydrateReport(&rep, execRaw, statsRaw, aiSess); err != nil {
		return Report{}, "", err
	}
	return rep, ownerID, nil
}

// ListByProject returns paginated consolidated reports belonging to projectID.
func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	var totalItems int
	if err := r.db.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM reports
WHERE project_id = $1::uuid`, projectID).Scan(&totalItems); err != nil {
		return ListResult{}, fmt.Errorf("count project reports: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	rows, err := r.db.QueryContext(ctx, `
SELECT `+reportReturningColumns+`
FROM reports
WHERE project_id = $1::uuid
ORDER BY created_at DESC, id DESC
LIMIT $2 OFFSET $3`, projectID, filter.Limit, offset)
	if err != nil {
		return ListResult{}, fmt.Errorf("list project reports: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Report, 0)
	for rows.Next() {
		rep, scanErr := scanReport(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan report row: %w", scanErr)
		}
		items = append(items, rep)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate report rows: %w", err)
	}

	return ListResult{
		Items: items,
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: totalItems,
			TotalPages: totalPages,
		},
	}, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanReport(s rowScanner) (Report, error) {
	var rep Report
	var execRaw, statsRaw []byte
	var aiSess sql.NullString
	if err := s.Scan(
		&rep.ID,
		&rep.ProjectID,
		&rep.Title,
		&execRaw,
		&statsRaw,
		&rep.ExecutiveSummary,
		&rep.ReportBodyMarkdown,
		&aiSess,
		&rep.GeneratedBy,
		&rep.CreatedAt,
	); err != nil {
		return Report{}, err
	}
	if err := hydrateReport(&rep, execRaw, statsRaw, aiSess); err != nil {
		return Report{}, err
	}
	return rep, nil
}

func hydrateReport(rep *Report, execRaw, statsRaw []byte, aiSess sql.NullString) error {
	rep.IncludedExecutionIDs = []string{}
	if len(execRaw) > 0 {
		if err := json.Unmarshal(execRaw, &rep.IncludedExecutionIDs); err != nil {
			return fmt.Errorf("unmarshal included_execution_ids: %w", err)
		}
		if rep.IncludedExecutionIDs == nil {
			rep.IncludedExecutionIDs = []string{}
		}
	}
	if len(statsRaw) > 0 {
		if err := json.Unmarshal(statsRaw, &rep.SummaryStats); err != nil {
			return fmt.Errorf("unmarshal summary_stats: %w", err)
		}
	}
	normalizeSummaryStats(&rep.SummaryStats)
	if aiSess.Valid {
		v := aiSess.String
		rep.AISessionID = &v
	}
	rep.CreatedAt = rep.CreatedAt.UTC()
	return nil
}

func scanKeyCountsTx(ctx context.Context, tx *sql.Tx, query string, args ...any) (map[string]int, int, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	out := map[string]int{}
	total := 0
	for rows.Next() {
		var key string
		var cnt int
		if err := rows.Scan(&key, &cnt); err != nil {
			return nil, 0, err
		}
		out[key] = cnt
		total += cnt
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func queryTestPlanSummaryTx(ctx context.Context, tx *sql.Tx, projectID string) (TestPlanSummary, error) {
	byStatus, total, err := scanKeyCountsTx(ctx, tx, `
SELECT status, COUNT(*)::int FROM test_plans WHERE project_id = $1::uuid GROUP BY status`, projectID)
	if err != nil {
		return TestPlanSummary{}, fmt.Errorf("aggregate test_plans status: %w", err)
	}
	byModule, _, err := scanKeyCountsTx(ctx, tx, `
SELECT module, COUNT(*)::int FROM test_plans WHERE project_id = $1::uuid GROUP BY module`, projectID)
	if err != nil {
		return TestPlanSummary{}, fmt.Errorf("aggregate test_plans module: %w", err)
	}
	return TestPlanSummary{
		Total:    total,
		ByStatus: byStatus,
		ByModule: byModule,
	}, nil
}

func queryTestCaseSummaryTx(ctx context.Context, tx *sql.Tx, projectID string) (TestCaseSummary, error) {
	var total, enabled int
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*)::int, COUNT(*) FILTER (WHERE is_enabled)::int
FROM test_cases
WHERE project_id = $1::uuid`, projectID).Scan(&total, &enabled); err != nil {
		return TestCaseSummary{}, fmt.Errorf("aggregate test_cases totals: %w", err)
	}
	byReview, _, err := scanKeyCountsTx(ctx, tx, `
SELECT review_status, COUNT(*)::int FROM test_cases WHERE project_id = $1::uuid GROUP BY review_status`, projectID)
	if err != nil {
		return TestCaseSummary{}, fmt.Errorf("aggregate test_cases review_status: %w", err)
	}
	byClass, _, err := scanKeyCountsTx(ctx, tx, `
SELECT classification, COUNT(*)::int FROM test_cases WHERE project_id = $1::uuid GROUP BY classification`, projectID)
	if err != nil {
		return TestCaseSummary{}, fmt.Errorf("aggregate test_cases classification: %w", err)
	}
	byLatest, _, err := scanKeyCountsTx(ctx, tx, `
SELECT latest_execution_status, COUNT(*)::int FROM test_cases WHERE project_id = $1::uuid GROUP BY latest_execution_status`, projectID)
	if err != nil {
		return TestCaseSummary{}, fmt.Errorf("aggregate test_cases latest_status: %w", err)
	}
	return TestCaseSummary{
		Total:            total,
		EnabledCount:     enabled,
		ByReviewStatus:   byReview,
		ByClassification: byClass,
		ByLatestStatus:   byLatest,
	}, nil
}

func scopedExecutionArgs(projectID string, execIDs []string) (jobFilter, resultFilter string, args []any) {
	if len(execIDs) == 0 {
		return "project_id = $1::uuid", "project_id = $1::uuid", []any{projectID}
	}
	return "project_id = $1::uuid AND id = ANY($2::uuid[])",
		"project_id = $1::uuid AND execution_job_id = ANY($2::uuid[])",
		[]any{projectID, execIDs}
}

func scopedExecResultSubquery(execIDs []string) string {
	if len(execIDs) == 0 {
		return ""
	}
	return ` AND execution_result_id IN (SELECT id FROM execution_results WHERE project_id = $1::uuid AND execution_job_id = ANY($2::uuid[]))`
}

func queryExecutionSummaryTx(ctx context.Context, tx *sql.Tx, projectID string, execIDs []string) (ExecutionSummary, error) {
	jobWhere, resWhere, args := scopedExecutionArgs(projectID, execIDs)

	jobsByStatus, jobsTotal, err := scanKeyCountsTx(ctx, tx,
		`SELECT status, COUNT(*)::int FROM execution_jobs WHERE `+jobWhere+` GROUP BY status`, args...)
	if err != nil {
		return ExecutionSummary{}, fmt.Errorf("aggregate execution_jobs status: %w", err)
	}
	jobsByModule, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT module, COUNT(*)::int FROM execution_jobs WHERE `+jobWhere+` GROUP BY module`, args...)
	if err != nil {
		return ExecutionSummary{}, fmt.Errorf("aggregate execution_jobs module: %w", err)
	}

	resultsByOutcome, resultsTotal, err := scanKeyCountsTx(ctx, tx,
		`SELECT outcome, COUNT(*)::int FROM execution_results WHERE `+resWhere+` GROUP BY outcome`, args...)
	if err != nil {
		return ExecutionSummary{}, fmt.Errorf("aggregate execution_results outcome: %w", err)
	}
	var totalDuration int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(duration_ms), 0)::bigint FROM execution_results WHERE `+resWhere, args...,
	).Scan(&totalDuration); err != nil {
		return ExecutionSummary{}, fmt.Errorf("aggregate execution_results duration: %w", err)
	}

	caseWhere := "project_id = $1::uuid"
	if len(execIDs) > 0 {
		caseWhere = "project_id = $1::uuid AND execution_job_id = ANY($2::uuid[])"
	}
	casesByStatus, casesTotal, err := scanKeyCountsTx(ctx, tx,
		`SELECT status, COUNT(*)::int FROM test_case_executions WHERE `+caseWhere+` GROUP BY status`, args...)
	if err != nil {
		return ExecutionSummary{}, fmt.Errorf("aggregate test_case_executions status: %w", err)
	}

	terminalCases := casesByStatus["PASS"] + casesByStatus["FAIL"] + casesByStatus["BLOCKED"] + casesByStatus["SKIPPED"] + casesByStatus["ERROR"]
	var passRate float64
	if terminalCases > 0 {
		passRate = math.Round((float64(casesByStatus["PASS"])/float64(terminalCases))*10000) / 100
	}

	return ExecutionSummary{
		JobsTotal:               jobsTotal,
		ResultsTotal:            resultsTotal,
		JobsByStatus:            jobsByStatus,
		JobsByModule:            jobsByModule,
		ResultsByOutcome:        resultsByOutcome,
		AutomationCasesTotal:    casesTotal,
		AutomationCasesByStatus: casesByStatus,
		PassRatePercent:         passRate,
		TotalDurationMs:         totalDuration,
	}, nil
}

func queryDefectsSummaryTx(ctx context.Context, tx *sql.Tx, projectID string, execIDs []string) (DefectsSummary, error) {
	_, _, args := scopedExecutionArgs(projectID, execIDs)
	sub := scopedExecResultSubquery(execIDs)
	where := "project_id = $1::uuid" + sub

	byStatus, total, err := scanKeyCountsTx(ctx, tx,
		`SELECT status, COUNT(*)::int FROM defects WHERE `+where+` GROUP BY status`, args...)
	if err != nil {
		return DefectsSummary{}, fmt.Errorf("aggregate defects status: %w", err)
	}
	byPriority, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT priority, COUNT(*)::int FROM defects WHERE `+where+` GROUP BY priority`, args...)
	if err != nil {
		return DefectsSummary{}, fmt.Errorf("aggregate defects priority: %w", err)
	}
	bySource, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT source_type, COUNT(*)::int FROM defects WHERE `+where+` GROUP BY source_type`, args...)
	if err != nil {
		return DefectsSummary{}, fmt.Errorf("aggregate defects source_type: %w", err)
	}

	limitArgIdx := len(args) + 1
	queryArgs := append(append([]any(nil), args...), MaxSectionItems)
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
SELECT
    id::text, title, defect_type, priority, status, source_type,
    execution_result_id::text, test_case_id::text, step_index, created_at
FROM defects
WHERE %s
ORDER BY CASE priority WHEN 'Blocker' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END ASC,
         created_at DESC, id DESC
LIMIT $%d`, where, limitArgIdx), queryArgs...)
	if err != nil {
		return DefectsSummary{}, fmt.Errorf("list defect snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]DefectSnapshot, 0)
	for rows.Next() {
		var it DefectSnapshot
		var erID, tcID sql.NullString
		var stepIdx sql.NullInt32
		if err := rows.Scan(
			&it.ID, &it.Title, &it.DefectType, &it.Priority, &it.Status, &it.SourceType,
			&erID, &tcID, &stepIdx, &it.CreatedAt,
		); err != nil {
			return DefectsSummary{}, fmt.Errorf("scan defect snapshot: %w", err)
		}
		if erID.Valid {
			v := erID.String
			it.ExecutionResultID = &v
		}
		if tcID.Valid {
			v := tcID.String
			it.TestCaseID = &v
		}
		if stepIdx.Valid {
			v := int(stepIdx.Int32)
			it.StepIndex = &v
		}
		it.CreatedAt = it.CreatedAt.UTC()
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return DefectsSummary{}, fmt.Errorf("iterate defect snapshots: %w", err)
	}

	return DefectsSummary{
		Total:        total,
		OpenCount:    byStatus["open"] + byStatus["triaged"],
		ByStatus:     byStatus,
		ByPriority:   byPriority,
		BySourceType: bySource,
		Truncated:    total > len(items),
		Items:        items,
	}, nil
}

func querySecurityFindingsSummaryTx(ctx context.Context, tx *sql.Tx, projectID string, execIDs []string) (SecurityFindingsSummary, error) {
	_, _, args := scopedExecutionArgs(projectID, execIDs)
	sub := scopedExecResultSubquery(execIDs)
	where := "project_id = $1::uuid" + sub

	byStatus, total, err := scanKeyCountsTx(ctx, tx,
		`SELECT status, COUNT(*)::int FROM security_findings WHERE `+where+` GROUP BY status`, args...)
	if err != nil {
		return SecurityFindingsSummary{}, fmt.Errorf("aggregate security_findings status: %w", err)
	}
	bySeverity, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT severity, COUNT(*)::int FROM security_findings WHERE `+where+` GROUP BY severity`, args...)
	if err != nil {
		return SecurityFindingsSummary{}, fmt.Errorf("aggregate security_findings severity: %w", err)
	}
	byTool, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT tool_source, COUNT(*)::int FROM security_findings WHERE `+where+` GROUP BY tool_source`, args...)
	if err != nil {
		return SecurityFindingsSummary{}, fmt.Errorf("aggregate security_findings tool_source: %w", err)
	}

	limitArgIdx := len(args) + 1
	queryArgs := append(append([]any(nil), args...), MaxSectionItems)
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
SELECT
    id::text, execution_result_id::text, tool_source, rule_or_template_id,
    title, severity, confidence, status, cwe_id, owasp_category,
    affected_url, http_method, affected_parameter, remediation, created_at
FROM security_findings
WHERE %s
ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END ASC,
         created_at DESC, id DESC
LIMIT $%d`, where, limitArgIdx), queryArgs...)
	if err != nil {
		return SecurityFindingsSummary{}, fmt.Errorf("list security_finding snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]SecurityFindingSnapshot, 0)
	for rows.Next() {
		var it SecurityFindingSnapshot
		var cwe, owasp, method, param sql.NullString
		if err := rows.Scan(
			&it.ID, &it.ExecutionResultID, &it.ToolSource, &it.RuleOrTemplateID,
			&it.Title, &it.Severity, &it.Confidence, &it.Status,
			&cwe, &owasp, &it.AffectedURL, &method, &param, &it.Remediation, &it.CreatedAt,
		); err != nil {
			return SecurityFindingsSummary{}, fmt.Errorf("scan security_finding snapshot: %w", err)
		}
		if cwe.Valid {
			v := cwe.String
			it.CWEID = &v
		}
		if owasp.Valid {
			v := owasp.String
			it.OWASPCategory = &v
		}
		if method.Valid {
			v := method.String
			it.HTTPMethod = &v
		}
		if param.Valid {
			v := param.String
			it.AffectedParameter = &v
		}
		it.CreatedAt = it.CreatedAt.UTC()
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return SecurityFindingsSummary{}, fmt.Errorf("iterate security_finding snapshots: %w", err)
	}

	return SecurityFindingsSummary{
		Total:        total,
		OpenCount:    byStatus["open"] + byStatus["confirmed"],
		ByStatus:     byStatus,
		BySeverity:   bySeverity,
		ByToolSource: byTool,
		Truncated:    total > len(items),
		Items:        items,
	}, nil
}

func querySourceAuditSummaryTx(ctx context.Context, tx *sql.Tx, projectID string, execIDs []string) (SourceAuditFindingsSummary, error) {
	_, _, args := scopedExecutionArgs(projectID, execIDs)
	sub := scopedExecResultSubquery(execIDs)
	where := "project_id = $1::uuid" + sub

	byStatus, total, err := scanKeyCountsTx(ctx, tx,
		`SELECT status, COUNT(*)::int FROM source_audit_findings WHERE `+where+` GROUP BY status`, args...)
	if err != nil {
		return SourceAuditFindingsSummary{}, fmt.Errorf("aggregate source_audit_findings status: %w", err)
	}
	byVerdict, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT verdict, COUNT(*)::int FROM source_audit_findings WHERE `+where+` GROUP BY verdict`, args...)
	if err != nil {
		return SourceAuditFindingsSummary{}, fmt.Errorf("aggregate source_audit_findings verdict: %w", err)
	}
	bySeverity, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT COALESCE(severity, 'unspecified'), COUNT(*)::int FROM source_audit_findings WHERE `+where+` GROUP BY COALESCE(severity, 'unspecified')`, args...)
	if err != nil {
		return SourceAuditFindingsSummary{}, fmt.Errorf("aggregate source_audit_findings severity: %w", err)
	}
	byCategory, _, err := scanKeyCountsTx(ctx, tx,
		`SELECT finding_category, COUNT(*)::int FROM source_audit_findings WHERE `+where+` GROUP BY finding_category`, args...)
	if err != nil {
		return SourceAuditFindingsSummary{}, fmt.Errorf("aggregate source_audit_findings category: %w", err)
	}

	limitArgIdx := len(args) + 1
	queryArgs := append(append([]any(nil), args...), MaxSectionItems)
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
SELECT
    id::text, execution_result_id::text, target_id::text, commit_sha, analyzer_source,
    finding_category, verdict, severity, status, title,
    file_path, line_start, line_end, remediation, created_at
FROM source_audit_findings
WHERE %s
ORDER BY CASE verdict WHEN 'confirmed' THEN 1 WHEN 'needs_validation' THEN 2 ELSE 3 END ASC,
         CASE COALESCE(severity, '') WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 WHEN 'Informational' THEN 5 ELSE 6 END ASC,
         created_at DESC, id DESC
LIMIT $%d`, where, limitArgIdx), queryArgs...)
	if err != nil {
		return SourceAuditFindingsSummary{}, fmt.Errorf("list source_audit_finding snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]SourceAuditSnapshot, 0)
	for rows.Next() {
		var it SourceAuditSnapshot
		var targetID, sev sql.NullString
		var lStart, lEnd sql.NullInt32
		if err := rows.Scan(
			&it.ID, &it.ExecutionResultID, &targetID, &it.CommitSHA, &it.AnalyzerSource,
			&it.FindingCategory, &it.Verdict, &sev, &it.Status, &it.Title,
			&it.FilePath, &lStart, &lEnd, &it.Remediation, &it.CreatedAt,
		); err != nil {
			return SourceAuditFindingsSummary{}, fmt.Errorf("scan source_audit_finding snapshot: %w", err)
		}
		if targetID.Valid {
			v := targetID.String
			it.TargetID = &v
		}
		if sev.Valid {
			v := sev.String
			it.Severity = &v
		}
		if lStart.Valid {
			v := int(lStart.Int32)
			it.LineStart = &v
		}
		if lEnd.Valid {
			v := int(lEnd.Int32)
			it.LineEnd = &v
		}
		it.CreatedAt = it.CreatedAt.UTC()
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return SourceAuditFindingsSummary{}, fmt.Errorf("iterate source_audit_finding snapshots: %w", err)
	}

	return SourceAuditFindingsSummary{
		Total:      total,
		OpenCount:  byStatus["open"] + byStatus["triaged"],
		ByStatus:   byStatus,
		ByVerdict:  byVerdict,
		BySeverity: bySeverity,
		ByCategory: byCategory,
		Truncated:  total > len(items),
		Items:      items,
	}, nil
}

func queryEvidenceSummaryTx(ctx context.Context, tx *sql.Tx, projectID string, execIDs []string) (EvidenceSummary, error) {
	_, _, args := scopedExecutionArgs(projectID, execIDs)
	sub := scopedExecResultSubquery(execIDs)
	where := "project_id = $1::uuid" + sub

	byType, totalCount, err := scanKeyCountsTx(ctx, tx,
		`SELECT evidence_type, COUNT(*)::int FROM evidence WHERE `+where+` GROUP BY evidence_type`, args...)
	if err != nil {
		return EvidenceSummary{}, fmt.Errorf("aggregate evidence types: %w", err)
	}

	var totalSize int64
	var linkedCount int
	if err := tx.QueryRowContext(ctx, fmt.Sprintf(`
SELECT COALESCE(SUM(size_bytes), 0)::bigint, COUNT(*) FILTER (WHERE related_finding_id IS NOT NULL)::int
FROM evidence
WHERE %s`, where), args...).Scan(&totalSize, &linkedCount); err != nil {
		return EvidenceSummary{}, fmt.Errorf("aggregate evidence size and links: %w", err)
	}

	limitArgIdx := len(args) + 1
	queryArgs := append(append([]any(nil), args...), MaxSectionItems)
	// Never select or expose storage_path.
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
SELECT
    id::text, execution_result_id::text, evidence_type, file_name,
    mime_type, size_bytes, sha256_digest, related_finding_type, related_finding_id::text, created_at
FROM evidence
WHERE %s
ORDER BY created_at DESC, id DESC
LIMIT $%d`, where, limitArgIdx), queryArgs...)
	if err != nil {
		return EvidenceSummary{}, fmt.Errorf("list evidence snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]EvidenceSnapshot, 0)
	for rows.Next() {
		var it EvidenceSnapshot
		var rType, rID sql.NullString
		if err := rows.Scan(
			&it.ID, &it.ExecutionResultID, &it.EvidenceType, &it.FileName,
			&it.MimeType, &it.SizeBytes, &it.SHA256Digest, &rType, &rID, &it.CreatedAt,
		); err != nil {
			return EvidenceSummary{}, fmt.Errorf("scan evidence snapshot: %w", err)
		}
		if rType.Valid {
			v := rType.String
			it.RelatedFindingType = &v
		}
		if rID.Valid {
			v := rID.String
			it.RelatedFindingID = &v
		}
		it.CreatedAt = it.CreatedAt.UTC()
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return EvidenceSummary{}, fmt.Errorf("iterate evidence snapshots: %w", err)
	}

	return EvidenceSummary{
		TotalCount:            totalCount,
		TotalSizeBytes:        totalSize,
		LinkedToFindingsCount: linkedCount,
		ByType:                byType,
		Truncated:             totalCount > len(items),
		Items:                 items,
	}, nil
}
