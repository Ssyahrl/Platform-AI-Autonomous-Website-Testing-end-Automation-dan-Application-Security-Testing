package defect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
)

const defectReturningColumns = `
    id::text,
    project_id::text,
    execution_result_id::text,
    test_case_id::text,
    test_case_execution_id::text,
    source_type,
    title,
    description,
    defect_type,
    priority,
    expected_behavior,
    actual_behavior,
    step_index,
    status,
    triage_note,
    ai_recommendation,
    created_by::text,
    updated_by::text,
    triaged_at,
    resolved_at,
    created_at,
    updated_at`

type ProjectOwnerState struct {
	OwnerID string
	Status  string
}

type VerifiedExecutionRefs struct {
	ExecutionResultID   *string
	TestCaseID          *string
	TestCaseExecutionID *string
}

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

func (r *Repository) GetProjectOwnerState(ctx context.Context, projectID string) (ProjectOwnerState, error) {
	var st ProjectOwnerState
	err := r.db.QueryRowContext(ctx, `
SELECT created_by::text, status
FROM projects
WHERE id = $1::uuid`, projectID).Scan(&st.OwnerID, &st.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("query defect project owner state: %w", err)
	}
	return st, nil
}

func (r *Repository) LockProjectTx(ctx context.Context, tx *sql.Tx, projectID string) (ProjectOwnerState, error) {
	if tx == nil {
		return ProjectOwnerState{}, ErrNilTx
	}
	var st ProjectOwnerState
	err := tx.QueryRowContext(ctx, `
SELECT created_by::text, status
FROM projects
WHERE id = $1::uuid
FOR UPDATE`, projectID).Scan(&st.OwnerID, &st.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("lock defect project: %w", err)
	}
	return st, nil
}

func (r *Repository) GetDefectOwnerID(ctx context.Context, defectID string) (string, error) {
	var ownerID string
	err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM defects d
JOIN projects p ON p.id = d.project_id
WHERE d.id = $1::uuid`, defectID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup defect owner: %w", err)
	}
	return ownerID, nil
}

// VerifyExecutionRefsTx validates optional execution/case references strictly within projectID
// and resolves missing execution_result_id or test_case_id when test_case_execution_id is supplied.
func (r *Repository) VerifyExecutionRefsTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	execResultID *string,
	testCaseID *string,
	tcExecID *string,
) (VerifiedExecutionRefs, error) {
	if tx == nil {
		return VerifiedExecutionRefs{}, ErrNilTx
	}
	out := VerifiedExecutionRefs{
		ExecutionResultID:   execResultID,
		TestCaseID:          testCaseID,
		TestCaseExecutionID: tcExecID,
	}

	if tcExecID != nil {
		var resolvedTCID string
		var resolvedExecRes sql.NullString
		err := tx.QueryRowContext(ctx, `
SELECT tce.test_case_id::text, er.id::text
FROM test_case_executions tce
LEFT JOIN execution_results er ON er.execution_job_id = tce.execution_job_id AND er.project_id = tce.project_id
WHERE tce.id = $1::uuid AND tce.project_id = $2::uuid`,
			*tcExecID, projectID,
		).Scan(&resolvedTCID, &resolvedExecRes)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return VerifiedExecutionRefs{}, &PolicyRejection{
					ReasonCode: "INVALID_TEST_CASE_EXECUTION_REF",
					Message:    "test_case_execution_id does not belong to this project",
				}
			}
			return VerifiedExecutionRefs{}, fmt.Errorf("verify test_case_execution_id: %w", err)
		}
		if testCaseID != nil && *testCaseID != resolvedTCID {
			return VerifiedExecutionRefs{}, &PolicyRejection{
				ReasonCode: "MISMATCHED_TEST_CASE_EXECUTION_REF",
				Message:    "test_case_execution_id does not match the specified test_case_id",
			}
		}
		out.TestCaseID = &resolvedTCID
		if execResultID != nil && resolvedExecRes.Valid && *execResultID != resolvedExecRes.String {
			return VerifiedExecutionRefs{}, &PolicyRejection{
				ReasonCode: "MISMATCHED_EXECUTION_RESULT_REF",
				Message:    "test_case_execution_id does not belong to the specified execution_result_id",
			}
		}
		if out.ExecutionResultID == nil && resolvedExecRes.Valid {
			v := resolvedExecRes.String
			out.ExecutionResultID = &v
		}
	}

	if out.ExecutionResultID != nil {
		var exists bool
		if err := tx.QueryRowContext(ctx, `
SELECT EXISTS (SELECT 1 FROM execution_results WHERE id = $1::uuid AND project_id = $2::uuid)`,
			*out.ExecutionResultID, projectID,
		).Scan(&exists); err != nil {
			return VerifiedExecutionRefs{}, fmt.Errorf("verify execution_result_id: %w", err)
		}
		if !exists {
			return VerifiedExecutionRefs{}, &PolicyRejection{
				ReasonCode: "INVALID_EXECUTION_RESULT_REF",
				Message:    "execution_result_id does not belong to this project",
			}
		}
	}

	if out.TestCaseID != nil {
		var exists bool
		if err := tx.QueryRowContext(ctx, `
SELECT EXISTS (SELECT 1 FROM test_cases WHERE id = $1::uuid AND project_id = $2::uuid)`,
			*out.TestCaseID, projectID,
		).Scan(&exists); err != nil {
			return VerifiedExecutionRefs{}, fmt.Errorf("verify test_case_id: %w", err)
		}
		if !exists {
			return VerifiedExecutionRefs{}, &PolicyRejection{
				ReasonCode: "INVALID_TEST_CASE_REF",
				Message:    "test_case_id does not belong to this project",
			}
		}
	}

	return out, nil
}

func (r *Repository) CreateManualTx(ctx context.Context, tx *sql.Tx, projectID, actorID string, refs VerifiedExecutionRefs, in CreateManualInput) (Defect, error) {
	if tx == nil {
		return Defect{}, ErrNilTx
	}
	row := tx.QueryRowContext(ctx, `
INSERT INTO defects (
    project_id, execution_result_id, test_case_id, test_case_execution_id,
    source_type, title, description, defect_type, priority,
    expected_behavior, actual_behavior, step_index, status, triage_note,
    created_by, updated_by
)
VALUES (
    $1::uuid, $2::uuid, $3::uuid, $4::uuid,
    'manual', $5, $6, $7, $8,
    $9, $10, $11, 'open', $12,
    $13::uuid, $13::uuid
)
RETURNING `+defectReturningColumns,
		projectID, refs.ExecutionResultID, refs.TestCaseID, refs.TestCaseExecutionID,
		in.Title, in.Description, in.DefectType, in.Priority,
		in.ExpectedBehavior, in.ActualBehavior, in.StepIndex, in.TriageNote,
		actorID,
	)
	return scanDefect(row)
}

// UpsertAutomatedTx inserts an automated defect keyed idempotently by test_case_execution_id.
// Returns (defect, createdBool, err).
func (r *Repository) UpsertAutomatedTx(ctx context.Context, tx *sql.Tx, in CreateAutomatedInput) (Defect, bool, error) {
	if tx == nil {
		return Defect{}, false, ErrNilTx
	}
	row := tx.QueryRowContext(ctx, `
INSERT INTO defects (
    project_id, execution_result_id, test_case_id, test_case_execution_id,
    source_type, title, description, defect_type, priority,
    expected_behavior, actual_behavior, step_index, status, created_by, updated_by
)
VALUES (
    $1::uuid, $2::uuid, $3::uuid, $4::uuid,
    'automated', $5, $6, $7, $8,
    $9, $10, $11, 'open', $12::uuid, $12::uuid
)
ON CONFLICT (test_case_execution_id) WHERE source_type = 'automated' AND test_case_execution_id IS NOT NULL
DO NOTHING
RETURNING `+defectReturningColumns,
		in.ProjectID, in.ExecutionResultID, in.TestCaseID, in.TestCaseExecutionID,
		in.Title, in.Description, in.DefectType, in.Priority,
		in.ExpectedBehavior, in.ActualBehavior, in.StepIndex, in.CreatedBy,
	)
	d, err := scanDefect(row)
	if err == nil {
		return d, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Defect{}, false, fmt.Errorf("upsert automated defect: %w", err)
	}

	// Already exists idempotently; load existing row scoped to project_id.
	existingRow := tx.QueryRowContext(ctx, `
SELECT `+defectReturningColumns+`
FROM defects
WHERE project_id = $1::uuid
  AND test_case_execution_id = $2::uuid
  AND source_type = 'automated'
LIMIT 1`, in.ProjectID, in.TestCaseExecutionID)
	d, err = scanDefect(existingRow)
	if err != nil {
		return Defect{}, false, fmt.Errorf("load existing automated defect: %w", err)
	}
	return d, false, nil
}

func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	var tcArg, erArg any
	if filter.TestCaseID != nil {
		tcArg = *filter.TestCaseID
	}
	if filter.ExecutionResultID != nil {
		erArg = *filter.ExecutionResultID
	}
	var searchPat *string
	if filter.Search != nil {
		p := EscapeLikePattern(*filter.Search)
		searchPat = &p
	}

	const whereClause = `
WHERE d.project_id = $1::uuid
  AND ($2::text IS NULL OR d.status = $2)
  AND ($3::text IS NULL OR d.priority = $3)
  AND ($4::text IS NULL OR d.defect_type = $4)
  AND ($5::text IS NULL OR d.source_type = $5)
  AND ($6::uuid IS NULL OR d.test_case_id = $6::uuid)
  AND ($7::uuid IS NULL OR d.execution_result_id = $7::uuid)
  AND (
      $8::text IS NULL
      OR d.title ILIKE $8 ESCAPE '\'
      OR d.description ILIKE $8 ESCAPE '\'
      OR d.actual_behavior ILIKE $8 ESCAPE '\'
  )`

	var total, stOpen, stTriaged, stResolved, stFP int
	err := r.db.QueryRowContext(ctx, `
SELECT
    COUNT(*),
    COUNT(*) FILTER (WHERE d.status = 'open'),
    COUNT(*) FILTER (WHERE d.status = 'triaged'),
    COUNT(*) FILTER (WHERE d.status = 'resolved'),
    COUNT(*) FILTER (WHERE d.status = 'false_positive')
FROM defects d `+whereClause,
		projectID, filter.Status, filter.Priority, filter.DefectType, filter.SourceType, tcArg, erArg, searchPat,
	).Scan(&total, &stOpen, &stTriaged, &stResolved, &stFP)
	if err != nil {
		return ListResult{}, fmt.Errorf("count defects: %w", err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = (total + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	rows, err := r.db.QueryContext(ctx, `
SELECT `+defectReturningColumns+`
FROM defects d `+whereClause+`
ORDER BY d.created_at DESC, d.id DESC
LIMIT $9 OFFSET $10`,
		projectID, filter.Status, filter.Priority, filter.DefectType, filter.SourceType, tcArg, erArg, searchPat, filter.Limit, offset,
	)
	if err != nil {
		return ListResult{}, fmt.Errorf("list defects: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Defect, 0)
	for rows.Next() {
		d, scanErr := scanDefect(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan defect: %w", scanErr)
		}
		items = append(items, d)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate defects: %w", err)
	}

	return ListResult{
		Items: items,
		Summary: map[string]int{
			StatusOpen:          stOpen,
			StatusTriaged:       stTriaged,
			StatusResolved:      stResolved,
			StatusFalsePositive: stFP,
		},
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: total,
			TotalPages: totalPages,
		},
	}, nil
}

// ListForExport returns defects scoped to projectID in a repeatable-read snapshot capped at maxRows+1.
func (r *Repository) ListForExport(ctx context.Context, projectID string, filter ListFilter, maxRows int) ([]Defect, bool, error) {
	var tcArg, erArg any
	if filter.TestCaseID != nil {
		tcArg = *filter.TestCaseID
	}
	if filter.ExecutionResultID != nil {
		erArg = *filter.ExecutionResultID
	}
	var searchPat *string
	if filter.Search != nil {
		p := EscapeLikePattern(*filter.Search)
		searchPat = &p
	}

	rows, err := r.db.QueryContext(ctx, `
SELECT `+defectReturningColumns+`
FROM defects d
WHERE d.project_id = $1::uuid
  AND ($2::text IS NULL OR d.status = $2)
  AND ($3::text IS NULL OR d.priority = $3)
  AND ($4::text IS NULL OR d.defect_type = $4)
  AND ($5::text IS NULL OR d.source_type = $5)
  AND ($6::uuid IS NULL OR d.test_case_id = $6::uuid)
  AND ($7::uuid IS NULL OR d.execution_result_id = $7::uuid)
  AND (
      $8::text IS NULL
      OR d.title ILIKE $8 ESCAPE '\'
      OR d.description ILIKE $8 ESCAPE '\'
      OR d.actual_behavior ILIKE $8 ESCAPE '\'
  )
ORDER BY d.created_at DESC, d.id DESC
LIMIT $9`,
		projectID, filter.Status, filter.Priority, filter.DefectType, filter.SourceType, tcArg, erArg, searchPat, maxRows+1,
	)
	if err != nil {
		return nil, false, fmt.Errorf("list defects for export: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Defect, 0)
	for rows.Next() {
		d, scanErr := scanDefect(rows)
		if scanErr != nil {
			return nil, false, fmt.Errorf("scan export defect: %w", scanErr)
		}
		items = append(items, d)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate export defects: %w", err)
	}
	if len(items) > maxRows {
		return items[:maxRows], true, nil
	}
	return items, false, nil
}

func (r *Repository) GetDetailWithOwner(ctx context.Context, defectID string) (Detail, string, error) {
	var out Detail
	var ownerID string
	var tcCode, tcTitle sql.NullString
	var execResID, tcID, tcExecID, createdBy, updatedBy sql.NullString
	var triagedAt, resolvedAt sql.NullTime

	err := r.db.QueryRowContext(ctx, `
SELECT
    d.id::text, d.project_id::text, d.execution_result_id::text, d.test_case_id::text, d.test_case_execution_id::text,
    d.source_type, d.title, d.description, d.defect_type, d.priority,
    d.expected_behavior, d.actual_behavior, d.step_index, d.status, d.triage_note,
    d.ai_recommendation, d.created_by::text, d.updated_by::text, d.triaged_at, d.resolved_at,
    d.created_at, d.updated_at,
    p.created_by::text,
    tc.test_case_code, tc.title
FROM defects d
JOIN projects p ON p.id = d.project_id
LEFT JOIN test_cases tc ON tc.id = d.test_case_id AND tc.project_id = d.project_id
WHERE d.id = $1::uuid`, defectID).Scan(
		&out.ID, &out.ProjectID, &execResID, &tcID, &tcExecID,
		&out.SourceType, &out.Title, &out.Description, &out.DefectType, &out.Priority,
		&out.ExpectedBehavior, &out.ActualBehavior, &out.StepIndex, &out.Status, &out.TriageNote,
		&out.AIRecommendation, &createdBy, &updatedBy, &triagedAt, &resolvedAt,
		&out.CreatedAt, &out.UpdatedAt,
		&ownerID, &tcCode, &tcTitle,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, "", ErrNotFound
		}
		return Detail{}, "", fmt.Errorf("query defect detail: %w", err)
	}
	finalizeDefectNulls(&out.Defect, execResID, tcID, tcExecID, createdBy, updatedBy, triagedAt, resolvedAt)
	if tcCode.Valid {
		out.TestCaseCode = &tcCode.String
	}
	if tcTitle.Valid {
		out.TestCaseTitle = &tcTitle.String
	}

	evItems, err := r.listEvidenceForDefect(ctx, out.ProjectID, out.ID, out.TestCaseExecutionID)
	if err != nil {
		return Detail{}, "", err
	}
	out.Evidence = evItems
	return out, ownerID, nil
}

func (r *Repository) listEvidenceForDefect(ctx context.Context, projectID, defectID string, tcExecID *string) ([]evidence.Item, error) {
	rows, err := r.db.QueryContext(ctx, `
SELECT
    e.id::text, e.project_id::text, e.execution_result_id::text, e.evidence_type,
    e.file_name, e.mime_type, e.size_bytes, e.sha256_digest,
    e.related_finding_type, e.related_finding_id::text, e.created_at
FROM evidence e
WHERE e.project_id = $1::uuid
  AND (
      (e.related_finding_type = 'defect' AND e.related_finding_id = $2::uuid)
      OR (
          $3::uuid IS NOT NULL
          AND EXISTS (
              SELECT 1
              FROM execution_step_results esr
              WHERE esr.project_id = e.project_id
                AND esr.screenshot_evidence_id = e.id
                AND esr.test_case_execution_id = $3::uuid
          )
      )
  )
ORDER BY e.created_at ASC, e.id ASC`,
		projectID, defectID, tcExecID,
	)
	if err != nil {
		return nil, fmt.Errorf("list evidence for defect: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]evidence.Item, 0)
	for rows.Next() {
		var it evidence.Item
		var relType, relID sql.NullString
		if err := rows.Scan(
			&it.ID, &it.ProjectID, &it.ExecutionResultID, &it.EvidenceType,
			&it.FileName, &it.MimeType, &it.SizeBytes, &it.SHA256Digest,
			&relType, &relID, &it.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan defect evidence: %w", err)
		}
		if relType.Valid {
			it.RelatedFindingType = &relType.String
		}
		if relID.Valid {
			it.RelatedFindingID = &relID.String
		}
		it.CreatedAt = it.CreatedAt.UTC()
		items = append(items, it)
	}
	return items, rows.Err()
}

func (r *Repository) LockForUpdateTx(ctx context.Context, tx *sql.Tx, defectID string) (Defect, ProjectOwnerState, error) {
	if tx == nil {
		return Defect{}, ProjectOwnerState{}, ErrNilTx
	}
	var d Defect
	var ps ProjectOwnerState
	var execResID, tcID, tcExecID, createdBy, updatedBy sql.NullString
	var triagedAt, resolvedAt sql.NullTime

	err := tx.QueryRowContext(ctx, `
SELECT
    d.id::text, d.project_id::text, d.execution_result_id::text, d.test_case_id::text, d.test_case_execution_id::text,
    d.source_type, d.title, d.description, d.defect_type, d.priority,
    d.expected_behavior, d.actual_behavior, d.step_index, d.status, d.triage_note,
    d.ai_recommendation, d.created_by::text, d.updated_by::text, d.triaged_at, d.resolved_at,
    d.created_at, d.updated_at,
    p.created_by::text, p.status
FROM defects d
JOIN projects p ON p.id = d.project_id
WHERE d.id = $1::uuid
FOR UPDATE OF d, p`, defectID).Scan(
		&d.ID, &d.ProjectID, &execResID, &tcID, &tcExecID,
		&d.SourceType, &d.Title, &d.Description, &d.DefectType, &d.Priority,
		&d.ExpectedBehavior, &d.ActualBehavior, &d.StepIndex, &d.Status, &d.TriageNote,
		&d.AIRecommendation, &createdBy, &updatedBy, &triagedAt, &resolvedAt,
		&d.CreatedAt, &d.UpdatedAt,
		&ps.OwnerID, &ps.Status,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Defect{}, ProjectOwnerState{}, ErrNotFound
		}
		return Defect{}, ProjectOwnerState{}, fmt.Errorf("lock defect for update: %w", err)
	}
	finalizeDefectNulls(&d, execResID, tcID, tcExecID, createdBy, updatedBy, triagedAt, resolvedAt)
	return d, ps, nil
}

func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, d Defect) (Defect, error) {
	if tx == nil {
		return Defect{}, ErrNilTx
	}
	row := tx.QueryRowContext(ctx, `
UPDATE defects
SET status = $3,
    priority = $4,
    defect_type = $5,
    title = $6,
    description = $7,
    expected_behavior = $8,
    actual_behavior = $9,
    triage_note = $10,
    updated_by = $11::uuid,
    triaged_at = $12,
    resolved_at = $13,
    updated_at = NOW()
WHERE id = $1::uuid AND project_id = $2::uuid
RETURNING `+defectReturningColumns,
		d.ID, d.ProjectID, d.Status, d.Priority, d.DefectType,
		d.Title, d.Description, d.ExpectedBehavior, d.ActualBehavior,
		d.TriageNote, d.UpdatedBy, d.TriagedAt, d.ResolvedAt,
	)
	return scanDefect(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDefect(s rowScanner) (Defect, error) {
	var d Defect
	var execResID, tcID, tcExecID, createdBy, updatedBy sql.NullString
	var triagedAt, resolvedAt sql.NullTime
	err := s.Scan(
		&d.ID, &d.ProjectID, &execResID, &tcID, &tcExecID,
		&d.SourceType, &d.Title, &d.Description, &d.DefectType, &d.Priority,
		&d.ExpectedBehavior, &d.ActualBehavior, &d.StepIndex, &d.Status, &d.TriageNote,
		&d.AIRecommendation, &createdBy, &updatedBy, &triagedAt, &resolvedAt,
		&d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return Defect{}, err
	}
	finalizeDefectNulls(&d, execResID, tcID, tcExecID, createdBy, updatedBy, triagedAt, resolvedAt)
	return d, nil
}

func finalizeDefectNulls(
	d *Defect,
	execResID, tcID, tcExecID, createdBy, updatedBy sql.NullString,
	triagedAt, resolvedAt sql.NullTime,
) {
	if execResID.Valid {
		v := execResID.String
		d.ExecutionResultID = &v
	}
	if tcID.Valid {
		v := tcID.String
		d.TestCaseID = &v
	}
	if tcExecID.Valid {
		v := tcExecID.String
		d.TestCaseExecutionID = &v
	}
	if createdBy.Valid {
		v := createdBy.String
		d.CreatedBy = &v
	}
	if updatedBy.Valid {
		v := updatedBy.String
		d.UpdatedBy = &v
	}
	if triagedAt.Valid {
		t := triagedAt.Time.UTC()
		d.TriagedAt = &t
	}
	if resolvedAt.Valid {
		t := resolvedAt.Time.UTC()
		d.ResolvedAt = &t
	}
	d.CreatedAt = d.CreatedAt.UTC()
	d.UpdatedAt = d.UpdatedAt.UTC()
}
