package testcase

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

const testCaseReturningColumns = `
    id::text,
    project_id::text,
    target_id::text,
    feature_id::text,
    test_plan_id::text,
    observation_id::text,
    test_case_code,
    classification,
    title,
    objective,
    source_type,
    review_status,
    priority,
    preconditions,
    test_data,
    steps,
    expected_result,
    assertions,
    dependencies,
    assignee_1,
    assignee_2,
    notes,
    is_enabled,
    order_index,
    latest_execution_status,
    latest_execution_case_id::text,
    created_by::text,
    created_at,
    updated_at`

const testCaseComputedColumns = `
    tc.id::text,
    tc.project_id::text,
    tc.target_id::text,
    tc.feature_id::text,
    tc.test_plan_id::text,
    tc.observation_id::text,
    tc.test_case_code,
    tc.classification,
    tc.title,
    tc.objective,
    tc.source_type,
    tc.review_status,
    tc.priority,
    tc.preconditions,
    tc.test_data,
    tc.steps,
    tc.expected_result,
    tc.assertions,
    tc.dependencies,
    tc.assignee_1,
    tc.assignee_2,
    tc.notes,
    tc.is_enabled,
    tc.order_index,
    COALESCE(le.status, 'NOT EXECUTED'),
    le.id::text,
    tc.created_by::text,
    tc.created_at,
    tc.updated_at`

const latestExecutionLateralJoin = `
LEFT JOIN LATERAL (
    SELECT tce.id, tce.status
    FROM test_case_executions tce
    WHERE tce.project_id = tc.project_id
      AND tce.test_case_id = tc.id
    ORDER BY COALESCE(tce.finished_at, tce.started_at, tce.created_at) DESC, tce.created_at DESC, tce.id DESC
    LIMIT 1
) le ON TRUE`

// ProjectOwnerState holds parent project ownership and status.
type ProjectOwnerState struct {
	OwnerID string
	Status  string
}

// ObservationContext holds verified observation + exploration metadata inside projectID.
type ObservationContext struct {
	ID            string
	ExplorationID string
	TargetID      string
}

// Repository manages PostgreSQL persistence for test_cases and relational metadata.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed test case Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// GetProjectOwnerState looks up the owner and status of projectID.
func (r *Repository) GetProjectOwnerState(ctx context.Context, projectID string) (ProjectOwnerState, error) {
	var state ProjectOwnerState
	err := r.db.QueryRowContext(ctx, `SELECT created_by::text, status FROM projects WHERE id = $1::uuid`, projectID).
		Scan(&state.OwnerID, &state.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("lookup parent project: %w", err)
	}
	return state, nil
}

// LockProjectTx locks projectID FOR UPDATE inside tx.
func (r *Repository) LockProjectTx(ctx context.Context, tx *sql.Tx, projectID string) (ProjectOwnerState, error) {
	if tx == nil {
		return ProjectOwnerState{}, ErrNilTx
	}
	var state ProjectOwnerState
	err := tx.QueryRowContext(ctx, `SELECT created_by::text, status FROM projects WHERE id = $1::uuid FOR UPDATE`, projectID).
		Scan(&state.OwnerID, &state.Status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectOwnerState{}, ErrNotFound
		}
		return ProjectOwnerState{}, fmt.Errorf("lock parent project: %w", err)
	}
	return state, nil
}

// GetTestCaseOwnerID returns the owning user UUID for testCaseID via test_cases -> projects.
func (r *Repository) GetTestCaseOwnerID(ctx context.Context, testCaseID string) (string, error) {
	const querySQL = `
SELECT p.created_by::text
FROM test_cases tc
JOIN projects p ON p.id = tc.project_id
WHERE tc.id = $1::uuid`

	var ownerID string
	err := r.db.QueryRowContext(ctx, querySQL, testCaseID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup test case owner: %w", err)
	}
	return ownerID, nil
}

// FeatureExistsInProjectTx reports whether featureID exists inside projectID.
func (r *Repository) FeatureExistsInProjectTx(ctx context.Context, tx *sql.Tx, projectID, featureID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM features WHERE id = $1::uuid AND project_id = $2::uuid)`,
		featureID, projectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("verify feature provenance: %w", err)
	}
	return exists, nil
}

// ExplorationTargetInProjectTx looks up an exploration inside projectID and returns (exists, targetID).
func (r *Repository) ExplorationTargetInProjectTx(ctx context.Context, tx *sql.Tx, projectID, explorationID string) (bool, string, error) {
	if tx == nil {
		return false, "", ErrNilTx
	}
	var targetID string
	err := tx.QueryRowContext(ctx, `
SELECT target_id::text
FROM explorations
WHERE id = $1::uuid AND project_id = $2::uuid`, explorationID, projectID).Scan(&targetID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("lookup exploration provenance: %w", err)
	}
	return true, targetID, nil
}

// GetObservationContextTx fetches observation provenance joined with its exploration inside projectID.
func (r *Repository) GetObservationContextTx(ctx context.Context, tx *sql.Tx, projectID, observationID string) (ObservationContext, bool, error) {
	if tx == nil {
		return ObservationContext{}, false, ErrNilTx
	}
	var obs ObservationContext
	err := tx.QueryRowContext(ctx, `
SELECT eo.id::text, eo.exploration_id::text, e.target_id::text
FROM exploration_observations eo
JOIN explorations e ON e.id = eo.exploration_id
WHERE eo.id = $1::uuid
  AND eo.project_id = $2::uuid
  AND e.project_id = $2::uuid`, observationID, projectID).
		Scan(&obs.ID, &obs.ExplorationID, &obs.TargetID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ObservationContext{}, false, nil
		}
		return ObservationContext{}, false, fmt.Errorf("lookup observation provenance: %w", err)
	}
	return obs, true, nil
}

// CreateParams holds fully validated inputs for CreateTx.
type CreateParams struct {
	ID             string
	ProjectID      string
	TargetID       string
	FeatureID      *string
	TestPlanID     *string
	ObservationID  *string
	TestCaseCode   string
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
	IsEnabled      bool
	OrderIndex     int
	CreatedBy      string
}

// CreateTx inserts a new test_cases row starting in review_status = 'ai_suggested'.
func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, p CreateParams) (TestCase, error) {
	if tx == nil {
		return TestCase{}, ErrNilTx
	}

	testDataJSON, err := json.Marshal(p.TestData)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal test_data: %w", err)
	}
	stepsJSON, err := json.Marshal(p.Steps)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal steps: %w", err)
	}
	assertionsJSON, err := json.Marshal(p.Assertions)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal assertions: %w", err)
	}
	depsJSON, err := json.Marshal(p.Dependencies)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal dependencies: %w", err)
	}

	var featArg, planArg, obsArg any
	if p.FeatureID != nil {
		featArg = *p.FeatureID
	}
	if p.TestPlanID != nil {
		planArg = *p.TestPlanID
	}
	if p.ObservationID != nil {
		obsArg = *p.ObservationID
	}

	const insertSQL = `
INSERT INTO test_cases (
    id,
    project_id,
    target_id,
    feature_id,
    test_plan_id,
    observation_id,
    test_case_code,
    classification,
    title,
    objective,
    source_type,
    review_status,
    priority,
    preconditions,
    test_data,
    steps,
    expected_result,
    assertions,
    dependencies,
    assignee_1,
    assignee_2,
    notes,
    is_enabled,
    order_index,
    latest_execution_status,
    created_by
)
VALUES (
    $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, $6::uuid,
    $7, $8, $9, $10, $11, 'ai_suggested', $12, $13,
    $14::jsonb, $15::jsonb, $16, $17::jsonb, $18::jsonb,
    $19, $20, $21, $22, $23, 'NOT EXECUTED', $24::uuid
)
RETURNING` + testCaseReturningColumns

	tc, err := scanTestCase(tx.QueryRowContext(
		ctx, insertSQL,
		p.ID, p.ProjectID, p.TargetID, featArg, planArg, obsArg,
		p.TestCaseCode, p.Classification, p.Title, p.Objective, p.SourceType, p.Priority, p.Preconditions,
		string(testDataJSON), string(stepsJSON), p.ExpectedResult, string(assertionsJSON), string(depsJSON),
		p.Assignee1, p.Assignee2, p.Notes, p.IsEnabled, p.OrderIndex, p.CreatedBy,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return TestCase{}, ErrDuplicateCode
		}
		return TestCase{}, fmt.Errorf("insert test case: %w", err)
	}
	return tc, nil
}

// ListByProject returns paginated test_cases and dynamic summary counters scoped strictly to projectID.
func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	var featArg, planArg, tgtArg any
	if filter.FeatureID != nil {
		featArg = *filter.FeatureID
	}
	if filter.TestPlanID != nil {
		planArg = *filter.TestPlanID
	}
	if filter.TargetID != nil {
		tgtArg = *filter.TargetID
	}
	var searchPat *string
	if filter.Search != nil {
		pat := EscapeLikePattern(*filter.Search)
		searchPat = &pat
	}

	const filterWhere = `
WHERE tc.project_id = $1::uuid
  AND ($2::uuid IS NULL OR tc.feature_id = $2::uuid)
  AND ($3::uuid IS NULL OR tc.test_plan_id = $3::uuid)
  AND ($4::uuid IS NULL OR tc.target_id = $4::uuid)
  AND ($5::text IS NULL OR tc.classification = $5)
  AND ($6::text IS NULL OR tc.source_type = $6)
  AND ($7::text IS NULL OR tc.review_status = $7)
  AND ($8::text IS NULL OR COALESCE(le.status, 'NOT EXECUTED') = $8)
  AND ($9::boolean IS NULL OR tc.is_enabled = $9)
  AND (
      $10::text IS NULL
      OR tc.test_case_code ILIKE $10 ESCAPE '\'
      OR tc.title ILIKE $10 ESCAPE '\'
      OR tc.objective ILIKE $10 ESCAPE '\'
  )`

	const countSQL = `
SELECT
    COUNT(*),
    COUNT(*) FILTER (WHERE tc.classification = 'Positive'),
    COUNT(*) FILTER (WHERE tc.classification = 'Negative'),
    COUNT(*) FILTER (WHERE tc.classification = 'Boundary'),
    COUNT(*) FILTER (WHERE tc.review_status = 'ai_suggested'),
    COUNT(*) FILTER (WHERE tc.review_status = 'approved'),
    COUNT(*) FILTER (WHERE tc.review_status = 'rejected'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'NOT EXECUTED'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'QUEUED'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'RUNNING'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'PASS'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'FAIL'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'BLOCKED'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'SKIPPED'),
    COUNT(*) FILTER (WHERE COALESCE(le.status, 'NOT EXECUTED') = 'ERROR')
FROM test_cases tc
` + latestExecutionLateralJoin + `
` + filterWhere

	var totalItems, clsPos, clsNeg, clsBnd int
	var revSug, revApp, revRej int
	var exNot, exQ, exRun, exPass, exFail, exBlk, exSkip, exErr int

	if err := r.db.QueryRowContext(
		ctx, countSQL,
		projectID, featArg, planArg, tgtArg,
		filter.Classification, filter.SourceType, filter.ReviewStatus,
		filter.LatestExecutionStatus, filter.IsEnabled, searchPat,
	).Scan(
		&totalItems, &clsPos, &clsNeg, &clsBnd,
		&revSug, &revApp, &revRej,
		&exNot, &exQ, &exRun, &exPass, &exFail, &exBlk, &exSkip, &exErr,
	); err != nil {
		return ListResult{}, fmt.Errorf("count test cases: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT` + testCaseComputedColumns + `
FROM test_cases tc
` + latestExecutionLateralJoin + `
` + filterWhere + `
ORDER BY tc.order_index ASC, tc.created_at DESC, tc.id DESC
LIMIT $11 OFFSET $12`

	rows, err := r.db.QueryContext(
		ctx, selectSQL,
		projectID, featArg, planArg, tgtArg,
		filter.Classification, filter.SourceType, filter.ReviewStatus,
		filter.LatestExecutionStatus, filter.IsEnabled, searchPat,
		filter.Limit, offset,
	)
	if err != nil {
		return ListResult{}, fmt.Errorf("list test cases: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]TestCase, 0)
	for rows.Next() {
		tc, scanErr := scanTestCase(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan test case row: %w", scanErr)
		}
		items = append(items, tc)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate test case rows: %w", err)
	}

	return ListResult{
		Items: items,
		Summary: ListSummary{
			ClassificationSummary: map[string]int{
				ClassificationPositive: clsPos,
				ClassificationNegative: clsNeg,
				ClassificationBoundary: clsBnd,
			},
			ReviewSummary: map[string]int{
				ReviewAISuggested: revSug,
				ReviewApproved:    revApp,
				ReviewRejected:    revRej,
			},
			ExecutionSummary: map[string]int{
				"NOT EXECUTED": exNot,
				"QUEUED":       exQ,
				"RUNNING":      exRun,
				"PASS":         exPass,
				"FAIL":         exFail,
				"BLOCKED":      exBlk,
				"SKIPPED":      exSkip,
				"ERROR":        exErr,
			},
		},
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: totalItems,
			TotalPages: totalPages,
		},
	}, nil
}

// ListForExport returns test cases with dynamically computed latest execution statuses scoped to projectID,
// ordered deterministically and capped at maxRows (returns truncated=true when additional rows exist).
func (r *Repository) ListForExport(ctx context.Context, projectID string, filter ListFilter, maxRows int) ([]TestCase, bool, error) {
	var featArg, planArg, tgtArg any
	if filter.FeatureID != nil {
		featArg = *filter.FeatureID
	}
	if filter.TestPlanID != nil {
		planArg = *filter.TestPlanID
	}
	if filter.TargetID != nil {
		tgtArg = *filter.TargetID
	}
	var searchPat *string
	if filter.Search != nil {
		pat := EscapeLikePattern(*filter.Search)
		searchPat = &pat
	}

	const selectSQL = `
SELECT` + testCaseComputedColumns + `
FROM test_cases tc
` + latestExecutionLateralJoin + `
WHERE tc.project_id = $1::uuid
  AND ($2::uuid IS NULL OR tc.feature_id = $2::uuid)
  AND ($3::uuid IS NULL OR tc.test_plan_id = $3::uuid)
  AND ($4::uuid IS NULL OR tc.target_id = $4::uuid)
  AND ($5::text IS NULL OR tc.classification = $5)
  AND ($6::text IS NULL OR tc.source_type = $6)
  AND ($7::text IS NULL OR tc.review_status = $7)
  AND ($8::text IS NULL OR COALESCE(le.status, 'NOT EXECUTED') = $8)
  AND ($9::boolean IS NULL OR tc.is_enabled = $9)
  AND (
      $10::text IS NULL
      OR tc.test_case_code ILIKE $10 ESCAPE '\'
      OR tc.title ILIKE $10 ESCAPE '\'
      OR tc.objective ILIKE $10 ESCAPE '\'
  )
ORDER BY tc.order_index ASC, tc.created_at DESC, tc.id DESC
LIMIT $11`

	rows, err := r.db.QueryContext(
		ctx, selectSQL,
		projectID, featArg, planArg, tgtArg,
		filter.Classification, filter.SourceType, filter.ReviewStatus,
		filter.LatestExecutionStatus, filter.IsEnabled, searchPat,
		maxRows+1,
	)
	if err != nil {
		return nil, false, fmt.Errorf("list test cases for export: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]TestCase, 0)
	for rows.Next() {
		tc, scanErr := scanTestCase(rows)
		if scanErr != nil {
			return nil, false, fmt.Errorf("scan export test case row: %w", scanErr)
		}
		items = append(items, tc)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate export test case rows: %w", err)
	}
	if len(items) > maxRows {
		return items[:maxRows], true, nil
	}
	return items, false, nil
}

// GetDetailWithOwner returns TestCase Detail (relations, provenance, latest review, execution history)
// alongside the parent project owner ID.
func (r *Repository) GetDetailWithOwner(ctx context.Context, testCaseID string) (Detail, string, error) {
	const detailSQL = `
SELECT
    tc.id::text,
    tc.project_id::text,
    tc.target_id::text,
    tc.feature_id::text,
    tc.test_plan_id::text,
    tc.observation_id::text,
    tc.test_case_code,
    tc.classification,
    tc.title,
    tc.objective,
    tc.source_type,
    tc.review_status,
    tc.priority,
    tc.preconditions,
    tc.test_data,
    tc.steps,
    tc.expected_result,
    tc.assertions,
    tc.dependencies,
    tc.assignee_1,
    tc.assignee_2,
    tc.notes,
    tc.is_enabled,
    tc.order_index,
    COALESCE(le.status, 'NOT EXECUTED'),
    le.id::text,
    tc.created_by::text,
    tc.created_at,
    tc.updated_at,
    p.created_by::text,
    f.name,
    tp.title,
    eo.id::text,
    eo.exploration_id::text,
    e.target_id::text,
    eo.observation_type,
    eo.observed_url,
    eo.page_title,
    eo.observed_at
FROM test_cases tc
JOIN projects p ON p.id = tc.project_id
LEFT JOIN features f ON f.id = tc.feature_id AND f.project_id = tc.project_id
LEFT JOIN test_plans tp ON tp.id = tc.test_plan_id AND tp.project_id = tc.project_id
LEFT JOIN exploration_observations eo ON eo.id = tc.observation_id AND eo.project_id = tc.project_id
LEFT JOIN explorations e ON e.id = eo.exploration_id AND e.project_id = tc.project_id
` + latestExecutionLateralJoin + `
WHERE tc.id = $1::uuid`

	var tc TestCase
	var featID, planID, obsID, latestCaseID sql.NullString
	var testDataRaw, stepsRaw, assertionsRaw, depsRaw []byte
	var ownerID string
	var featName, planTitle sql.NullString
	var obsRowID, obsExpID, obsTgtID, obsType, obsURL, obsTitle sql.NullString
	var obsAt sql.NullTime

	err := r.db.QueryRowContext(ctx, detailSQL, testCaseID).Scan(
		&tc.ID,
		&tc.ProjectID,
		&tc.TargetID,
		&featID,
		&planID,
		&obsID,
		&tc.TestCaseCode,
		&tc.Classification,
		&tc.Title,
		&tc.Objective,
		&tc.SourceType,
		&tc.ReviewStatus,
		&tc.Priority,
		&tc.Preconditions,
		&testDataRaw,
		&stepsRaw,
		&tc.ExpectedResult,
		&assertionsRaw,
		&depsRaw,
		&tc.Assignee1,
		&tc.Assignee2,
		&tc.Notes,
		&tc.IsEnabled,
		&tc.OrderIndex,
		&tc.LatestExecutionStatus,
		&latestCaseID,
		&tc.CreatedBy,
		&tc.CreatedAt,
		&tc.UpdatedAt,
		&ownerID,
		&featName,
		&planTitle,
		&obsRowID,
		&obsExpID,
		&obsTgtID,
		&obsType,
		&obsURL,
		&obsTitle,
		&obsAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, "", ErrNotFound
		}
		return Detail{}, "", fmt.Errorf("query test case detail: %w", err)
	}
	if err := finalizeScannedTestCase(&tc, featID, planID, obsID, latestCaseID, testDataRaw, stepsRaw, assertionsRaw, depsRaw); err != nil {
		return Detail{}, "", err
	}

	detail := Detail{
		TestCase:   tc,
		Executions: make([]ExecutionSummary, 0),
	}
	if featName.Valid {
		s := featName.String
		detail.FeatureName = &s
	}
	if planTitle.Valid {
		s := planTitle.String
		detail.TestPlanTitle = &s
	}
	if obsRowID.Valid && obsExpID.Valid && obsTgtID.Valid && obsAt.Valid {
		detail.Observation = &ObservationSummary{
			ID:              obsRowID.String,
			ExplorationID:   obsExpID.String,
			TargetID:        obsTgtID.String,
			ObservationType: obsType.String,
			ObservedURL:     obsURL.String,
			PageTitle:       obsTitle.String,
			ObservedAt:      obsAt.Time.UTC(),
		}
	}

	// Load latest immutable review record from audit_logs if available.
	var rev ReviewSummary
	var reviewedBy sql.NullString
	err = r.db.QueryRowContext(ctx, `
SELECT
    actor_id::text,
    created_at,
    COALESCE(metadata->>'decision', ''),
    COALESCE(metadata->>'review_note', '')
FROM audit_logs
WHERE project_id = $1::uuid
  AND entity_type = 'test_cases'
  AND entity_id = $2
  AND event_type = 'test_case.reviewed'
ORDER BY id DESC
LIMIT 1`, tc.ProjectID, tc.ID).Scan(&reviewedBy, &rev.ReviewedAt, &rev.Decision, &rev.ReviewNote)
	if err == nil && reviewedBy.Valid {
		rev.ReviewedBy = reviewedBy.String
		rev.ReviewedAt = rev.ReviewedAt.UTC()
		detail.LatestReview = &rev
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Detail{}, "", fmt.Errorf("query test case review audit: %w", err)
	}

	if err := r.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM test_case_executions WHERE project_id = $1::uuid AND test_case_id = $2::uuid`,
		tc.ProjectID, tc.ID).Scan(&detail.ExecutionsCount); err != nil {
		return Detail{}, "", fmt.Errorf("count test case executions: %w", err)
	}

	execRows, err := r.db.QueryContext(ctx, `
SELECT
    id::text,
    execution_job_id::text,
    status,
    actual_result,
    duration_ms,
    triggered_by::text,
    started_at,
    finished_at,
    created_at
FROM test_case_executions
WHERE project_id = $1::uuid
  AND test_case_id = $2::uuid
ORDER BY created_at DESC, id DESC
LIMIT 25`, tc.ProjectID, tc.ID)
	if err != nil {
		return Detail{}, "", fmt.Errorf("query test case executions: %w", err)
	}
	defer func() {
		_ = execRows.Close()
	}()

	for execRows.Next() {
		var ex ExecutionSummary
		var startedAt, finishedAt sql.NullTime
		if scanErr := execRows.Scan(
			&ex.ID,
			&ex.ExecutionJobID,
			&ex.Status,
			&ex.ActualResult,
			&ex.DurationMS,
			&ex.TriggeredBy,
			&startedAt,
			&finishedAt,
			&ex.CreatedAt,
		); scanErr != nil {
			return Detail{}, "", fmt.Errorf("scan test case execution summary: %w", scanErr)
		}
		if startedAt.Valid {
			t := startedAt.Time.UTC()
			ex.StartedAt = &t
		}
		if finishedAt.Valid {
			t := finishedAt.Time.UTC()
			ex.FinishedAt = &t
		}
		ex.CreatedAt = ex.CreatedAt.UTC()
		detail.Executions = append(detail.Executions, ex)
	}
	if err := execRows.Err(); err != nil {
		return Detail{}, "", fmt.Errorf("iterate test case executions: %w", err)
	}

	return detail, ownerID, nil
}

// LockForUpdateTx locks test_cases and parent projects FOR UPDATE inside tx.
func (r *Repository) LockForUpdateTx(ctx context.Context, tx *sql.Tx, testCaseID string) (TestCase, ProjectOwnerState, error) {
	if tx == nil {
		return TestCase{}, ProjectOwnerState{}, ErrNilTx
	}

	const querySQL = `
SELECT
    tc.id::text,
    tc.project_id::text,
    tc.target_id::text,
    tc.feature_id::text,
    tc.test_plan_id::text,
    tc.observation_id::text,
    tc.test_case_code,
    tc.classification,
    tc.title,
    tc.objective,
    tc.source_type,
    tc.review_status,
    tc.priority,
    tc.preconditions,
    tc.test_data,
    tc.steps,
    tc.expected_result,
    tc.assertions,
    tc.dependencies,
    tc.assignee_1,
    tc.assignee_2,
    tc.notes,
    tc.is_enabled,
    tc.order_index,
    tc.latest_execution_status,
    tc.latest_execution_case_id::text,
    tc.created_by::text,
    tc.created_at,
    tc.updated_at,
    p.created_by::text,
    p.status
FROM test_cases tc
JOIN projects p ON p.id = tc.project_id
WHERE tc.id = $1::uuid
FOR UPDATE OF tc, p`

	var tc TestCase
	var featID, planID, obsID, latestCaseID sql.NullString
	var testDataRaw, stepsRaw, assertionsRaw, depsRaw []byte
	var state ProjectOwnerState

	err := tx.QueryRowContext(ctx, querySQL, testCaseID).Scan(
		&tc.ID,
		&tc.ProjectID,
		&tc.TargetID,
		&featID,
		&planID,
		&obsID,
		&tc.TestCaseCode,
		&tc.Classification,
		&tc.Title,
		&tc.Objective,
		&tc.SourceType,
		&tc.ReviewStatus,
		&tc.Priority,
		&tc.Preconditions,
		&testDataRaw,
		&stepsRaw,
		&tc.ExpectedResult,
		&assertionsRaw,
		&depsRaw,
		&tc.Assignee1,
		&tc.Assignee2,
		&tc.Notes,
		&tc.IsEnabled,
		&tc.OrderIndex,
		&tc.LatestExecutionStatus,
		&latestCaseID,
		&tc.CreatedBy,
		&tc.CreatedAt,
		&tc.UpdatedAt,
		&state.OwnerID,
		&state.Status,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TestCase{}, ProjectOwnerState{}, ErrNotFound
		}
		return TestCase{}, ProjectOwnerState{}, fmt.Errorf("lock test case: %w", err)
	}
	if err := finalizeScannedTestCase(&tc, featID, planID, obsID, latestCaseID, testDataRaw, stepsRaw, assertionsRaw, depsRaw); err != nil {
		return TestCase{}, ProjectOwnerState{}, err
	}
	return tc, state, nil
}

// CountExecutionsTx counts immutable test_case_executions rows for testCaseID inside projectID.
func (r *Repository) CountExecutionsTx(ctx context.Context, tx *sql.Tx, projectID, testCaseID string) (int, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	var count int
	err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM test_case_executions WHERE project_id = $1::uuid AND test_case_id = $2::uuid`,
		projectID, testCaseID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count test case executions: %w", err)
	}
	return count, nil
}

// HasInFlightExecutionTx reports whether testCaseID has a QUEUED or RUNNING test_case_executions row.
func (r *Repository) HasInFlightExecutionTx(ctx context.Context, tx *sql.Tx, projectID, testCaseID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM test_case_executions
    WHERE project_id = $1::uuid
      AND test_case_id = $2::uuid
      AND status IN ('QUEUED', 'RUNNING')
)`, projectID, testCaseID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check in-flight test case execution: %w", err)
	}
	return exists, nil
}

// UpdateTx updates mutable columns on test_cases inside tx without altering execution history.
func (r *Repository) UpdateTx(ctx context.Context, tx *sql.Tx, tc TestCase) (TestCase, error) {
	if tx == nil {
		return TestCase{}, ErrNilTx
	}

	testDataJSON, err := json.Marshal(tc.TestData)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal test_data: %w", err)
	}
	stepsJSON, err := json.Marshal(tc.Steps)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal steps: %w", err)
	}
	assertionsJSON, err := json.Marshal(tc.Assertions)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal assertions: %w", err)
	}
	depsJSON, err := json.Marshal(tc.Dependencies)
	if err != nil {
		return TestCase{}, fmt.Errorf("marshal dependencies: %w", err)
	}

	var featArg, planArg any
	if tc.FeatureID != nil {
		featArg = *tc.FeatureID
	}
	if tc.TestPlanID != nil {
		planArg = *tc.TestPlanID
	}

	const updateSQL = `
UPDATE test_cases
SET feature_id = $3::uuid,
    test_plan_id = $4::uuid,
    test_case_code = $5,
    classification = $6,
    title = $7,
    objective = $8,
    review_status = $9,
    priority = $10,
    preconditions = $11,
    test_data = $12::jsonb,
    steps = $13::jsonb,
    expected_result = $14,
    assertions = $15::jsonb,
    dependencies = $16::jsonb,
    assignee_1 = $17,
    assignee_2 = $18,
    notes = $19,
    is_enabled = $20,
    order_index = $21,
    updated_at = NOW()
WHERE id = $1::uuid
  AND project_id = $2::uuid
RETURNING` + testCaseReturningColumns

	updated, err := scanTestCase(tx.QueryRowContext(
		ctx, updateSQL,
		tc.ID, tc.ProjectID, featArg, planArg,
		tc.TestCaseCode, tc.Classification, tc.Title, tc.Objective, tc.ReviewStatus, tc.Priority, tc.Preconditions,
		string(testDataJSON), string(stepsJSON), tc.ExpectedResult, string(assertionsJSON), string(depsJSON),
		tc.Assignee1, tc.Assignee2, tc.Notes, tc.IsEnabled, tc.OrderIndex,
	))
	if err != nil {
		if isUniqueViolation(err) {
			return TestCase{}, ErrDuplicateCode
		}
		if errors.Is(err, sql.ErrNoRows) {
			return TestCase{}, ErrNotFound
		}
		return TestCase{}, fmt.Errorf("update test case: %w", err)
	}
	return updated, nil
}

// UpdateReviewStatusTx sets review_status on testCaseID inside tx.
func (r *Repository) UpdateReviewStatusTx(ctx context.Context, tx *sql.Tx, projectID, testCaseID, reviewStatus string) (TestCase, error) {
	if tx == nil {
		return TestCase{}, ErrNilTx
	}

	const updateSQL = `
UPDATE test_cases
SET review_status = $3,
    updated_at = NOW()
WHERE id = $1::uuid
  AND project_id = $2::uuid
RETURNING` + testCaseReturningColumns

	updated, err := scanTestCase(tx.QueryRowContext(ctx, updateSQL, testCaseID, projectID, reviewStatus))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TestCase{}, ErrNotFound
		}
		return TestCase{}, fmt.Errorf("update test case review_status: %w", err)
	}
	return updated, nil
}

// SetEnabledTx sets is_enabled on testCaseID inside tx.
func (r *Repository) SetEnabledTx(ctx context.Context, tx *sql.Tx, projectID, testCaseID string, enabled bool) (TestCase, error) {
	if tx == nil {
		return TestCase{}, ErrNilTx
	}

	const updateSQL = `
UPDATE test_cases
SET is_enabled = $3,
    updated_at = NOW()
WHERE id = $1::uuid
  AND project_id = $2::uuid
RETURNING` + testCaseReturningColumns

	updated, err := scanTestCase(tx.QueryRowContext(ctx, updateSQL, testCaseID, projectID, enabled))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TestCase{}, ErrNotFound
		}
		return TestCase{}, fmt.Errorf("set test case is_enabled: %w", err)
	}
	return updated, nil
}

// DeleteTx permanently deletes an execution-free test case inside tx.
func (r *Repository) DeleteTx(ctx context.Context, tx *sql.Tx, projectID, testCaseID string) error {
	if tx == nil {
		return ErrNilTx
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM test_cases WHERE id = $1::uuid AND project_id = $2::uuid`, testCaseID, projectID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return ErrTestCaseHasExecutions
		}
		return fmt.Errorf("delete test case: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete test case rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTestCase(s rowScanner) (TestCase, error) {
	var tc TestCase
	var featID, planID, obsID, latestCaseID sql.NullString
	var testDataRaw, stepsRaw, assertionsRaw, depsRaw []byte

	err := s.Scan(
		&tc.ID,
		&tc.ProjectID,
		&tc.TargetID,
		&featID,
		&planID,
		&obsID,
		&tc.TestCaseCode,
		&tc.Classification,
		&tc.Title,
		&tc.Objective,
		&tc.SourceType,
		&tc.ReviewStatus,
		&tc.Priority,
		&tc.Preconditions,
		&testDataRaw,
		&stepsRaw,
		&tc.ExpectedResult,
		&assertionsRaw,
		&depsRaw,
		&tc.Assignee1,
		&tc.Assignee2,
		&tc.Notes,
		&tc.IsEnabled,
		&tc.OrderIndex,
		&tc.LatestExecutionStatus,
		&latestCaseID,
		&tc.CreatedBy,
		&tc.CreatedAt,
		&tc.UpdatedAt,
	)
	if err != nil {
		return TestCase{}, err
	}
	if err := finalizeScannedTestCase(&tc, featID, planID, obsID, latestCaseID, testDataRaw, stepsRaw, assertionsRaw, depsRaw); err != nil {
		return TestCase{}, err
	}
	return tc, nil
}

func finalizeScannedTestCase(
	tc *TestCase,
	featID, planID, obsID, latestCaseID sql.NullString,
	testDataRaw, stepsRaw, assertionsRaw, depsRaw []byte,
) error {
	if featID.Valid {
		s := featID.String
		tc.FeatureID = &s
	}
	if planID.Valid {
		s := planID.String
		tc.TestPlanID = &s
	}
	if obsID.Valid {
		s := obsID.String
		tc.ObservationID = &s
	}
	if latestCaseID.Valid {
		s := latestCaseID.String
		tc.LatestExecutionCaseID = &s
	}

	tc.TestData = map[string]any{}
	if len(testDataRaw) > 0 {
		if err := json.Unmarshal(testDataRaw, &tc.TestData); err != nil {
			return fmt.Errorf("unmarshal test_data: %w", err)
		}
	}
	tc.Steps = []any{}
	if len(stepsRaw) > 0 {
		if err := json.Unmarshal(stepsRaw, &tc.Steps); err != nil {
			return fmt.Errorf("unmarshal steps: %w", err)
		}
	}
	tc.Assertions = []any{}
	if len(assertionsRaw) > 0 {
		if err := json.Unmarshal(assertionsRaw, &tc.Assertions); err != nil {
			return fmt.Errorf("unmarshal assertions: %w", err)
		}
	}
	tc.Dependencies = []string{}
	if len(depsRaw) > 0 {
		if err := json.Unmarshal(depsRaw, &tc.Dependencies); err != nil {
			return fmt.Errorf("unmarshal dependencies: %w", err)
		}
	}
	tc.CreatedAt = tc.CreatedAt.UTC()
	tc.UpdatedAt = tc.UpdatedAt.UTC()
	return nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
