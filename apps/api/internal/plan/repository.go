package plan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

const planReturningColumns = `
    id::text,
    project_id::text,
    target_id::text,
    ai_session_id::text,
    title,
    module,
    scan_mode,
    tools,
    parameters,
    plan_hash,
    version,
    status,
    created_by::text,
    created_at,
    updated_at`

// ProjectOwnerState holds parent project ownership and lifecycle status.
type ProjectOwnerState struct {
	OwnerID string
	Status  string
}

// Repository manages PostgreSQL persistence for test_plans and related governance queries.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed plan Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// GetProjectOwnerState looks up the owner and lifecycle status of projectID.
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

// LockProjectTx acquires a FOR UPDATE lock on projectID inside tx.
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

// GetPlanOwnerID returns the owning user UUID for planID via test_plans -> projects.
func (r *Repository) GetPlanOwnerID(ctx context.Context, planID string) (string, error) {
	const querySQL = `
SELECT p.created_by::text
FROM test_plans tp
JOIN projects p ON p.id = tp.project_id
WHERE tp.id = $1::uuid`

	var ownerID string
	err := r.db.QueryRowContext(ctx, querySQL, planID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup test plan owner: %w", err)
	}
	return ownerID, nil
}

// AISessionUsableTx checks whether sessionID belongs to userID and is scoped to projectID (or project-unscoped).
func (r *Repository) AISessionUsableTx(ctx context.Context, tx *sql.Tx, userID, projectID, sessionID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var ok bool
	err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM ai_sessions
    WHERE id = $1::uuid
      AND user_id = $2::uuid
      AND (project_id IS NULL OR project_id = $3::uuid)
)`, sessionID, userID, projectID).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("verify ai_session: %w", err)
	}
	return ok, nil
}

// LockAndValidateTestCasesTx locks test_cases in projectID and validates target_id match,
// review_status == 'approved', and is_enabled == true.
func (r *Repository) LockAndValidateTestCasesTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	targetID string,
	testCaseIDs []string,
) ([]planhash.TestCaseSnapshot, error) {
	if tx == nil {
		return nil, ErrNilTx
	}
	if len(testCaseIDs) == 0 {
		return []planhash.TestCaseSnapshot{}, nil
	}

	idsJSON, err := json.Marshal(testCaseIDs)
	if err != nil {
		return nil, fmt.Errorf("marshal test_case_ids: %w", err)
	}

	const querySQL = `
SELECT
    id::text,
    target_id::text,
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
    is_enabled,
    order_index
FROM test_cases
WHERE project_id = $1::uuid
  AND id IN (SELECT value::uuid FROM jsonb_array_elements_text($2::jsonb) AS value)
ORDER BY order_index ASC, id ASC
FOR UPDATE`

	rows, err := tx.QueryContext(ctx, querySQL, projectID, string(idsJSON))
	if err != nil {
		return nil, fmt.Errorf("lock test cases: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	found := make(map[string]planhash.TestCaseSnapshot, len(testCaseIDs))
	ordered := make([]planhash.TestCaseSnapshot, 0, len(testCaseIDs))
	for rows.Next() {
		tc, scanErr := scanTestCaseSnapshot(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		found[tc.ID] = tc
		ordered = append(ordered, tc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate locked test cases: %w", err)
	}

	for _, id := range testCaseIDs {
		tc, ok := found[id]
		if !ok {
			return nil, &PolicyRejection{
				ReasonCode: "TEST_CASE_NOT_IN_PROJECT",
				Message:    fmt.Sprintf("Test case %s was not found in this project", id),
			}
		}
		if tc.TargetID != targetID {
			return nil, &PolicyRejection{
				ReasonCode: "TEST_CASE_TARGET_MISMATCH",
				Message:    fmt.Sprintf("Test case %s belongs to a different target", id),
			}
		}
		if tc.ReviewStatus != "approved" {
			return nil, &PolicyRejection{
				ReasonCode: "TEST_CASE_NOT_APPROVED",
				Message:    fmt.Sprintf("Test case %s must have review_status='approved' before attaching to a plan", id),
			}
		}
		if !tc.IsEnabled {
			return nil, &PolicyRejection{
				ReasonCode: "TEST_CASE_DISABLED",
				Message:    fmt.Sprintf("Test case %s is disabled and cannot be scheduled in a plan", id),
			}
		}
	}

	return ordered, nil
}

// ValidateAuthorizedTargetAccountsTx verifies every accountID in authorizedAccountIDs belongs to
// (projectID, targetID) and is not revoked inside an active transaction.
func (r *Repository) ValidateAuthorizedTargetAccountsTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID, targetID string,
	authorizedAccountIDs []string,
) error {
	if len(authorizedAccountIDs) == 0 {
		return nil
	}
	idsJSON, err := json.Marshal(authorizedAccountIDs)
	if err != nil {
		return fmt.Errorf("marshal authorized_account_ids: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `
SELECT id::text, registration_status
FROM target_accounts
WHERE project_id = $1::uuid
  AND target_id = $2::uuid
  AND id IN (SELECT value::uuid FROM jsonb_array_elements_text($3::jsonb) AS value)`,
		projectID, targetID, string(idsJSON),
	)
	if err != nil {
		return fmt.Errorf("query authorized target accounts: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	statuses := make(map[string]string, len(authorizedAccountIDs))
	for rows.Next() {
		var id, regStatus string
		if scanErr := rows.Scan(&id, &regStatus); scanErr != nil {
			return fmt.Errorf("scan authorized target account: %w", scanErr)
		}
		statuses[id] = regStatus
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate authorized target accounts: %w", err)
	}

	for _, id := range authorizedAccountIDs {
		regStatus, exists := statuses[id]
		if !exists {
			return fmt.Errorf("%w: target account %s not found on target", planhash.ErrEnvelopeExpansionRequiresApproval, id)
		}
		if regStatus == "revoked" {
			return fmt.Errorf("%w: target account %s is revoked", planhash.ErrEnvelopeExpansionRequiresApproval, id)
		}
	}
	return nil
}

// GetTestCasesByPlan reads all test_cases currently linked to planID inside projectID.
func (r *Repository) GetTestCasesByPlan(ctx context.Context, projectID, planID string) ([]planhash.TestCaseSnapshot, error) {
	return queryTestCasesByPlan(ctx, r.db, projectID, planID)
}

// GetTestCasesByPlanTx reads all test_cases currently linked to planID inside tx.
func (r *Repository) GetTestCasesByPlanTx(ctx context.Context, tx *sql.Tx, projectID, planID string) ([]planhash.TestCaseSnapshot, error) {
	if tx == nil {
		return nil, ErrNilTx
	}
	return queryTestCasesByPlan(ctx, tx, projectID, planID)
}

type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryTestCasesByPlan(ctx context.Context, q rowsQuerier, projectID, planID string) ([]planhash.TestCaseSnapshot, error) {
	const querySQL = `
SELECT
    id::text,
    target_id::text,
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
    is_enabled,
    order_index
FROM test_cases
WHERE project_id = $1::uuid
  AND test_plan_id = $2::uuid
ORDER BY order_index ASC, id ASC`

	rows, err := q.QueryContext(ctx, querySQL, projectID, planID)
	if err != nil {
		return nil, fmt.Errorf("query plan test cases: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	out := make([]planhash.TestCaseSnapshot, 0)
	for rows.Next() {
		tc, scanErr := scanTestCaseSnapshot(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, tc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate plan test cases: %w", err)
	}
	return out, nil
}

// BindTestCasesToPlanTx binds testCaseIDs to planID inside projectID (optionally replacing previous links).
func (r *Repository) BindTestCasesToPlanTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	planID string,
	testCaseIDs []string,
	replaceExisting bool,
) error {
	if tx == nil {
		return ErrNilTx
	}
	if replaceExisting {
		if _, err := tx.ExecContext(ctx, `
UPDATE test_cases
SET test_plan_id = NULL,
    updated_at = NOW()
WHERE project_id = $1::uuid
  AND test_plan_id = $2::uuid`, projectID, planID); err != nil {
			return fmt.Errorf("detach existing plan test cases: %w", err)
		}
	}
	if len(testCaseIDs) == 0 {
		return nil
	}
	idsJSON, err := json.Marshal(testCaseIDs)
	if err != nil {
		return fmt.Errorf("marshal bind test_case_ids: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE test_cases
SET test_plan_id = $2::uuid,
    updated_at = NOW()
WHERE project_id = $1::uuid
  AND id IN (SELECT value::uuid FROM jsonb_array_elements_text($3::jsonb) AS value)`, projectID, planID, string(idsJSON)); err != nil {
		return fmt.Errorf("bind test cases to plan: %w", err)
	}
	return nil
}

// CreateParams holds fully validated inputs for inserting a test_plans row.
type CreateParams struct {
	ID          string
	ProjectID   string
	TargetID    string
	AISessionID *string
	Title       string
	Module      string
	ScanMode    string
	Tools       []string
	Parameters  map[string]any
	PlanHash    string
	Status      string
	CreatedBy   string
}

// CreateTx inserts a new test_plans row inside tx.
func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, p CreateParams) (Plan, error) {
	if tx == nil {
		return Plan{}, ErrNilTx
	}

	toolsJSON, err := json.Marshal(p.Tools)
	if err != nil {
		return Plan{}, fmt.Errorf("marshal plan tools: %w", err)
	}
	paramsJSON, err := json.Marshal(p.Parameters)
	if err != nil {
		return Plan{}, fmt.Errorf("marshal plan parameters: %w", err)
	}

	var sessionArg any
	if p.AISessionID != nil {
		sessionArg = *p.AISessionID
	}

	const insertSQL = `
INSERT INTO test_plans (
    id,
    project_id,
    target_id,
    ai_session_id,
    title,
    module,
    scan_mode,
    tools,
    parameters,
    plan_hash,
    version,
    status,
    created_by
)
VALUES (
    $1::uuid,
    $2::uuid,
    $3::uuid,
    $4::uuid,
    $5,
    $6,
    $7,
    $8::jsonb,
    $9::jsonb,
    $10,
    1,
    $11,
    $12::uuid
)
RETURNING` + planReturningColumns

	pl, err := scanPlan(tx.QueryRowContext(
		ctx, insertSQL,
		p.ID, p.ProjectID, p.TargetID, sessionArg, p.Title, p.Module, p.ScanMode,
		string(toolsJSON), string(paramsJSON), p.PlanHash, p.Status, p.CreatedBy,
	))
	if err != nil {
		return Plan{}, fmt.Errorf("insert test plan: %w", err)
	}
	return pl, nil
}

// ListByProject returns paginated test_plans strictly belonging to projectID.
func (r *Repository) ListByProject(ctx context.Context, projectID string, filter ListFilter) (ListResult, error) {
	var targetArg any
	if filter.TargetID != nil {
		targetArg = *filter.TargetID
	}

	const countSQL = `
SELECT COUNT(*)
FROM test_plans
WHERE project_id = $1::uuid
  AND ($2::text IS NULL OR module = $2)
  AND ($3::text IS NULL OR status = $3)
  AND ($4::uuid IS NULL OR target_id = $4::uuid)`

	var totalItems int
	if err := r.db.QueryRowContext(ctx, countSQL, projectID, filter.Module, filter.Status, targetArg).Scan(&totalItems); err != nil {
		return ListResult{}, fmt.Errorf("count test plans: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT` + planReturningColumns + `
FROM test_plans
WHERE project_id = $1::uuid
  AND ($2::text IS NULL OR module = $2)
  AND ($3::text IS NULL OR status = $3)
  AND ($4::uuid IS NULL OR target_id = $4::uuid)
ORDER BY created_at DESC, id DESC
LIMIT $5 OFFSET $6`

	rows, err := r.db.QueryContext(ctx, selectSQL, projectID, filter.Module, filter.Status, targetArg, filter.Limit, offset)
	if err != nil {
		return ListResult{}, fmt.Errorf("list test plans: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Plan, 0)
	for rows.Next() {
		pl, scanErr := scanPlan(rows)
		if scanErr != nil {
			return ListResult{}, fmt.Errorf("scan test plan row: %w", scanErr)
		}
		items = append(items, pl)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate test plan rows: %w", err)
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

// GetByID returns a single Plan along with its parent project owner ID.
func (r *Repository) GetByID(ctx context.Context, planID string) (Plan, string, error) {
	const querySQL = `
SELECT
    tp.id::text,
    tp.project_id::text,
    tp.target_id::text,
    tp.ai_session_id::text,
    tp.title,
    tp.module,
    tp.scan_mode,
    tp.tools,
    tp.parameters,
    tp.plan_hash,
    tp.version,
    tp.status,
    tp.created_by::text,
    tp.created_at,
    tp.updated_at,
    p.created_by::text
FROM test_plans tp
JOIN projects p ON p.id = tp.project_id
WHERE tp.id = $1::uuid`

	pl, ownerID, err := scanPlanWithOwner(r.db.QueryRowContext(ctx, querySQL, planID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Plan{}, "", ErrNotFound
		}
		return Plan{}, "", fmt.Errorf("query test plan: %w", err)
	}
	return pl, ownerID, nil
}

// LockForUpdateTx acquires a FOR UPDATE lock on tp and its parent project inside tx.
func (r *Repository) LockForUpdateTx(ctx context.Context, tx *sql.Tx, planID string) (Plan, ProjectOwnerState, error) {
	if tx == nil {
		return Plan{}, ProjectOwnerState{}, ErrNilTx
	}

	const querySQL = `
SELECT
    tp.id::text,
    tp.project_id::text,
    tp.target_id::text,
    tp.ai_session_id::text,
    tp.title,
    tp.module,
    tp.scan_mode,
    tp.tools,
    tp.parameters,
    tp.plan_hash,
    tp.version,
    tp.status,
    tp.created_by::text,
    tp.created_at,
    tp.updated_at,
    p.created_by::text,
    p.status
FROM test_plans tp
JOIN projects p ON p.id = tp.project_id
WHERE tp.id = $1::uuid
FOR UPDATE OF tp, p`

	var pl Plan
	var sessionID sql.NullString
	var toolsRaw, paramsRaw []byte
	var state ProjectOwnerState

	err := tx.QueryRowContext(ctx, querySQL, planID).Scan(
		&pl.ID,
		&pl.ProjectID,
		&pl.TargetID,
		&sessionID,
		&pl.Title,
		&pl.Module,
		&pl.ScanMode,
		&toolsRaw,
		&paramsRaw,
		&pl.PlanHash,
		&pl.Version,
		&pl.Status,
		&pl.CreatedBy,
		&pl.CreatedAt,
		&pl.UpdatedAt,
		&state.OwnerID,
		&state.Status,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Plan{}, ProjectOwnerState{}, ErrNotFound
		}
		return Plan{}, ProjectOwnerState{}, fmt.Errorf("lock test plan: %w", err)
	}
	if err := finalizeScannedPlan(&pl, sessionID, toolsRaw, paramsRaw); err != nil {
		return Plan{}, ProjectOwnerState{}, err
	}
	return pl, state, nil
}

// HasExecutionJobsTx reports whether any execution_jobs reference planID inside projectID.
func (r *Repository) HasExecutionJobsTx(ctx context.Context, tx *sql.Tx, projectID, planID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM execution_jobs WHERE test_plan_id = $1::uuid AND project_id = $2::uuid
)`, planID, projectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check execution_jobs for plan: %w", err)
	}
	return exists, nil
}

// HasInFlightExecutionTx reports whether an active non-terminal execution exists for planID.
func (r *Repository) HasInFlightExecutionTx(ctx context.Context, tx *sql.Tx, projectID, planID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM execution_jobs
    WHERE test_plan_id = $1::uuid
      AND project_id = $2::uuid
      AND status IN ('Queued', 'Validating', 'Running', 'Collecting', 'Analyzing')
)`, planID, projectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check in-flight execution_jobs: %w", err)
	}
	return exists, nil
}

// HasActiveApprovalLockTx reports whether an active approval ('Pending Approval' or 'Approved') binds planID.
func (r *Repository) HasActiveApprovalLockTx(ctx context.Context, tx *sql.Tx, projectID, planID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM approvals
    WHERE test_plan_id = $1::uuid
      AND project_id = $2::uuid
      AND (status = 'Pending Approval' OR (status = 'Approved' AND executions_used = 0))
)`, planID, projectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check active approvals for plan: %w", err)
	}
	return exists, nil
}

// GetLatestApproval returns the most recent approval row linked to planID inside projectID, or nil.
func (r *Repository) GetLatestApproval(ctx context.Context, projectID, planID string) (*ApprovalSummary, error) {
	const querySQL = `
SELECT
    id::text,
    plan_version,
    plan_hash,
    status,
    executions_used,
    requested_at,
    decided_at,
    expires_at,
    invalidated_at
FROM approvals
WHERE test_plan_id = $1::uuid
  AND project_id = $2::uuid
ORDER BY requested_at DESC, id DESC
LIMIT 1`

	var ap ApprovalSummary
	var decidedAt, expiresAt, invalidatedAt sql.NullTime
	err := r.db.QueryRowContext(ctx, querySQL, planID, projectID).Scan(
		&ap.ID,
		&ap.PlanVersion,
		&ap.PlanHash,
		&ap.Status,
		&ap.ExecutionsUsed,
		&ap.RequestedAt,
		&decidedAt,
		&expiresAt,
		&invalidatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("query latest plan approval: %w", err)
	}
	ap.RequestedAt = ap.RequestedAt.UTC()
	if decidedAt.Valid {
		t := decidedAt.Time.UTC()
		ap.DecidedAt = &t
	}
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		ap.ExpiresAt = &t
	}
	if invalidatedAt.Valid {
		t := invalidatedAt.Time.UTC()
		ap.InvalidatedAt = &t
	}
	return &ap, nil
}

// UpdateTx writes updated fields, canonical plan_hash, and version onto test_plans inside tx.
func (r *Repository) UpdateTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	planID string,
	title string,
	scanMode string,
	tools []string,
	parameters map[string]any,
	planHash string,
	version int,
	status string,
) (Plan, error) {
	if tx == nil {
		return Plan{}, ErrNilTx
	}

	toolsJSON, err := json.Marshal(tools)
	if err != nil {
		return Plan{}, fmt.Errorf("marshal updated plan tools: %w", err)
	}
	paramsJSON, err := json.Marshal(parameters)
	if err != nil {
		return Plan{}, fmt.Errorf("marshal updated plan parameters: %w", err)
	}

	const updateSQL = `
UPDATE test_plans
SET title = $3,
    scan_mode = $4,
    tools = $5::jsonb,
    parameters = $6::jsonb,
    plan_hash = $7,
    version = $8,
    status = $9,
    updated_at = NOW()
WHERE id = $1::uuid
  AND project_id = $2::uuid
RETURNING` + planReturningColumns

	pl, err := scanPlan(tx.QueryRowContext(
		ctx, updateSQL,
		planID, projectID, title, scanMode, string(toolsJSON), string(paramsJSON), planHash, version, status,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Plan{}, ErrNotFound
		}
		return Plan{}, fmt.Errorf("update test plan: %w", err)
	}
	return pl, nil
}

// DeleteTx deletes an execution-free, approval-unlocked test plan inside tx.
func (r *Repository) DeleteTx(ctx context.Context, tx *sql.Tx, projectID, planID string) error {
	if tx == nil {
		return ErrNilTx
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM test_plans WHERE id = $1::uuid AND project_id = $2::uuid`, planID, projectID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return ErrPlanLockedByExecution
		}
		return fmt.Errorf("delete test plan: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete test plan rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanPlan(s rowScanner) (Plan, error) {
	var pl Plan
	var sessionID sql.NullString
	var toolsRaw, paramsRaw []byte

	err := s.Scan(
		&pl.ID,
		&pl.ProjectID,
		&pl.TargetID,
		&sessionID,
		&pl.Title,
		&pl.Module,
		&pl.ScanMode,
		&toolsRaw,
		&paramsRaw,
		&pl.PlanHash,
		&pl.Version,
		&pl.Status,
		&pl.CreatedBy,
		&pl.CreatedAt,
		&pl.UpdatedAt,
	)
	if err != nil {
		return Plan{}, err
	}
	if err := finalizeScannedPlan(&pl, sessionID, toolsRaw, paramsRaw); err != nil {
		return Plan{}, err
	}
	return pl, nil
}

func scanPlanWithOwner(s rowScanner) (Plan, string, error) {
	var pl Plan
	var sessionID sql.NullString
	var toolsRaw, paramsRaw []byte
	var ownerID string

	err := s.Scan(
		&pl.ID,
		&pl.ProjectID,
		&pl.TargetID,
		&sessionID,
		&pl.Title,
		&pl.Module,
		&pl.ScanMode,
		&toolsRaw,
		&paramsRaw,
		&pl.PlanHash,
		&pl.Version,
		&pl.Status,
		&pl.CreatedBy,
		&pl.CreatedAt,
		&pl.UpdatedAt,
		&ownerID,
	)
	if err != nil {
		return Plan{}, "", err
	}
	if err := finalizeScannedPlan(&pl, sessionID, toolsRaw, paramsRaw); err != nil {
		return Plan{}, "", err
	}
	return pl, ownerID, nil
}

func finalizeScannedPlan(pl *Plan, sessionID sql.NullString, toolsRaw, paramsRaw []byte) error {
	if sessionID.Valid {
		s := sessionID.String
		pl.AISessionID = &s
	}
	pl.Tools = make([]string, 0)
	if len(toolsRaw) > 0 {
		if err := json.Unmarshal(toolsRaw, &pl.Tools); err != nil {
			return fmt.Errorf("unmarshal test_plans.tools: %w", err)
		}
	}
	pl.Parameters = map[string]any{}
	if len(paramsRaw) > 0 {
		if err := json.Unmarshal(paramsRaw, &pl.Parameters); err != nil {
			return fmt.Errorf("unmarshal test_plans.parameters: %w", err)
		}
	}
	if pl.Parameters == nil {
		pl.Parameters = map[string]any{}
	}
	pl.CreatedAt = pl.CreatedAt.UTC()
	pl.UpdatedAt = pl.UpdatedAt.UTC()
	return nil
}

func scanTestCaseSnapshot(s rowScanner) (planhash.TestCaseSnapshot, error) {
	var tc planhash.TestCaseSnapshot
	var testDataRaw, stepsRaw, assertionsRaw, depsRaw []byte
	err := s.Scan(
		&tc.ID,
		&tc.TargetID,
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
		&tc.IsEnabled,
		&tc.OrderIndex,
	)
	if err != nil {
		return planhash.TestCaseSnapshot{}, fmt.Errorf("scan test case snapshot: %w", err)
	}
	tc.TestData = map[string]any{}
	if len(testDataRaw) > 0 {
		if err := json.Unmarshal(testDataRaw, &tc.TestData); err != nil {
			return planhash.TestCaseSnapshot{}, fmt.Errorf("unmarshal test_data: %w", err)
		}
	}
	tc.Steps = []any{}
	if len(stepsRaw) > 0 {
		if err := json.Unmarshal(stepsRaw, &tc.Steps); err != nil {
			return planhash.TestCaseSnapshot{}, fmt.Errorf("unmarshal steps: %w", err)
		}
	}
	tc.Assertions = []any{}
	if len(assertionsRaw) > 0 {
		if err := json.Unmarshal(assertionsRaw, &tc.Assertions); err != nil {
			return planhash.TestCaseSnapshot{}, fmt.Errorf("unmarshal assertions: %w", err)
		}
	}
	tc.Dependencies = []string{}
	if len(depsRaw) > 0 {
		if err := json.Unmarshal(depsRaw, &tc.Dependencies); err != nil {
			return planhash.TestCaseSnapshot{}, fmt.Errorf("unmarshal dependencies: %w", err)
		}
	}
	return tc, nil
}
