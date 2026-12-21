package approval

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const approvalReturningColumns = `
    id::text,
    project_id::text,
    test_plan_id::text,
    plan_version,
    plan_hash,
    plan_snapshot,
    status,
    requested_by::text,
    decided_by::text,
    decision_note,
    max_executions,
    executions_used,
    requested_at,
    decided_at,
    expires_at,
    invalidated_at`

// ListFilter configures paginated listing for Approval Center.
type ListFilter struct {
	ProjectID  *string
	TestPlanID *string
	Status     *string
	Page       int
	Limit      int
}

// Pagination mirrors project.Pagination for consistent list metadata.
type Pagination struct {
	Page       int `json:"page"`
	Limit      int `json:"limit"`
	TotalItems int `json:"total_items"`
	TotalPages int `json:"total_pages"`
}

// ListResult holds paginated approvals.
type ListResult struct {
	Items      []Approval
	Pagination Pagination
}

// ParentExecutionState represents minimal parent execution_jobs state needed to verify
// attempt_number = 2 zero-contact retry compatibility without incrementing approval quota.
type ParentExecutionState struct {
	ID              string
	ProjectID       string
	TestPlanID      string
	ApprovalID      string
	AttemptNumber   int
	Status          string
	TargetContacted bool
}

// Repository manages PostgreSQL persistence for the approvals table.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed approval Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// GetApprovalOwnerID looks up the owning user UUID for approvalID via approvals -> projects.
func (r *Repository) GetApprovalOwnerID(ctx context.Context, approvalID string) (string, error) {
	const querySQL = `
SELECT p.created_by::text
FROM approvals a
JOIN projects p ON p.id = a.project_id
WHERE a.id = $1::uuid`

	var ownerID string
	err := r.db.QueryRowContext(ctx, querySQL, approvalID).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup approval owner: %w", err)
	}
	return ownerID, nil
}

// CreateTx persists a newly requested Pending Approval row inside tx.
func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, a Approval) (Approval, error) {
	if tx == nil {
		return Approval{}, ErrNilTx
	}

	const insertSQL = `
INSERT INTO approvals (
    id,
    project_id,
    test_plan_id,
    plan_version,
    plan_hash,
    plan_snapshot,
    status,
    requested_by,
    decision_note,
    max_executions,
    executions_used,
    requested_at
)
VALUES (
    $1::uuid,
    $2::uuid,
    $3::uuid,
    $4,
    $5,
    $6::jsonb,
    $7,
    $8::uuid,
    $9,
    $10,
    $11,
    $12
)
RETURNING` + approvalReturningColumns

	created, err := scanApproval(tx.QueryRowContext(
		ctx, insertSQL,
		a.ID, a.ProjectID, a.TestPlanID, a.PlanVersion, a.PlanHash,
		string(a.PlanSnapshot), a.Status, a.RequestedBy, a.DecisionNote,
		a.MaxExecutions, a.ExecutionsUsed, a.RequestedAt.UTC(),
	))
	if err != nil {
		return Approval{}, fmt.Errorf("insert approval: %w", err)
	}
	return created, nil
}

// GetByIDWithOwner returns an Approval and the owning project's created_by UUID.
func (r *Repository) GetByIDWithOwner(ctx context.Context, approvalID string) (Approval, string, error) {
	const querySQL = `
SELECT
    a.id::text,
    a.project_id::text,
    a.test_plan_id::text,
    a.plan_version,
    a.plan_hash,
    a.plan_snapshot,
    a.status,
    a.requested_by::text,
    a.decided_by::text,
    a.decision_note,
    a.max_executions,
    a.executions_used,
    a.requested_at,
    a.decided_at,
    a.expires_at,
    a.invalidated_at,
    CASE WHEN a.status = 'Invalidated' THEN (
        SELECT al.metadata->>'reason'
        FROM audit_logs al
        WHERE al.entity_type = 'approvals'
          AND al.entity_id = a.id::text
          AND al.event_type = 'approval.invalidated'
        ORDER BY al.id DESC
        LIMIT 1
    ) ELSE NULL END AS invalidation_reason,
    p.created_by::text
FROM approvals a
JOIN projects p ON p.id = a.project_id
WHERE a.id = $1::uuid`

	var a Approval
	var decidedBy, invalidationReason sql.NullString
	var decidedAt, expiresAt, invalidatedAt sql.NullTime
	var snapRaw []byte
	var ownerID string

	err := r.db.QueryRowContext(ctx, querySQL, approvalID).Scan(
		&a.ID,
		&a.ProjectID,
		&a.TestPlanID,
		&a.PlanVersion,
		&a.PlanHash,
		&snapRaw,
		&a.Status,
		&a.RequestedBy,
		&decidedBy,
		&a.DecisionNote,
		&a.MaxExecutions,
		&a.ExecutionsUsed,
		&a.RequestedAt,
		&decidedAt,
		&expiresAt,
		&invalidatedAt,
		&invalidationReason,
		&ownerID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Approval{}, "", ErrNotFound
		}
		return Approval{}, "", fmt.Errorf("query approval detail: %w", err)
	}
	finalizeApproval(&a, decidedBy, decidedAt, expiresAt, invalidatedAt, snapRaw)
	if invalidationReason.Valid && invalidationReason.String != "" {
		rCopy := invalidationReason.String
		a.InvalidationReason = &rCopy
	}
	return a, ownerID, nil
}

// ListByOwner returns paginated approvals scoped strictly to projects owned by ownerID.
func (r *Repository) ListByOwner(ctx context.Context, ownerID string, filter ListFilter, now time.Time) (ListResult, error) {
	var projArg, planArg any
	if filter.ProjectID != nil {
		projArg = *filter.ProjectID
	}
	if filter.TestPlanID != nil {
		planArg = *filter.TestPlanID
	}

	const whereClause = `
FROM approvals a
JOIN projects p ON p.id = a.project_id
WHERE p.created_by = $1::uuid
  AND ($2::uuid IS NULL OR a.project_id = $2::uuid)
  AND ($3::uuid IS NULL OR a.test_plan_id = $3::uuid)
  AND (
      $4::text IS NULL
      OR ($4 = 'Expired' AND (a.status = 'Expired' OR (a.status = 'Approved' AND a.executions_used = 0 AND a.expires_at IS NOT NULL AND a.expires_at <= $5)))
      OR ($4 = 'Approved' AND a.status = 'Approved' AND (a.executions_used >= a.max_executions OR (a.expires_at IS NOT NULL AND a.expires_at > $5)))
      OR ($4 NOT IN ('Expired', 'Approved') AND a.status = $4)
  )`

	const countSQL = `SELECT COUNT(*) ` + whereClause
	var totalItems int
	if err := r.db.QueryRowContext(ctx, countSQL, ownerID, projArg, planArg, filter.Status, now.UTC()).Scan(&totalItems); err != nil {
		return ListResult{}, fmt.Errorf("count approvals: %w", err)
	}

	totalPages := 0
	if totalItems > 0 {
		totalPages = (totalItems + filter.Limit - 1) / filter.Limit
	}
	offset := (filter.Page - 1) * filter.Limit

	const selectSQL = `
SELECT
    a.id::text,
    a.project_id::text,
    a.test_plan_id::text,
    a.plan_version,
    a.plan_hash,
    a.plan_snapshot,
    a.status,
    a.requested_by::text,
    a.decided_by::text,
    a.decision_note,
    a.max_executions,
    a.executions_used,
    a.requested_at,
    a.decided_at,
    a.expires_at,
    a.invalidated_at,
    CASE WHEN a.status = 'Invalidated' THEN (
        SELECT al.metadata->>'reason'
        FROM audit_logs al
        WHERE al.entity_type = 'approvals'
          AND al.entity_id = a.id::text
          AND al.event_type = 'approval.invalidated'
        ORDER BY al.id DESC
        LIMIT 1
    ) ELSE NULL END AS invalidation_reason
` + whereClause + `
ORDER BY a.requested_at DESC, a.id DESC
LIMIT $6 OFFSET $7`

	rows, err := r.db.QueryContext(ctx, selectSQL, ownerID, projArg, planArg, filter.Status, now.UTC(), filter.Limit, offset)
	if err != nil {
		return ListResult{}, fmt.Errorf("list approvals: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Approval, 0)
	for rows.Next() {
		var a Approval
		var decidedBy, invReason sql.NullString
		var decidedAt, expiresAt, invalidatedAt sql.NullTime
		var snapRaw []byte
		if scanErr := rows.Scan(
			&a.ID,
			&a.ProjectID,
			&a.TestPlanID,
			&a.PlanVersion,
			&a.PlanHash,
			&snapRaw,
			&a.Status,
			&a.RequestedBy,
			&decidedBy,
			&a.DecisionNote,
			&a.MaxExecutions,
			&a.ExecutionsUsed,
			&a.RequestedAt,
			&decidedAt,
			&expiresAt,
			&invalidatedAt,
			&invReason,
		); scanErr != nil {
			return ListResult{}, fmt.Errorf("scan approval row: %w", scanErr)
		}
		finalizeApproval(&a, decidedBy, decidedAt, expiresAt, invalidatedAt, snapRaw)
		if invReason.Valid && invReason.String != "" {
			rCopy := invReason.String
			a.InvalidationReason = &rCopy
		}
		items = append(items, a)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate approval rows: %w", err)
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

// LockForUpdateTx acquires FOR UPDATE on approvals row and returns (Approval, projectOwnerID, projectStatus).
func (r *Repository) LockForUpdateTx(ctx context.Context, tx *sql.Tx, approvalID string) (Approval, string, string, error) {
	if tx == nil {
		return Approval{}, "", "", ErrNilTx
	}

	const querySQL = `
SELECT
    a.id::text,
    a.project_id::text,
    a.test_plan_id::text,
    a.plan_version,
    a.plan_hash,
    a.plan_snapshot,
    a.status,
    a.requested_by::text,
    a.decided_by::text,
    a.decision_note,
    a.max_executions,
    a.executions_used,
    a.requested_at,
    a.decided_at,
    a.expires_at,
    a.invalidated_at,
    p.created_by::text,
    p.status
FROM approvals a
JOIN projects p ON p.id = a.project_id
WHERE a.id = $1::uuid
FOR UPDATE OF a, p`

	var a Approval
	var decidedBy sql.NullString
	var decidedAt, expiresAt, invalidatedAt sql.NullTime
	var snapRaw []byte
	var ownerID, projStatus string

	err := tx.QueryRowContext(ctx, querySQL, approvalID).Scan(
		&a.ID,
		&a.ProjectID,
		&a.TestPlanID,
		&a.PlanVersion,
		&a.PlanHash,
		&snapRaw,
		&a.Status,
		&a.RequestedBy,
		&decidedBy,
		&a.DecisionNote,
		&a.MaxExecutions,
		&a.ExecutionsUsed,
		&a.RequestedAt,
		&decidedAt,
		&expiresAt,
		&invalidatedAt,
		&ownerID,
		&projStatus,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Approval{}, "", "", ErrNotFound
		}
		return Approval{}, "", "", fmt.Errorf("lock approval for update: %w", err)
	}
	finalizeApproval(&a, decidedBy, decidedAt, expiresAt, invalidatedAt, snapRaw)
	return a, ownerID, projStatus, nil
}

// LockActiveUnconsumedByPlanTx locks all Draft, Pending Approval, or unconsumed Approved
// approvals for testPlanID inside projectID using FOR UPDATE.
func (r *Repository) LockActiveUnconsumedByPlanTx(ctx context.Context, tx *sql.Tx, projectID, planID string) ([]Approval, error) {
	if tx == nil {
		return nil, ErrNilTx
	}

	const querySQL = `
SELECT` + approvalReturningColumns + `
FROM approvals
WHERE project_id = $1::uuid
  AND test_plan_id = $2::uuid
  AND (
      status IN ('Draft', 'Pending Approval')
      OR (status = 'Approved' AND executions_used = 0)
  )
ORDER BY requested_at ASC, id ASC
FOR UPDATE`

	rows, err := tx.QueryContext(ctx, querySQL, projectID, planID)
	if err != nil {
		return nil, fmt.Errorf("lock active approvals by plan: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	return collectApprovals(rows)
}

// LockActiveUnconsumedByTargetTx locks all Draft, Pending Approval, or unconsumed Approved
// approvals across every test_plan belonging to targetID inside projectID using FOR UPDATE.
func (r *Repository) LockActiveUnconsumedByTargetTx(ctx context.Context, tx *sql.Tx, projectID, targetID string) ([]Approval, error) {
	if tx == nil {
		return nil, ErrNilTx
	}

	const querySQL = `
SELECT
    a.id::text,
    a.project_id::text,
    a.test_plan_id::text,
    a.plan_version,
    a.plan_hash,
    a.plan_snapshot,
    a.status,
    a.requested_by::text,
    a.decided_by::text,
    a.decision_note,
    a.max_executions,
    a.executions_used,
    a.requested_at,
    a.decided_at,
    a.expires_at,
    a.invalidated_at
FROM approvals a
JOIN test_plans tp ON tp.id = a.test_plan_id AND tp.project_id = a.project_id
WHERE a.project_id = $1::uuid
  AND tp.target_id = $2::uuid
  AND (
      a.status IN ('Draft', 'Pending Approval')
      OR (a.status = 'Approved' AND a.executions_used = 0)
  )
ORDER BY a.requested_at ASC, a.id ASC
FOR UPDATE OF a`

	rows, err := tx.QueryContext(ctx, querySQL, projectID, targetID)
	if err != nil {
		return nil, fmt.Errorf("lock active approvals by target: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	return collectApprovals(rows)
}

// LockExpiredApprovedTx locks Approved approvals whose expires_at <= now inside tx.
func (r *Repository) LockExpiredApprovedTx(ctx context.Context, tx *sql.Tx, now time.Time) ([]Approval, error) {
	if tx == nil {
		return nil, ErrNilTx
	}

	const querySQL = `
SELECT` + approvalReturningColumns + `
FROM approvals
WHERE status = 'Approved'
  AND expires_at IS NOT NULL
  AND expires_at <= $1
ORDER BY expires_at ASC, id ASC
FOR UPDATE SKIP LOCKED`

	rows, err := tx.QueryContext(ctx, querySQL, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("lock overdue approvals: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	return collectApprovals(rows)
}

// UpdateDecisionTx persists Approved or Rejected transition fields inside tx.
func (r *Repository) UpdateDecisionTx(ctx context.Context, tx *sql.Tx, a Approval) (Approval, error) {
	if tx == nil {
		return Approval{}, ErrNilTx
	}

	const updateSQL = `
UPDATE approvals
SET status = $2,
    decided_by = $3::uuid,
    decided_at = $4,
    expires_at = $5,
    invalidated_at = $6,
    decision_note = $7
WHERE id = $1::uuid
  AND status = 'Pending Approval'
RETURNING` + approvalReturningColumns

	var decidedByArg any
	if a.DecidedBy != nil {
		decidedByArg = *a.DecidedBy
	}
	updated, err := scanApproval(tx.QueryRowContext(
		ctx, updateSQL,
		a.ID, a.Status, decidedByArg, a.DecidedAt, a.ExpiresAt, a.InvalidatedAt, a.DecisionNote,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Approval{}, ErrInvalidTransition
		}
		return Approval{}, fmt.Errorf("update approval decision: %w", err)
	}
	return updated, nil
}

// MarkInvalidatedTx persists Invalidated status on an unconsumed approval inside tx.
func (r *Repository) MarkInvalidatedTx(ctx context.Context, tx *sql.Tx, a Approval) (Approval, error) {
	if tx == nil {
		return Approval{}, ErrNilTx
	}

	const updateSQL = `
UPDATE approvals
SET status = 'Invalidated',
    invalidated_at = $2
WHERE id = $1::uuid
  AND (
      status IN ('Draft', 'Pending Approval')
      OR (status = 'Approved' AND executions_used = 0)
  )
RETURNING` + approvalReturningColumns

	updated, err := scanApproval(tx.QueryRowContext(ctx, updateSQL, a.ID, a.InvalidatedAt))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Approval{}, ErrInvalidTransition
		}
		return Approval{}, fmt.Errorf("invalidate approval: %w", err)
	}
	return updated, nil
}

// MarkExpiredTx transitions an overdue Approved approval to Expired inside tx.
func (r *Repository) MarkExpiredTx(ctx context.Context, tx *sql.Tx, approvalID string, now time.Time) (Approval, error) {
	if tx == nil {
		return Approval{}, ErrNilTx
	}

	const updateSQL = `
UPDATE approvals
SET status = 'Expired'
WHERE id = $1::uuid
  AND status = 'Approved'
  AND expires_at IS NOT NULL
  AND expires_at <= $2
RETURNING` + approvalReturningColumns

	updated, err := scanApproval(tx.QueryRowContext(ctx, updateSQL, approvalID, now.UTC()))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Approval{}, ErrInvalidTransition
		}
		return Approval{}, fmt.Errorf("expire approval: %w", err)
	}
	return updated, nil
}

// ConsumeAtomicTx performs atomic single-use quota consumption via conditional UPDATE inside tx.
// Only an Approved approval with executions_used = 0, matching livePlanHash, and expires_at > now succeeds.
func (r *Repository) ConsumeAtomicTx(ctx context.Context, tx *sql.Tx, approvalID, livePlanHash string, now time.Time) (Approval, error) {
	if tx == nil {
		return Approval{}, ErrNilTx
	}

	const updateSQL = `
UPDATE approvals
SET executions_used = executions_used + 1
WHERE id = $1::uuid
  AND status = 'Approved'
  AND executions_used = 0
  AND max_executions = 1
  AND expires_at IS NOT NULL
  AND expires_at > $2
  AND plan_hash = $3
RETURNING` + approvalReturningColumns

	updated, err := scanApproval(tx.QueryRowContext(ctx, updateSQL, approvalID, now.UTC(), livePlanHash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Approval{}, ErrAlreadyConsumed
		}
		return Approval{}, fmt.Errorf("atomic consume approval: %w", err)
	}
	return updated, nil
}

// LockParentExecutionForRetryTx loads and locks an attempt_number=1 execution_jobs row for retry checks.
func (r *Repository) LockParentExecutionForRetryTx(ctx context.Context, tx *sql.Tx, parentJobID string) (ParentExecutionState, error) {
	if tx == nil {
		return ParentExecutionState{}, ErrNilTx
	}

	const querySQL = `
SELECT
    id::text,
    project_id::text,
    test_plan_id::text,
    approval_id::text,
    attempt_number,
    status,
    target_contacted
FROM execution_jobs
WHERE id = $1::uuid
FOR UPDATE`

	var st ParentExecutionState
	err := tx.QueryRowContext(ctx, querySQL, parentJobID).Scan(
		&st.ID,
		&st.ProjectID,
		&st.TestPlanID,
		&st.ApprovalID,
		&st.AttemptNumber,
		&st.Status,
		&st.TargetContacted,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ParentExecutionState{}, ErrNotFound
		}
		return ParentExecutionState{}, fmt.Errorf("lock parent execution job: %w", err)
	}
	return st, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanApproval(s rowScanner) (Approval, error) {
	var a Approval
	var decidedBy sql.NullString
	var decidedAt, expiresAt, invalidatedAt sql.NullTime
	var snapRaw []byte

	err := s.Scan(
		&a.ID,
		&a.ProjectID,
		&a.TestPlanID,
		&a.PlanVersion,
		&a.PlanHash,
		&snapRaw,
		&a.Status,
		&a.RequestedBy,
		&decidedBy,
		&a.DecisionNote,
		&a.MaxExecutions,
		&a.ExecutionsUsed,
		&a.RequestedAt,
		&decidedAt,
		&expiresAt,
		&invalidatedAt,
	)
	if err != nil {
		return Approval{}, err
	}
	finalizeApproval(&a, decidedBy, decidedAt, expiresAt, invalidatedAt, snapRaw)
	return a, nil
}

func finalizeApproval(
	a *Approval,
	decidedBy sql.NullString,
	decidedAt, expiresAt, invalidatedAt sql.NullTime,
	snapRaw []byte,
) {
	if decidedBy.Valid {
		s := decidedBy.String
		a.DecidedBy = &s
	}
	a.RequestedAt = a.RequestedAt.UTC()
	if decidedAt.Valid {
		t := decidedAt.Time.UTC()
		a.DecidedAt = &t
	}
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		a.ExpiresAt = &t
	}
	if invalidatedAt.Valid {
		t := invalidatedAt.Time.UTC()
		a.InvalidatedAt = &t
	}
	if len(snapRaw) > 0 {
		a.PlanSnapshot = json.RawMessage(append([]byte(nil), snapRaw...))
	} else {
		a.PlanSnapshot = json.RawMessage(`{}`)
	}
}

func collectApprovals(rows *sql.Rows) ([]Approval, error) {
	out := make([]Approval, 0)
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, fmt.Errorf("scan approval row: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate approval rows: %w", err)
	}
	return out, nil
}
