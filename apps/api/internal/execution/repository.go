package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const executionJobColumns = `
    id::text,
    parent_execution_id::text,
    attempt_number,
    idempotency_key::text,
    project_id::text,
    test_plan_id::text,
    approval_id::text,
    verified_plan_hash,
    target_contacted,
    module,
    worker_type,
    status,
    container_id,
    worker_id,
    last_heartbeat_at,
    failure_classification,
    frozen_test_cases,
    timeout_seconds,
    resource_limits,
    error_message,
    triggered_by::text,
    queued_at,
    started_at,
    finished_at
`

// ClaimFilter constrains which Queued execution jobs a worker may claim.
type ClaimFilter struct {
	Modules     []string
	WorkerTypes []string
}

// Repository manages PostgreSQL persistence for execution_jobs.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a PostgreSQL-backed execution Repository.
func NewRepository(db *sql.DB) (*Repository, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &Repository{db: db}, nil
}

// CreateTx inserts a new Queued execution job inside tx after validating payload
// structure and secret hygiene. PostgreSQL triggers (trg_exec_jobs_approval_gate)
// enforce approval status, expiration, hash match, and retry rules at DB layer.
func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, in CreateJobInput) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}

	projID, ok := project.NormalizeUUID(in.ProjectID)
	if !ok {
		return Job{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	planID, ok := project.NormalizeUUID(in.TestPlanID)
	if !ok {
		return Job{}, fmt.Errorf("%w: invalid test_plan_id", ErrValidation)
	}
	appID, ok := project.NormalizeUUID(in.ApprovalID)
	if !ok {
		return Job{}, fmt.Errorf("%w: invalid approval_id", ErrValidation)
	}
	trigBy, ok := project.NormalizeUUID(in.TriggeredBy)
	if !ok {
		return Job{}, fmt.Errorf("%w: invalid triggered_by", ErrValidation)
	}

	hashStr := strings.ToLower(strings.TrimSpace(in.VerifiedPlanHash))
	if !planhash.IsValidSHA256Hex(hashStr) {
		return Job{}, fmt.Errorf("%w: verified_plan_hash must be 64-hex SHA-256", ErrValidation)
	}

	attempt := in.AttemptNumber
	if attempt == 0 {
		attempt = 1
	}
	if attempt < 1 || attempt > 2 {
		return Job{}, fmt.Errorf("%w: attempt_number must be 1 or 2", ErrValidation)
	}

	var parentArg any
	if in.ParentExecutionID != nil && strings.TrimSpace(*in.ParentExecutionID) != "" {
		pid, ok := project.NormalizeUUID(*in.ParentExecutionID)
		if !ok {
			return Job{}, fmt.Errorf("%w: invalid parent_execution_id", ErrValidation)
		}
		parentArg = pid
	}
	if attempt == 1 && parentArg != nil {
		return Job{}, fmt.Errorf("%w: attempt 1 must not specify parent_execution_id", ErrValidation)
	}
	if attempt == 2 && parentArg == nil {
		return Job{}, fmt.Errorf("%w: attempt 2 requires parent_execution_id", ErrValidation)
	}

	var idempArg any
	if in.IdempotencyKey != nil && strings.TrimSpace(*in.IdempotencyKey) != "" {
		ik, ok := project.NormalizeUUID(*in.IdempotencyKey)
		if !ok {
			return Job{}, fmt.Errorf("%w: invalid idempotency_key", ErrValidation)
		}
		idempArg = ik
	}

	if !ValidateModuleWorkerPair(in.Module, in.WorkerType) {
		return Job{}, fmt.Errorf("%w: invalid module/worker_type combination (%s/%s)", ErrValidation, in.Module, in.WorkerType)
	}

	timeoutSec := in.TimeoutSeconds
	if timeoutSec == 0 {
		timeoutSec = DefaultTimeoutSeconds
	}
	if timeoutSec < MinTimeoutSeconds || timeoutSec > MaxTimeoutSeconds {
		return Job{}, fmt.Errorf("%w: timeout_seconds must be %d..%d", ErrValidation, MinTimeoutSeconds, MaxTimeoutSeconds)
	}

	frozenBytes := in.FrozenTestCases
	if len(strings.TrimSpace(string(frozenBytes))) == 0 {
		frozenBytes = json.RawMessage(`[]`)
	}
	if _, err := ValidateFrozenTestCases(frozenBytes); err != nil {
		return Job{}, err
	}

	limitsBytes := in.ResourceLimits
	if len(strings.TrimSpace(string(limitsBytes))) == 0 {
		limitsBytes = json.RawMessage(`{}`)
	}
	var limitsObj map[string]any
	if err := json.Unmarshal(limitsBytes, &limitsObj); err != nil || limitsObj == nil {
		return Job{}, fmt.Errorf("%w: resource_limits must be a JSON object", ErrValidation)
	}

	var idColSQL, idValSQL string
	args := []any{
		parentArg,
		attempt,
		idempArg,
		projID,
		planID,
		appID,
		hashStr,
		in.Module,
		in.WorkerType,
		string(frozenBytes),
		timeoutSec,
		string(limitsBytes),
		trigBy,
	}
	if strings.TrimSpace(in.ID) != "" {
		normID, ok := project.NormalizeUUID(in.ID)
		if !ok {
			return Job{}, fmt.Errorf("%w: invalid execution job id", ErrValidation)
		}
		idColSQL = "id,\n    "
		idValSQL = "$14::uuid,\n    "
		args = append(args, normID)
	}

	insertSQL := `
INSERT INTO execution_jobs (
    ` + idColSQL + `parent_execution_id,
    attempt_number,
    idempotency_key,
    project_id,
    test_plan_id,
    approval_id,
    verified_plan_hash,
    module,
    worker_type,
    status,
    frozen_test_cases,
    timeout_seconds,
    resource_limits,
    triggered_by
)
VALUES (
    ` + idValSQL + `$1::uuid,
    $2,
    $3::uuid,
    $4::uuid,
    $5::uuid,
    $6::uuid,
    $7,
    $8,
    $9,
    'Queued',
    $10::jsonb,
    $11,
    $12::jsonb,
    $13::uuid
)
RETURNING` + executionJobColumns

	created, err := scanExecutionJob(tx.QueryRowContext(ctx, insertSQL, args...))
	if err != nil {
		return Job{}, mapWriteErr("create execution job", err)
	}
	return created, nil
}

// GetByID retrieves one execution job by UUID.
func (r *Repository) GetByID(ctx context.Context, id string) (Job, error) {
	normID, ok := project.NormalizeUUID(id)
	if !ok {
		return Job{}, ErrValidation
	}
	const querySQL = `SELECT` + executionJobColumns + `FROM execution_jobs WHERE id = $1::uuid`
	job, err := scanExecutionJob(r.db.QueryRowContext(ctx, querySQL, normID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrNotFound
		}
		return Job{}, fmt.Errorf("get execution job: %w", err)
	}
	return job, nil
}

// LockForUpdateTx retrieves and row-locks an execution job inside tx.
func (r *Repository) LockForUpdateTx(ctx context.Context, tx *sql.Tx, id string) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}
	normID, ok := project.NormalizeUUID(id)
	if !ok {
		return Job{}, ErrValidation
	}
	const querySQL = `SELECT` + executionJobColumns + `FROM execution_jobs WHERE id = $1::uuid FOR UPDATE`
	job, err := scanExecutionJob(tx.QueryRowContext(ctx, querySQL, normID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrNotFound
		}
		return Job{}, fmt.Errorf("lock execution job: %w", err)
	}
	return job, nil
}

// ClaimNextQueuedTx atomically claims the oldest eligible Queued execution job
// using SELECT ... FOR UPDATE SKIP LOCKED, assigns workerID, and transitions
// status to Validating without altering frozen_test_cases or reading test_cases.
func (r *Repository) ClaimNextQueuedTx(
	ctx context.Context,
	tx *sql.Tx,
	workerID string,
	filter ClaimFilter,
	now time.Time,
) (TransitionResult, error) {
	if tx == nil {
		return TransitionResult{}, ErrNilTx
	}
	normWorker, err := NormalizeWorkerID(workerID)
	if err != nil {
		return TransitionResult{}, err
	}

	whereClauses := []string{
		"status = 'Queued'",
		"worker_id IS NULL",
	}
	args := make([]any, 0, 2)
	if len(filter.Modules) > 0 {
		args = append(args, filter.Modules)
		whereClauses = append(whereClauses, fmt.Sprintf("module = ANY($%d)", len(args)))
	}
	if len(filter.WorkerTypes) > 0 {
		args = append(args, filter.WorkerTypes)
		whereClauses = append(whereClauses, fmt.Sprintf("worker_type = ANY($%d)", len(args)))
	}

	selectSQL := `
SELECT` + executionJobColumns + `
FROM execution_jobs
WHERE ` + strings.Join(whereClauses, "\n  AND ") + `
ORDER BY queued_at ASC, id ASC
FOR UPDATE SKIP LOCKED
LIMIT 1`

	cur, err := scanExecutionJob(tx.QueryRowContext(ctx, selectSQL, args...))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TransitionResult{}, ErrNoQueuedJobs
		}
		return TransitionResult{}, fmt.Errorf("select queued job with skip locked: %w", err)
	}

	trans, err := Claim(cur, normWorker, now)
	if err != nil {
		return TransitionResult{}, err
	}

	const updateSQL = `
UPDATE execution_jobs
SET status = $2,
    worker_id = $3,
    started_at = $4,
    last_heartbeat_at = NULL,
    failure_classification = NULL,
    error_message = NULL
WHERE id = $1::uuid
  AND status = 'Queued'
  AND worker_id IS NULL
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(
		ctx,
		updateSQL,
		cur.ID,
		trans.Job.Status,
		*trans.Job.WorkerID,
		*trans.Job.StartedAt,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TransitionResult{}, ErrInvalidTransition
		}
		return TransitionResult{}, fmt.Errorf("claim execution job: %w", err)
	}
	trans.Job = updated
	return trans, nil
}

// UpdateHeartbeatTx locks the job, validates worker ownership + active state +
// timestamp monotonicity, and updates last_heartbeat_at atomically inside tx.
func (r *Repository) UpdateHeartbeatTx(
	ctx context.Context,
	tx *sql.Tx,
	jobID string,
	workerID string,
	at time.Time,
) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}
	cur, err := r.LockForUpdateTx(ctx, tx, jobID)
	if err != nil {
		return Job{}, err
	}

	next, err := ApplyHeartbeat(cur, workerID, at)
	if err != nil {
		return Job{}, err
	}

	const updateSQL = `
UPDATE execution_jobs
SET last_heartbeat_at = $3
WHERE id = $1::uuid
  AND worker_id = $2
  AND status IN ('Validating', 'Running', 'Collecting', 'Analyzing')
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(
		ctx,
		updateSQL,
		cur.ID,
		*next.WorkerID,
		*next.LastHeartbeatAt,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrInvalidTransition
		}
		return Job{}, fmt.Errorf("update execution heartbeat: %w", err)
	}
	return updated, nil
}

// PersistTransitionTx applies a domain-validated Job state update
// guarded by expected prevStatus inside tx. Never alters frozen_test_cases or target_contacted.
func (r *Repository) PersistTransitionTx(
	ctx context.Context,
	tx *sql.Tx,
	prevStatus string,
	next Job,
) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}

	const updateSQL = `
UPDATE execution_jobs
SET status = $3,
    container_id = $4,
    failure_classification = $5,
    error_message = $6,
    started_at = $7,
    finished_at = $8
WHERE id = $1::uuid
  AND status = $2
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(
		ctx,
		updateSQL,
		next.ID,
		prevStatus,
		next.Status,
		next.ContainerID,
		next.FailureClassification,
		next.ErrorMessage,
		next.StartedAt,
		next.FinishedAt,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrInvalidTransition
		}
		return Job{}, mapWriteErr("persist execution transition", err)
	}
	return updated, nil
}

// MarkTargetContactedTx atomically sets target_contacted = true (monotonic) inside tx.
func (r *Repository) MarkTargetContactedTx(ctx context.Context, tx *sql.Tx, jobID string) (Job, bool, error) {
	if tx == nil {
		return Job{}, false, ErrNilTx
	}
	cur, err := r.LockForUpdateTx(ctx, tx, jobID)
	if err != nil {
		return Job{}, false, err
	}
	if cur.TargetContacted {
		return cur, false, nil
	}

	const updateSQL = `
UPDATE execution_jobs
SET target_contacted = TRUE
WHERE id = $1::uuid
  AND target_contacted = FALSE
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(ctx, updateSQL, cur.ID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, false, ErrInvalidTransition
		}
		return Job{}, false, mapWriteErr("mark target_contacted", err)
	}
	return updated, true, nil
}

// LockStaleActiveJobsTx locks active jobs whose heartbeat or startup grace period
// has elapsed using idx_exec_jobs_active_heartbeat and FOR UPDATE SKIP LOCKED.
func (r *Repository) LockStaleActiveJobsTx(
	ctx context.Context,
	tx *sql.Tx,
	heartbeatCutoff time.Time,
	startupGraceCutoff time.Time,
) ([]Job, error) {
	if tx == nil {
		return nil, ErrNilTx
	}

	const querySQL = `
SELECT` + executionJobColumns + `
FROM execution_jobs
WHERE status IN ('Validating', 'Running', 'Collecting', 'Analyzing')
  AND (
      (last_heartbeat_at IS NOT NULL AND last_heartbeat_at <= $1)
      OR (last_heartbeat_at IS NULL AND COALESCE(started_at, queued_at) <= $2)
  )
ORDER BY COALESCE(last_heartbeat_at, started_at, queued_at) ASC, id ASC
FOR UPDATE SKIP LOCKED`

	rows, err := tx.QueryContext(ctx, querySQL, heartbeatCutoff.UTC(), startupGraceCutoff.UTC())
	if err != nil {
		return nil, fmt.Errorf("lock stale active execution jobs: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	var jobs []Job
	for rows.Next() {
		job, scanErr := scanExecutionJob(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate stale active jobs: %w", err)
	}
	return jobs, nil
}

// MarkReapedFailedTx conditionally transitions a stale active job to Failed only if
// the staleness cutoff predicates still hold inside the DB row.
func (r *Repository) MarkReapedFailedTx(
	ctx context.Context,
	tx *sql.Tx,
	prevStatus string,
	next Job,
	heartbeatCutoff time.Time,
	startupGraceCutoff time.Time,
) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}

	const updateSQL = `
UPDATE execution_jobs
SET status = $3,
    failure_classification = $4,
    error_message = $5,
    finished_at = $6
WHERE id = $1::uuid
  AND status = $2
  AND (
      (last_heartbeat_at IS NOT NULL AND last_heartbeat_at <= $7)
      OR (last_heartbeat_at IS NULL AND COALESCE(started_at, queued_at) <= $8)
  )
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(
		ctx,
		updateSQL,
		next.ID,
		prevStatus,
		next.Status,
		next.FailureClassification,
		next.ErrorMessage,
		next.FinishedAt,
		heartbeatCutoff.UTC(),
		startupGraceCutoff.UTC(),
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrInvalidTransition
		}
		return Job{}, mapWriteErr("reap stale execution job", err)
	}
	return updated, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

// ApprovalDispatchRecord contains the immutable approval fields inspected by Dual Gate #2.
type ApprovalDispatchRecord struct {
	ID             string
	ProjectID      string
	TestPlanID     string
	PlanVersion    int
	PlanHash       string
	PlanSnapshot   json.RawMessage
	Status         string
	MaxExecutions  int
	ExecutionsUsed int
	ExpiresAt      *time.Time
}

// ParentRetryState captures parent job fields verified on attempt_number=2 retries.
type ParentRetryState struct {
	ID              string
	ApprovalID      string
	AttemptNumber   int
	Status          string
	TargetContacted bool
}

// EncryptedTargetAuth holds raw AES-256-GCM encrypted auth config bound to project_targets.
type EncryptedTargetAuth struct {
	TargetID      string
	ProjectID     string
	Ciphertext    []byte
	Nonce         []byte
	HasAuthConfig bool
}

// EncryptedTargetAccount holds raw AES-256-GCM credentials bound to target_accounts.
type EncryptedTargetAccount struct {
	AccountID          string
	ProjectID          string
	TargetID           string
	AccountLabel       string
	Email              string
	Username           *string
	PasswordCiphertext []byte
	PasswordNonce      []byte
	ProfileCiphertext  []byte
	ProfileNonce       []byte
	HasProfileData     bool
	RegistrationStatus string
}

// LockApprovalForDispatchTx locks and loads the approval bound to execution_jobs.approval_id inside tx.
func (r *Repository) LockApprovalForDispatchTx(ctx context.Context, tx *sql.Tx, approvalID string) (ApprovalDispatchRecord, error) {
	if tx == nil {
		return ApprovalDispatchRecord{}, ErrNilTx
	}
	normID, ok := project.NormalizeUUID(approvalID)
	if !ok {
		return ApprovalDispatchRecord{}, ErrValidation
	}

	const querySQL = `
SELECT
    id::text,
    project_id::text,
    test_plan_id::text,
    plan_version,
    plan_hash,
    plan_snapshot,
    status,
    max_executions,
    executions_used,
    expires_at
FROM approvals
WHERE id = $1::uuid
FOR UPDATE`

	var rec ApprovalDispatchRecord
	var snapRaw []byte
	var expiresAt sql.NullTime
	err := tx.QueryRowContext(ctx, querySQL, normID).Scan(
		&rec.ID,
		&rec.ProjectID,
		&rec.TestPlanID,
		&rec.PlanVersion,
		&rec.PlanHash,
		&snapRaw,
		&rec.Status,
		&rec.MaxExecutions,
		&rec.ExecutionsUsed,
		&expiresAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalDispatchRecord{}, ErrNotFound
		}
		return ApprovalDispatchRecord{}, fmt.Errorf("lock approval for dispatch: %w", err)
	}
	rec.PlanSnapshot = json.RawMessage(snapRaw)
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		rec.ExpiresAt = &t
	}
	return rec, nil
}

// LoadParentRetryStateTx loads parent execution job state for attempt_number=2 Dual Gate #2 checks.
func (r *Repository) LoadParentRetryStateTx(ctx context.Context, tx *sql.Tx, parentID string) (ParentRetryState, error) {
	if tx == nil {
		return ParentRetryState{}, ErrNilTx
	}
	normID, ok := project.NormalizeUUID(parentID)
	if !ok {
		return ParentRetryState{}, ErrValidation
	}

	const querySQL = `
SELECT
    id::text,
    approval_id::text,
    attempt_number,
    status,
    target_contacted
FROM execution_jobs
WHERE id = $1::uuid
FOR SHARE`

	var st ParentRetryState
	if err := tx.QueryRowContext(ctx, querySQL, normID).Scan(
		&st.ID,
		&st.ApprovalID,
		&st.AttemptNumber,
		&st.Status,
		&st.TargetContacted,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ParentRetryState{}, ErrNotFound
		}
		return ParentRetryState{}, fmt.Errorf("load parent retry state: %w", err)
	}
	return st, nil
}

// LoadEncryptedTargetAuth fetches encrypted auth material scoped strictly to (targetID, projectID).
func (r *Repository) LoadEncryptedTargetAuth(ctx context.Context, targetID, projectID string) (EncryptedTargetAuth, error) {
	tID, ok := project.NormalizeUUID(targetID)
	if !ok {
		return EncryptedTargetAuth{}, ErrValidation
	}
	pID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return EncryptedTargetAuth{}, ErrValidation
	}

	const querySQL = `
SELECT
    id::text,
    project_id::text,
    auth_config_encrypted,
    auth_config_nonce
FROM project_targets
WHERE id = $1::uuid
  AND project_id = $2::uuid`

	var out EncryptedTargetAuth
	if err := r.db.QueryRowContext(ctx, querySQL, tID, pID).Scan(
		&out.TargetID,
		&out.ProjectID,
		&out.Ciphertext,
		&out.Nonce,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EncryptedTargetAuth{}, ErrNotFound
		}
		return EncryptedTargetAuth{}, fmt.Errorf("load encrypted target auth: %w", err)
	}
	out.HasAuthConfig = len(out.Ciphertext) > 0 && len(out.Nonce) > 0
	return out, nil
}

// LoadEncryptedTargetAccount fetches encrypted credentials scoped strictly to (accountID, projectID, targetID).
func (r *Repository) LoadEncryptedTargetAccount(ctx context.Context, accountID, projectID, targetID string) (EncryptedTargetAccount, error) {
	aID, ok := project.NormalizeUUID(accountID)
	if !ok {
		return EncryptedTargetAccount{}, ErrValidation
	}
	pID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return EncryptedTargetAccount{}, ErrValidation
	}
	tID, ok := project.NormalizeUUID(targetID)
	if !ok {
		return EncryptedTargetAccount{}, ErrValidation
	}

	const querySQL = `
SELECT
    id::text,
    project_id::text,
    target_id::text,
    account_label,
    email,
    username,
    password_encrypted,
    password_nonce,
    profile_data_encrypted,
    profile_data_nonce,
    registration_status
FROM target_accounts
WHERE id = $1::uuid
  AND project_id = $2::uuid
  AND target_id = $3::uuid`

	var out EncryptedTargetAccount
	var username sql.NullString
	if err := r.db.QueryRowContext(ctx, querySQL, aID, pID, tID).Scan(
		&out.AccountID,
		&out.ProjectID,
		&out.TargetID,
		&out.AccountLabel,
		&out.Email,
		&username,
		&out.PasswordCiphertext,
		&out.PasswordNonce,
		&out.ProfileCiphertext,
		&out.ProfileNonce,
		&out.RegistrationStatus,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EncryptedTargetAccount{}, ErrNotFound
		}
		return EncryptedTargetAccount{}, fmt.Errorf("load encrypted target account: %w", err)
	}
	if username.Valid {
		out.Username = &username.String
	}
	out.HasProfileData = len(out.ProfileCiphertext) > 0 && len(out.ProfileNonce) > 0
	return out, nil
}

// ProvisionAutoRegAccount implements AutoRegAccountProvisioner for E6-T03 automated test account registration.
func (r *Repository) ProvisionAutoRegAccount(
	ctx context.Context,
	vault *crypto.Vault,
	audit AuditRecorder,
	verified VerifiedExecutionContext,
) (*AutoRegProvisionedAccount, error) {
	return ProvisionAutoRegistrationAccount(ctx, r.db, vault, audit, verified)
}

// ReservePreDispatchTx atomically claims durable pre-dispatch ownership on execution_jobs
// inside tx by writing a non-empty dispatching sentinel into container_id ONLY when
// status='Validating', worker_id=$2, and container_id IS NULL.
func (r *Repository) ReservePreDispatchTx(
	ctx context.Context,
	tx *sql.Tx,
	jobID string,
	workerID string,
	sentinel string,
) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}
	if !strings.HasPrefix(sentinel, DispatchSentinelPrefix) || len(sentinel) <= len(DispatchSentinelPrefix) || len(sentinel) > 128 {
		return Job{}, fmt.Errorf("%w: invalid dispatch reservation sentinel", ErrValidation)
	}

	const updateSQL = `
UPDATE execution_jobs
SET container_id = $3
WHERE id = $1::uuid
  AND status = 'Validating'
  AND worker_id = $2
  AND container_id IS NULL
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(ctx, updateSQL, jobID, workerID, sentinel))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrDoubleDispatch
		}
		return Job{}, mapWriteErr("reserve pre-dispatch execution", err)
	}
	return updated, nil
}

// MarkDispatchedRunningTx atomically replaces the caller's pre-dispatch sentinel with
// actualContainerID and transitions status from Validating to Running.
func (r *Repository) MarkDispatchedRunningTx(
	ctx context.Context,
	tx *sql.Tx,
	jobID string,
	workerID string,
	expectedSentinel string,
	actualContainerID string,
) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}
	cid := strings.TrimSpace(actualContainerID)
	if cid == "" || len(cid) > 128 || strings.HasPrefix(cid, DispatchSentinelPrefix) {
		return Job{}, fmt.Errorf("%w: actual container_id must be non-empty non-sentinel (1..128 chars)", ErrValidation)
	}
	if !strings.HasPrefix(expectedSentinel, DispatchSentinelPrefix) {
		return Job{}, fmt.Errorf("%w: invalid expected sentinel", ErrValidation)
	}

	const updateSQL = `
UPDATE execution_jobs
SET status = 'Running',
    container_id = $4
WHERE id = $1::uuid
  AND status = 'Validating'
  AND worker_id = $2
  AND container_id = $3
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(ctx, updateSQL, jobID, workerID, expectedSentinel, cid))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrDoubleDispatch
		}
		return Job{}, mapWriteErr("mark dispatched running", err)
	}
	return updated, nil
}

// ClearPreLaunchSentinelAndTerminateTx transitions a Validating job whose dispatch was
// provably never launched to terminal status (Failed/Cancelled/TimedOut) and clears its sentinel.
func (r *Repository) ClearPreLaunchSentinelAndTerminateTx(
	ctx context.Context,
	tx *sql.Tx,
	jobID string,
	expectedSentinel string,
	nextStatus string,
	failClass string,
	errMsg string,
	finishedAt time.Time,
) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}
	if nextStatus != StatusFailed && nextStatus != StatusCancelled && nextStatus != StatusTimedOut {
		return Job{}, fmt.Errorf("%w: pre-launch termination requires terminal failure status", ErrValidation)
	}

	const updateSQL = `
UPDATE execution_jobs
SET status = $3,
    container_id = NULL,
    failure_classification = $4,
    error_message = $5,
    finished_at = $6
WHERE id = $1::uuid
  AND status = 'Validating'
  AND container_id = $2
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(
		ctx,
		updateSQL,
		jobID,
		expectedSentinel,
		nextStatus,
		failClass,
		errMsg,
		finishedAt.UTC(),
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrInvalidTransition
		}
		return Job{}, mapWriteErr("clear pre-launch sentinel", err)
	}
	return updated, nil
}

// MarkDispatchOutcomeUnknownTx transitions a reserved Validating job to Failed with
// failure_classification='worker_crash' while preserving container_id sentinel intact
// so recovery/retry logic never misclassifies outcome-unknown jobs as zero-contact.
func (r *Repository) MarkDispatchOutcomeUnknownTx(
	ctx context.Context,
	tx *sql.Tx,
	jobID string,
	expectedSentinel string,
	errMsg string,
	finishedAt time.Time,
) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}

	const updateSQL = `
UPDATE execution_jobs
SET status = 'Failed',
    failure_classification = 'worker_crash',
    error_message = $3,
    finished_at = $4
WHERE id = $1::uuid
  AND status = 'Validating'
  AND container_id = $2
RETURNING` + executionJobColumns

	updated, err := scanExecutionJob(tx.QueryRowContext(
		ctx,
		updateSQL,
		jobID,
		expectedSentinel,
		errMsg,
		finishedAt.UTC(),
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrInvalidTransition
		}
		return Job{}, mapWriteErr("mark dispatch outcome unknown", err)
	}
	return updated, nil
}

// IsJobActive reports whether execution jobID is currently in a non-terminal state.
func (r *Repository) IsJobActive(ctx context.Context, jobID string) (bool, error) {
	normID, ok := project.NormalizeUUID(jobID)
	if !ok {
		return false, ErrValidation
	}
	var active bool
	if err := r.db.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM execution_jobs
    WHERE id = $1::uuid
      AND status IN ('Queued', 'Validating', 'Running', 'Collecting', 'Analyzing')
)`, normID).Scan(&active); err != nil {
		return false, fmt.Errorf("check execution job active: %w", err)
	}
	return active, nil
}

// GetExecutionOwnerID resolves the owning user UUID (projects.created_by) for executionID.
func (r *Repository) GetExecutionOwnerID(ctx context.Context, executionID string) (string, error) {
	normID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return "", ErrValidation
	}
	var ownerID string
	if err := r.db.QueryRowContext(ctx, `
SELECT p.created_by::text
FROM execution_jobs ej
JOIN projects p ON p.id = ej.project_id
WHERE ej.id = $1::uuid`, normID).Scan(&ownerID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lookup execution owner: %w", err)
	}
	return ownerID, nil
}

// ListForOwner lists paginated execution jobs belonging to projects owned by ownerID.
func (r *Repository) ListForOwner(ctx context.Context, ownerID string, filter ListFilter) (ListResult, error) {
	normOwner, ok := project.NormalizeUUID(ownerID)
	if !ok {
		return ListResult{}, ErrValidation
	}

	var projParam, modParam, statusParam sql.NullString
	if filter.ProjectID != nil {
		projParam = sql.NullString{String: *filter.ProjectID, Valid: true}
	}
	if filter.Module != nil {
		modParam = sql.NullString{String: *filter.Module, Valid: true}
	}
	if filter.Status != nil {
		statusParam = sql.NullString{String: *filter.Status, Valid: true}
	}

	var total int
	if err := r.db.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM execution_jobs ej
JOIN projects p ON p.id = ej.project_id
WHERE p.created_by = $1::uuid
  AND ($2::uuid IS NULL OR ej.project_id = $2::uuid)
  AND ($3::text IS NULL OR ej.module = $3::text)
  AND ($4::text IS NULL OR ej.status = $4::text)`,
		normOwner, projParam, modParam, statusParam,
	).Scan(&total); err != nil {
		return ListResult{}, fmt.Errorf("count execution jobs: %w", err)
	}

	offset := (filter.Page - 1) * filter.Limit
	rows, err := r.db.QueryContext(ctx, `
SELECT
    ej.id::text,
    ej.parent_execution_id::text,
    ej.attempt_number,
    ej.idempotency_key::text,
    ej.project_id::text,
    ej.test_plan_id::text,
    ej.approval_id::text,
    ej.verified_plan_hash,
    ej.target_contacted,
    ej.module,
    ej.worker_type,
    ej.status,
    ej.container_id,
    ej.worker_id,
    ej.last_heartbeat_at,
    ej.failure_classification,
    ej.frozen_test_cases,
    ej.timeout_seconds,
    ej.resource_limits,
    ej.error_message,
    ej.triggered_by::text,
    ej.queued_at,
    ej.started_at,
    ej.finished_at
FROM execution_jobs ej
JOIN projects p ON p.id = ej.project_id
WHERE p.created_by = $1::uuid
  AND ($2::uuid IS NULL OR ej.project_id = $2::uuid)
  AND ($3::text IS NULL OR ej.module = $3::text)
  AND ($4::text IS NULL OR ej.status = $4::text)
ORDER BY ej.queued_at DESC, ej.id DESC
LIMIT $5 OFFSET $6`,
		normOwner, projParam, modParam, statusParam, filter.Limit, offset,
	)
	if err != nil {
		return ListResult{}, fmt.Errorf("list execution jobs: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	items := make([]Job, 0)
	for rows.Next() {
		job, scanErr := scanExecutionJob(rows)
		if scanErr != nil {
			return ListResult{}, scanErr
		}
		items = append(items, job.SanitizedForAPI())
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate execution jobs: %w", err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = (total + filter.Limit - 1) / filter.Limit
	}
	return ListResult{
		Items: items,
		Pagination: Pagination{
			Page:       filter.Page,
			Limit:      filter.Limit,
			TotalItems: total,
			TotalPages: totalPages,
		},
	}, nil
}

// GetDetailForOwner loads one execution job plus its optional execution_results row in a single query.
func (r *Repository) GetDetailForOwner(ctx context.Context, ownerID, executionID string) (Detail, error) {
	normOwner, ok := project.NormalizeUUID(ownerID)
	if !ok {
		return Detail{}, ErrValidation
	}
	normExec, ok := project.NormalizeUUID(executionID)
	if !ok {
		return Detail{}, ErrValidation
	}

	const querySQL = `
SELECT
    ej.id::text,
    ej.parent_execution_id::text,
    ej.attempt_number,
    ej.idempotency_key::text,
    ej.project_id::text,
    ej.test_plan_id::text,
    ej.approval_id::text,
    ej.verified_plan_hash,
    ej.target_contacted,
    ej.module,
    ej.worker_type,
    ej.status,
    ej.container_id,
    ej.worker_id,
    ej.last_heartbeat_at,
    ej.failure_classification,
    ej.frozen_test_cases,
    ej.timeout_seconds,
    ej.resource_limits,
    ej.error_message,
    ej.triggered_by::text,
    ej.queued_at,
    ej.started_at,
    ej.finished_at,
    p.created_by::text,
    er.id::text,
    er.execution_job_id::text,
    er.outcome,
    er.summary_metrics,
    er.ai_analysis_session_id::text,
    er.ai_summary,
    er.duration_ms,
    er.created_at
FROM execution_jobs ej
JOIN projects p ON p.id = ej.project_id
LEFT JOIN execution_results er ON er.execution_job_id = ej.id AND er.project_id = ej.project_id
WHERE ej.id = $1::uuid`

	var job Job
	var parentID, idempKey, containerID, workerID, failureClass, errMsg sql.NullString
	var lastHB, startedAt, finishedAt sql.NullTime
	var frozenRaw, limitsRaw []byte
	var actualOwner string
	var resID, resJobID, resOutcome, resAISession, resAISummary sql.NullString
	var resMetrics []byte
	var resDuration sql.NullInt64
	var resCreated sql.NullTime

	err := r.db.QueryRowContext(ctx, querySQL, normExec).Scan(
		&job.ID,
		&parentID,
		&job.AttemptNumber,
		&idempKey,
		&job.ProjectID,
		&job.TestPlanID,
		&job.ApprovalID,
		&job.VerifiedPlanHash,
		&job.TargetContacted,
		&job.Module,
		&job.WorkerType,
		&job.Status,
		&containerID,
		&workerID,
		&lastHB,
		&failureClass,
		&frozenRaw,
		&job.TimeoutSeconds,
		&limitsRaw,
		&errMsg,
		&job.TriggeredBy,
		&job.QueuedAt,
		&startedAt,
		&finishedAt,
		&actualOwner,
		&resID,
		&resJobID,
		&resOutcome,
		&resMetrics,
		&resAISession,
		&resAISummary,
		&resDuration,
		&resCreated,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Detail{}, ErrNotFound
		}
		return Detail{}, fmt.Errorf("get execution detail: %w", err)
	}
	if actualOwner != normOwner {
		return Detail{}, ErrForbidden
	}

	if parentID.Valid {
		job.ParentExecutionID = &parentID.String
	}
	if idempKey.Valid {
		job.IdempotencyKey = &idempKey.String
	}
	if containerID.Valid {
		job.ContainerID = &containerID.String
	}
	if workerID.Valid {
		job.WorkerID = &workerID.String
	}
	if failureClass.Valid {
		job.FailureClassification = &failureClass.String
	}
	if errMsg.Valid {
		job.ErrorMessage = &errMsg.String
	}
	if lastHB.Valid {
		t := lastHB.Time.UTC()
		job.LastHeartbeatAt = &t
	}
	if startedAt.Valid {
		t := startedAt.Time.UTC()
		job.StartedAt = &t
	}
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		job.FinishedAt = &t
	}
	job.QueuedAt = job.QueuedAt.UTC()
	if len(frozenRaw) == 0 {
		job.FrozenTestCases = json.RawMessage(`[]`)
	} else {
		job.FrozenTestCases = json.RawMessage(frozenRaw)
	}
	if len(limitsRaw) == 0 {
		job.ResourceLimits = json.RawMessage(`{}`)
	} else {
		job.ResourceLimits = json.RawMessage(limitsRaw)
	}

	detail := Detail{Job: job.SanitizedForAPI()}
	if resID.Valid {
		metrics := json.RawMessage(`{}`)
		if len(resMetrics) > 0 {
			metrics = json.RawMessage(resMetrics)
		}
		var aiSess *string
		if resAISession.Valid {
			aiSess = &resAISession.String
		}
		detail.Result = &ResultSummary{
			ID:                  resID.String,
			ExecutionJobID:      resJobID.String,
			Outcome:             resOutcome.String,
			SummaryMetrics:      metrics,
			AIAnalysisSessionID: aiSess,
			AISummary:           resAISummary.String,
			DurationMs:          resDuration.Int64,
			CreatedAt:           resCreated.Time.UTC(),
		}
	}
	return detail, nil
}

// GetByApprovalAndIdempotencyKeyTx checks whether an execution job already exists for (approvalID, idempotencyKey).
func (r *Repository) GetByApprovalAndIdempotencyKeyTx(ctx context.Context, tx *sql.Tx, approvalID, idempotencyKey string) (Job, bool, error) {
	if tx == nil {
		return Job{}, false, ErrNilTx
	}
	const querySQL = `
SELECT` + executionJobColumns + `
FROM execution_jobs
WHERE approval_id = $1::uuid
  AND idempotency_key = $2::uuid
LIMIT 1`
	job, err := scanExecutionJob(tx.QueryRowContext(ctx, querySQL, approvalID, idempotencyKey))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, false, nil
		}
		return Job{}, false, fmt.Errorf("lookup idempotent execution job: %w", err)
	}
	return job, true, nil
}

// HasChildRetryTx reports whether a retry child job already exists for parentExecutionID.
func (r *Repository) HasChildRetryTx(ctx context.Context, tx *sql.Tx, parentExecutionID string) (bool, error) {
	if tx == nil {
		return false, ErrNilTx
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM execution_jobs WHERE parent_execution_id = $1::uuid)`, parentExecutionID).Scan(&exists); err != nil {
		return false, fmt.Errorf("check child retry existence: %w", err)
	}
	return exists, nil
}

func scanExecutionJob(s rowScanner) (Job, error) {
	var job Job
	var parentID, idempKey, containerID, workerID, failureClass, errMsg sql.NullString
	var lastHB, startedAt, finishedAt sql.NullTime
	var frozenRaw, limitsRaw []byte

	err := s.Scan(
		&job.ID,
		&parentID,
		&job.AttemptNumber,
		&idempKey,
		&job.ProjectID,
		&job.TestPlanID,
		&job.ApprovalID,
		&job.VerifiedPlanHash,
		&job.TargetContacted,
		&job.Module,
		&job.WorkerType,
		&job.Status,
		&containerID,
		&workerID,
		&lastHB,
		&failureClass,
		&frozenRaw,
		&job.TimeoutSeconds,
		&limitsRaw,
		&errMsg,
		&job.TriggeredBy,
		&job.QueuedAt,
		&startedAt,
		&finishedAt,
	)
	if err != nil {
		return Job{}, err
	}

	if parentID.Valid {
		job.ParentExecutionID = &parentID.String
	}
	if idempKey.Valid {
		job.IdempotencyKey = &idempKey.String
	}
	if containerID.Valid {
		job.ContainerID = &containerID.String
	}
	if workerID.Valid {
		job.WorkerID = &workerID.String
	}
	if failureClass.Valid {
		job.FailureClassification = &failureClass.String
	}
	if errMsg.Valid {
		job.ErrorMessage = &errMsg.String
	}
	if lastHB.Valid {
		t := lastHB.Time.UTC()
		job.LastHeartbeatAt = &t
	}
	if startedAt.Valid {
		t := startedAt.Time.UTC()
		job.StartedAt = &t
	}
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		job.FinishedAt = &t
	}
	job.QueuedAt = job.QueuedAt.UTC()

	if len(frozenRaw) == 0 {
		job.FrozenTestCases = json.RawMessage(`[]`)
	} else {
		job.FrozenTestCases = json.RawMessage(frozenRaw)
	}
	if len(limitsRaw) == 0 {
		job.ResourceLimits = json.RawMessage(`{}`)
	} else {
		job.ResourceLimits = json.RawMessage(limitsRaw)
	}
	return job, nil
}

func mapWriteErr(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501":
			if strings.Contains(strings.ToLower(pgErr.Message), "target_contacted") {
				return fmt.Errorf("%w: %s", ErrTargetContactedMonotonic, pgErr.Message)
			}
			return fmt.Errorf("%w: %s", ErrInvalidTransition, pgErr.Message)
		case "23503":
			return fmt.Errorf("%w: %s", ErrValidation, pgErr.Message)
		case "23505", "23514":
			return fmt.Errorf("%w: %s", ErrInvalidTransition, pgErr.Message)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}
