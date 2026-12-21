package execution

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// SecretOwnership defines which component is responsible for calling MaterializedSecrets.Cleanup().
type SecretOwnership string

const (
	// SecretOwnershipOrchestrator means secrets were copied/consumed synchronously inside Dispatch
	// and the orchestrator cleans up host staged files immediately upon Dispatch completion.
	SecretOwnershipOrchestrator SecretOwnership = "orchestrator"

	// SecretOwnershipTransferred means an asynchronous worker container retains read-only access
	// to HostDir; cleanup ownership transfers to DispatchResult.SecretCleanup until container exit/kill.
	SecretOwnershipTransferred SecretOwnership = "transferred"
)

// DispatchInput bundles a Dual Gate #2-verified job spec and materialized read-only secret paths.
type DispatchInput struct {
	Job                 Job
	Spec                JobSpec
	MaterializedSecrets *MaterializedSecrets
}

// DispatchResult captures worker launch metadata and explicit secret cleanup ownership.
type DispatchResult struct {
	WorkerID        string
	ContainerID     string
	DispatchedAt    time.Time
	SecretOwnership SecretOwnership
	SecretCleanup   func() error `json:"-"`
}

// DispatchUnknownOutcomeError reports a failure where Dispatcher.Dispatch may have launched
// a container, leaving the durable reservation sentinel intact and blocking automatic retry.
type DispatchUnknownOutcomeError struct {
	JobID         string
	DBPersisted   bool
	SecretCleanup func() error
	Cause         error
}

func (e *DispatchUnknownOutcomeError) Error() string {
	return fmt.Sprintf("execution %s dispatch outcome unknown (db_persisted=%v): %v", e.JobID, e.DBPersisted, e.Cause)
}

func (e *DispatchUnknownOutcomeError) Unwrap() error {
	return ErrDispatchOutcomeUnknown
}

// Dispatcher abstracts ephemeral isolated worker launch behind Dual Gate #2 and SecretMaterializer.
type Dispatcher interface {
	Dispatch(ctx context.Context, in DispatchInput) (DispatchResult, error)
}

// DispatchOrchestrator coordinates Dual Gate #2 verification, durable PostgreSQL pre-dispatch
// reservation, Vault secret materialization, JobSpec construction, and outcome-unknown recovery.
type DispatchOrchestrator struct {
	db           *sql.DB
	repo         *Repository
	audit        AuditRecorder
	materializer SecretMaterializer
	specOpts     JobSpecBuildOptions
	broker       *EventBroker
	nowFn        func() time.Time
	txTimeout    time.Duration
}

// DispatchOption customizes DispatchOrchestrator configuration.
type DispatchOption func(*DispatchOrchestrator)

// WithDispatchClock overrides the UTC clock used during Dual Gate #2 and transitions.
func WithDispatchClock(fn func() time.Time) DispatchOption {
	return func(o *DispatchOrchestrator) {
		if fn != nil {
			o.nowFn = fn
		}
	}
}

// WithDispatchTxTimeout overrides the transaction timeout for dispatch DB commits.
func WithDispatchTxTimeout(d time.Duration) DispatchOption {
	return func(o *DispatchOrchestrator) {
		if d > 0 {
			o.txTimeout = d
		}
	}
}

// WithJobSpecBuildOptions sets default runtime/proxy options passed to BuildJobSpec.
func WithJobSpecBuildOptions(opts JobSpecBuildOptions) DispatchOption {
	return func(o *DispatchOrchestrator) {
		o.specOpts = opts
	}
}

// WithDispatchEventBroker wires a shared EventBroker for post-commit Running and failure events.
func WithDispatchEventBroker(broker *EventBroker) DispatchOption {
	return func(o *DispatchOrchestrator) {
		if broker != nil {
			o.broker = broker
		}
	}
}

// NewDispatchOrchestrator builds a DispatchOrchestrator enforcing Dual Gate #2, durable PG
// reservation, and secret cleanup ownership.
func NewDispatchOrchestrator(
	db *sql.DB,
	repo *Repository,
	audit AuditRecorder,
	materializer SecretMaterializer,
	opts ...DispatchOption,
) (*DispatchOrchestrator, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("execution: repository must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	if materializer == nil {
		return nil, fmt.Errorf("%w: secret materializer must not be nil", ErrValidation)
	}

	o := &DispatchOrchestrator{
		db:           db,
		repo:         repo,
		audit:        audit,
		materializer: materializer,
		nowFn:        func() time.Time { return time.Now().UTC() },
		txTimeout:    DefaultTxTimeout,
	}
	if fm, ok := materializer.(*FileSecretMaterializer); ok {
		fm.attachAuditIfUnset(audit)
	}
	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}
	return o, nil
}

// PrepareAndDispatch executes the hardened pre-dispatch and dispatch workflow:
//  1. Atomically verify Dual Gate #2 AND persist durable container_id='dispatching:<nonce>' in PostgreSQL
//  2. Materialize Vault secrets to 0400 tmpfs staging
//  3. Build job-spec.v1 from verified snapshot + frozen_test_cases
//  4. Verify ctx.Err() before launch; if cancelled/timed out, clear sentinel & fail cleanly
//  5. Invoke dispatcher.Dispatch(ctx, input)
//  6. Replace caller's sentinel with actual ContainerID and transition Validating -> Running
//
// Secret cleanup ownership only transfers when Dispatcher explicitly declares
// SecretOwnershipTransferred. All pre-transfer failure paths clean up secrets immediately, and
// unknown-outcome failures retain the sentinel in DB and emit execution.dispatch_outcome_unknown.
func (o *DispatchOrchestrator) PrepareAndDispatch(
	ctx context.Context,
	jobID string,
	workerID string,
	dispatcher Dispatcher,
) (Job, DispatchResult, error) {
	if dispatcher == nil {
		return Job{}, DispatchResult{}, fmt.Errorf("%w: dispatcher must not be nil", ErrValidation)
	}
	normJobID, ok := project.NormalizeUUID(jobID)
	if !ok {
		return Job{}, DispatchResult{}, ErrValidation
	}
	normWorker, err := NormalizeWorkerID(workerID)
	if err != nil {
		return Job{}, DispatchResult{}, err
	}

	sentinel, err := NewDispatchSentinel()
	if err != nil {
		return Job{}, DispatchResult{}, err
	}

	verified, err := o.runDualGateAndReserve(ctx, normJobID, normWorker, sentinel)
	if err != nil {
		return Job{}, DispatchResult{}, err
	}

	var matSecrets *MaterializedSecrets
	ownershipTransferred := false
	defer func() {
		if !ownershipTransferred && matSecrets != nil {
			_ = matSecrets.Cleanup()
		}
	}()

	matSecrets, err = o.materializer.Materialize(ctx, verified)
	if err != nil {
		_ = o.clearPreLaunchFail(normJobID, sentinel, StatusFailed, FailureInfraStartup, "secret materialization failed before launch", "execution.secret_materialization_failed")
		return Job{}, DispatchResult{}, err
	}

	buildOpts := o.specOpts
	if matSecrets.AuthSecretFile != nil {
		buildOpts.AuthSecretFile = *matSecrets.AuthSecretFile
	}
	if matSecrets.ProxyTokenFile != nil {
		buildOpts.ProxyTokenFile = *matSecrets.ProxyTokenFile
	}
	if verified.Job.Module == ModuleExploration && buildOpts.DiscoveryContext == nil {
		if rawDM, ok := verified.Snapshot.Plan.Parameters["discovery_mode"].(string); ok && strings.TrimSpace(rawDM) == "comprehensive_dom_ax" {
			var expID, tgtID string
			var invGen int64
			if qErr := o.db.QueryRowContext(ctx, `
				SELECT id::text, target_id::text, inventory_generation
				  FROM explorations
				 WHERE execution_job_id = $1::uuid AND project_id = $2::uuid`,
				verified.Job.ID, verified.Job.ProjectID,
			).Scan(&expID, &tgtID, &invGen); qErr == nil {
				authCtx := "public"
				if rawAC, ok := verified.Snapshot.Plan.Parameters["auth_context"].(string); ok && strings.TrimSpace(rawAC) != "" {
					authCtx = strings.TrimSpace(rawAC)
				}
				buildOpts.DiscoveryMode = "comprehensive_dom_ax"
				buildOpts.DiscoveryContext = &JobSpecDiscoveryContext{
					ProjectID:           verified.Job.ProjectID,
					TargetID:            tgtID,
					ExplorationID:       expID,
					InventoryGeneration: invGen,
					AuthContext:         authCtx,
				}
				if rawBudget, ok := verified.Snapshot.Plan.Parameters["discovery_budget"].(map[string]any); ok {
					buildOpts.DiscoveryBudget = rawBudget
				}
			}
		}
	}
	spec, err := BuildJobSpec(verified, buildOpts)
	if err != nil {
		_ = o.clearPreLaunchFail(normJobID, sentinel, StatusFailed, FailureInfraStartup, "failed to construct job spec before launch", "execution.job_spec_build_failed")
		return Job{}, DispatchResult{}, err
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		o.clearPreLaunchContextAbort(normJobID, sentinel, ctxErr)
		return Job{}, DispatchResult{}, ctxErr
	}

	dispRes, err := dispatcher.Dispatch(ctx, DispatchInput{
		Job:                 verified.Job.SanitizedForAPI(),
		Spec:                spec,
		MaterializedSecrets: matSecrets,
	})
	if err != nil {
		if errors.Is(err, ErrDispatchBeforeLaunch) {
			_ = o.clearPreLaunchFail(normJobID, sentinel, StatusFailed, FailureInfraStartup, "worker dispatch rejected prior to container creation", "execution.dispatch_failed")
			return Job{}, DispatchResult{}, fmt.Errorf("%w: %w", ErrDispatchFailed, err)
		}
		persisted := o.recordDispatchOutcomeUnknown(normJobID, verified.Job.ProjectID, verified.Job.ApprovalID, normWorker, sentinel, "dispatch_call", "worker dispatch failed with unknown container launch outcome")
		return Job{}, DispatchResult{}, &DispatchUnknownOutcomeError{
			JobID:       normJobID,
			DBPersisted: persisted,
			Cause:       err,
		}
	}

	trimmedCID := strings.TrimSpace(dispRes.ContainerID)
	if trimmedCID == "" || len(trimmedCID) > 128 || strings.HasPrefix(trimmedCID, DispatchSentinelPrefix) {
		persisted := o.recordDispatchOutcomeUnknown(normJobID, verified.Job.ProjectID, verified.Job.ApprovalID, normWorker, sentinel, "invalid_dispatch_result", "dispatcher returned empty or invalid container identifier")
		return Job{}, DispatchResult{}, &DispatchUnknownOutcomeError{
			JobID:       normJobID,
			DBPersisted: persisted,
			Cause:       fmt.Errorf("%w: invalid ContainerID returned by dispatcher", ErrValidation),
		}
	}
	dispRes.ContainerID = trimmedCID

	switch dispRes.SecretOwnership {
	case SecretOwnershipOrchestrator:
		// Orchestrator retains cleanup ownership via defer upon return.
	case SecretOwnershipTransferred:
		ownershipTransferred = true
		dispRes.SecretCleanup = matSecrets.Cleanup
	default:
		persisted := o.recordDispatchOutcomeUnknown(normJobID, verified.Job.ProjectID, verified.Job.ApprovalID, normWorker, sentinel, "invalid_secret_ownership", "dispatcher omitted explicit secret cleanup ownership")
		return Job{}, DispatchResult{}, &DispatchUnknownOutcomeError{
			JobID:       normJobID,
			DBPersisted: persisted,
			Cause:       fmt.Errorf("%w: invalid secret ownership declaration %q", ErrValidation, dispRes.SecretOwnership),
		}
	}

	runningJob, err := o.markDispatchedRunning(normJobID, normWorker, sentinel, dispRes)
	if err != nil {
		persisted := o.recordDispatchOutcomeUnknown(normJobID, verified.Job.ProjectID, verified.Job.ApprovalID, normWorker, sentinel, "post_dispatch_commit", "worker dispatch succeeded but database Running commit failed")
		var cleanupHandle func() error
		if ownershipTransferred && matSecrets != nil {
			cleanupHandle = matSecrets.Cleanup
		}
		return Job{}, DispatchResult{}, &DispatchUnknownOutcomeError{
			JobID:         normJobID,
			DBPersisted:   persisted,
			SecretCleanup: cleanupHandle,
			Cause:         err,
		}
	}

	if dispRes.SecretOwnership == SecretOwnershipOrchestrator && matSecrets != nil {
		_ = matSecrets.Cleanup()
	}

	return runningJob, dispRes, nil
}

func (o *DispatchOrchestrator) runDualGateAndReserve(
	ctx context.Context,
	jobID string,
	workerID string,
	sentinel string,
) (VerifiedExecutionContext, error) {
	txCtx, cancel := o.boundedTxCtx(ctx)
	defer cancel()

	tx, err := o.db.BeginTx(txCtx, nil)
	if err != nil {
		return VerifiedExecutionContext{}, fmt.Errorf("begin dual gate reservation tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	cur, err := o.repo.LockForUpdateTx(txCtx, tx, jobID)
	if err != nil {
		return VerifiedExecutionContext{}, err
	}
	if cur.ContainerID != nil {
		return VerifiedExecutionContext{}, ErrDoubleDispatch
	}
	if IsTerminal(cur.Status) {
		return VerifiedExecutionContext{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, cur.Status)
	}
	if cur.Status != StatusValidating {
		if cur.Status == StatusRunning || cur.Status == StatusCollecting || cur.Status == StatusAnalyzing {
			return VerifiedExecutionContext{}, ErrDoubleDispatch
		}
		return VerifiedExecutionContext{}, fmt.Errorf("%w: expected status Validating prior to dispatch, got %q", ErrInvalidTransition, cur.Status)
	}
	if cur.WorkerID == nil || *cur.WorkerID != workerID {
		return VerifiedExecutionContext{}, ErrWorkerMismatch
	}

	verified, failClass, gateErr := VerifyDualGateTx(txCtx, tx, o.repo, cur, o.nowFn().UTC())
	if gateErr == nil && verified.IsAutoRegistration() {
		discovery, dErr := LoadAutoRegistrationDiscoveryTx(
			txCtx, tx,
			verified.Job.ProjectID,
			verified.Snapshot.Target.ID,
			verified.Snapshot.Target.CanonicalURL,
			verified.Snapshot.Scope,
			verified.Snapshot.Plan.Parameters,
		)
		if dErr != nil {
			failClass = FailureScopeViolation
			gateErr = dErr
		} else if cErr := CheckAutoRegistrationDuplicatePlanConflictTx(txCtx, tx, verified.Snapshot.Target.ID, verified.Snapshot.Plan.Parameters); cErr != nil {
			failClass = FailureScopeViolation
			gateErr = cErr
		} else {
			verified.RegistrationDiscovery = &discovery
		}
	}
	if gateErr != nil {
		sanitizedMsg := "pre-dispatch dual gate verification failed"
		if errors.Is(gateErr, ErrScopeViolation) {
			sanitizedMsg = "pre-dispatch target authorization or scope verification failed"
		} else if errors.Is(gateErr, ErrApprovalExpired) {
			sanitizedMsg = "pre-dispatch approval TTL expired"
		}
		if trans, tErr := Transition(cur, StatusFailed, TransitionOptions{
			FailureClassification: &failClass,
			ErrorMessage:          &sanitizedMsg,
			Reason:                "dual_gate_rejected",
		}, o.nowFn().UTC()); tErr == nil {
			if persisted, pErr := o.repo.PersistTransitionTx(txCtx, tx, cur.Status, trans.Job); pErr == nil {
				if persisted.Module == ModuleExploration {
					_ = exploration.MarkFailedTx(txCtx, tx, persisted.ProjectID, persisted.ID, sanitizedMsg, o.nowFn().UTC())
				}
				_ = o.recordAuditTx(txCtx, tx, AuditEventSpec{
					EventType:  "execution.dual_gate_rejected",
					EntityType: "execution_jobs",
					EntityID:   cur.ID,
					ProjectID:  cur.ProjectID,
					Metadata: map[string]any{
						"approval_id":            cur.ApprovalID,
						"verified_plan_hash":     cur.VerifiedPlanHash,
						"failure_classification": failClass,
						"reason":                 sanitizedMsg,
					},
				})
				if tx.Commit() == nil {
					o.broker.PublishStatus(persisted, nil, "")
				}
			}
		}
		return VerifiedExecutionContext{}, gateErr
	}

	reservedJob, err := o.repo.ReservePreDispatchTx(txCtx, tx, cur.ID, workerID, sentinel)
	if err != nil {
		return VerifiedExecutionContext{}, err
	}
	verified.Job = reservedJob

	if err := o.recordAuditTx(txCtx, tx, AuditEventSpec{
		EventType:  "execution.dual_gate_verified",
		EntityType: "execution_jobs",
		EntityID:   cur.ID,
		ProjectID:  cur.ProjectID,
		Metadata: map[string]any{
			"approval_id":         cur.ApprovalID,
			"test_plan_id":        cur.TestPlanID,
			"verified_plan_hash":  cur.VerifiedPlanHash,
			"worker_id":           workerID,
			"attempt_number":      cur.AttemptNumber,
			"pre_dispatch_locked": true,
		},
	}); err != nil {
		return VerifiedExecutionContext{}, err
	}

	if err := tx.Commit(); err != nil {
		return VerifiedExecutionContext{}, fmt.Errorf("commit dual gate reservation tx: %w", err)
	}
	return verified, nil
}

func (o *DispatchOrchestrator) markDispatchedRunning(
	jobID string,
	workerID string,
	expectedSentinel string,
	disp DispatchResult,
) (Job, error) {
	txCtx, cancel := context.WithTimeout(context.Background(), o.txTimeout)
	defer cancel()

	tx, err := o.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin mark dispatched running tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	updated, err := o.repo.MarkDispatchedRunningTx(txCtx, tx, jobID, workerID, expectedSentinel, disp.ContainerID)
	if err != nil {
		return Job{}, err
	}

	if updated.Module == ModuleExploration {
		if expErr := exploration.MarkRunningTx(txCtx, tx, updated.ProjectID, updated.ID, o.nowFn().UTC()); expErr != nil {
			return Job{}, expErr
		}
	}

	if err := o.recordAuditTx(txCtx, tx, AuditEventSpec{
		EventType:  "execution.running",
		EntityType: "execution_jobs",
		EntityID:   updated.ID,
		ProjectID:  updated.ProjectID,
		Metadata: map[string]any{
			"test_plan_id":       updated.TestPlanID,
			"approval_id":        updated.ApprovalID,
			"attempt_number":     updated.AttemptNumber,
			"verified_plan_hash": updated.VerifiedPlanHash,
			"previous_status":    StatusValidating,
			"status":             StatusRunning,
			"worker_id":          workerID,
			"container_id":       disp.ContainerID,
			"secret_ownership":   string(disp.SecretOwnership),
			"target_contacted":   updated.TargetContacted,
		},
	}); err != nil {
		return Job{}, err
	}

	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit mark dispatched running tx: %w", err)
	}
	o.broker.PublishStatus(updated, nil, "")
	return updated, nil
}

func (o *DispatchOrchestrator) clearPreLaunchFail(
	jobID string,
	expectedSentinel string,
	nextStatus string,
	failClass string,
	safeErrMsg string,
	auditEvent string,
) error {
	txCtx, cancel := context.WithTimeout(context.Background(), o.txTimeout)
	defer cancel()

	tx, err := o.db.BeginTx(txCtx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	updated, err := o.repo.ClearPreLaunchSentinelAndTerminateTx(txCtx, tx, jobID, expectedSentinel, nextStatus, failClass, safeErrMsg, o.nowFn().UTC())
	if err != nil {
		return err
	}

	if updated.Module == ModuleExploration {
		if expErr := exploration.MarkFailedTx(txCtx, tx, updated.ProjectID, updated.ID, safeErrMsg, o.nowFn().UTC()); expErr != nil {
			return expErr
		}
	}
	if updated.Module == ModuleAutomation {
		if arErr := MarkAutoRegPendingBlockedTx(txCtx, tx, o.audit, updated.ProjectID, updated.ID, safeErrMsg); arErr != nil {
			return arErr
		}
	}

	_ = o.recordAuditTx(txCtx, tx, AuditEventSpec{
		EventType:  auditEvent,
		EntityType: "execution_jobs",
		EntityID:   updated.ID,
		ProjectID:  updated.ProjectID,
		Metadata: map[string]any{
			"approval_id":            updated.ApprovalID,
			"failure_classification": failClass,
			"status":                 updated.Status,
			"target_contacted":       updated.TargetContacted,
			"reason":                 safeErrMsg,
		},
	})
	if err := tx.Commit(); err != nil {
		return err
	}
	o.broker.PublishStatus(updated, nil, "")
	return nil
}

func (o *DispatchOrchestrator) clearPreLaunchContextAbort(jobID, expectedSentinel string, ctxErr error) {
	nextStatus := StatusCancelled
	fc := FailureCancelled
	msg := "dispatch cancelled prior to container launch"
	auditEvent := "execution.cancelled"
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		nextStatus = StatusTimedOut
		fc = FailureTimeout
		msg = "dispatch deadline exceeded prior to container launch"
		auditEvent = "execution.timed_out"
	}
	_ = o.clearPreLaunchFail(jobID, expectedSentinel, nextStatus, fc, msg, auditEvent)
}

func (o *DispatchOrchestrator) recordDispatchOutcomeUnknown(
	jobID string,
	projectID string,
	approvalID string,
	workerID string,
	expectedSentinel string,
	phase string,
	safeErrMsg string,
) bool {
	txCtx, cancel := context.WithTimeout(context.Background(), o.txTimeout)
	defer cancel()

	tx, err := o.db.BeginTx(txCtx, nil)
	if err != nil {
		return false
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Preserve container_id sentinel intentionally and mark Failed + worker_crash so auto-retry is blocked.
	updated, err := o.repo.MarkDispatchOutcomeUnknownTx(txCtx, tx, jobID, expectedSentinel, safeErrMsg, o.nowFn().UTC())
	if err != nil {
		return false
	}

	if updated.Module == ModuleExploration {
		if expErr := exploration.MarkFailedTx(txCtx, tx, updated.ProjectID, updated.ID, safeErrMsg, o.nowFn().UTC()); expErr != nil {
			return false
		}
	}
	if updated.Module == ModuleAutomation {
		if arErr := MarkAutoRegPendingBlockedTx(txCtx, tx, o.audit, updated.ProjectID, updated.ID, safeErrMsg); arErr != nil {
			return false
		}
	}

	if err := o.recordAuditTx(txCtx, tx, AuditEventSpec{
		EventType:  "execution.dispatch_outcome_unknown",
		EntityType: "execution_jobs",
		EntityID:   updated.ID,
		ProjectID:  projectID,
		Metadata: map[string]any{
			"approval_id":              approvalID,
			"worker_id":                workerID,
			"previous_status":          StatusValidating,
			"status":                   updated.Status,
			"failure_classification":   FailureWorkerCrash,
			"dispatch_outcome_unknown": true,
			"reservation_retained":     true,
			"phase":                    phase,
			"reason":                   safeErrMsg,
		},
	}); err != nil {
		return false
	}

	if err := tx.Commit(); err != nil {
		return false
	}
	o.broker.PublishStatus(updated, nil, phase)
	return true
}

func (o *DispatchOrchestrator) boundedTxCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline || o.txTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, o.txTimeout)
}

func (o *DispatchOrchestrator) recordAuditTx(ctx context.Context, tx *sql.Tx, spec AuditEventSpec) error {
	projID := spec.ProjectID
	if _, err := o.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    spec.ActorID,
		EventType:  spec.EventType,
		EntityType: spec.EntityType,
		EntityID:   spec.EntityID,
		ProjectID:  &projID,
		Metadata:   spec.Metadata,
	}); err != nil {
		return fmt.Errorf("record %s audit log: %w", spec.EventType, err)
	}
	return nil
}
