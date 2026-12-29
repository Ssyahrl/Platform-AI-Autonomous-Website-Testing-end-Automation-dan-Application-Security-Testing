package execution

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// AuditRecorder appends immutable audit records inside an active database transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ApprovalExpirer handles idempotent expiration of overdue Approved approvals (E4-T03).
type ApprovalExpirer interface {
	ExpireOverdue(ctx context.Context) ([]string, error)
}

// RuntimeTerminator stops/removes active worker containers and revokes proxy leases cleanly.
type RuntimeTerminator interface {
	TerminateExecution(ctx context.Context, executionID string) (bool, error)
}

// ServiceOption customizes optional Service dependencies.
type ServiceOption func(*Service)

// WithNowFunc overrides the UTC wall clock used by the execution service (for deterministic testing).
func WithNowFunc(fn func() time.Time) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.nowFn = fn
		}
	}
}

// WithApprovalExpirer attaches the approval TTL sweeper delegate (typically *approval.Service).
func WithApprovalExpirer(exp ApprovalExpirer) ServiceOption {
	return func(s *Service) {
		if exp != nil {
			s.approvalExpirer = exp
		}
	}
}

// WithTxTimeout sets the per-transaction deadline enforced on queue, heartbeat, and reaper writes.
func WithTxTimeout(d time.Duration) ServiceOption {
	return func(s *Service) {
		if d > 0 {
			s.txTimeout = d
		}
	}
}

// WithRuntimeTerminator attaches a Phase 5 runtime terminator for cancellation and stale job cleanup.
func WithRuntimeTerminator(term RuntimeTerminator) ServiceOption {
	return func(s *Service) {
		if term != nil {
			s.runtimeTerminator = term
		}
	}
}

// WithEventBroker attaches a custom EventBroker instance (otherwise NewService initializes a default broker).
func WithEventBroker(broker *EventBroker) ServiceOption {
	return func(s *Service) {
		if broker != nil {
			s.broker = broker
		}
	}
}

// WithDefectService attaches a defect service used for idempotent automated defect creation on FAIL functional test executions.
func WithDefectService(dSvc *defect.Service) ServiceOption {
	return func(s *Service) {
		if dSvc != nil {
			s.defectSvc = dSvc
		}
	}
}

// WithEnqueueDeps attaches approval, plan, target, and scope dependencies needed for HTTP enqueue and retry.
func WithEnqueueDeps(
	appSvc *approval.Service,
	planRepo *plan.Repository,
	targetRepo *target.Repository,
	scopeRepo *scope.Repository,
) ServiceOption {
	return func(s *Service) {
		if appSvc != nil {
			s.approvalSvc = appSvc
			if s.approvalExpirer == nil {
				s.approvalExpirer = appSvc
			}
		}
		if planRepo != nil {
			s.planRepo = planRepo
		}
		if targetRepo != nil {
			s.targetRepo = targetRepo
		}
		if scopeRepo != nil {
			s.scopeRepo = scopeRepo
		}
	}
}

// Service coordinates transactional execution state transitions, PostgreSQL queue claiming,
// worker heartbeat tracking, approval TTL sweeping, stale job reaping, and enqueue/retry/cancel APIs.
type Service struct {
	db                *sql.DB
	repo              *Repository
	audit             AuditRecorder
	approvalExpirer   ApprovalExpirer
	approvalSvc       *approval.Service
	planRepo          *plan.Repository
	targetRepo        *target.Repository
	scopeRepo         *scope.Repository
	workerTokenIssuer *WorkerTokenIssuer
	workerTokenTTL    time.Duration
	blobStore         evidence.BlobStore
	evidenceRepo      *evidence.Repository
	defectSvc         *defect.Service
	runtimeTerminator RuntimeTerminator
	broker            *EventBroker
	maxResultBytes    int64
	maxArtifactBytes  int64
	maxArtifacts      int
	nowFn             func() time.Time
	txTimeout         time.Duration
	findingsPersistTx func(ctx context.Context, tx *sql.Tx, job Job, executionResultID string, rawItems []byte) error
	_                 sync.Mutex
}

// SetFindingsPersistHookForTest installs an optional transactional hook invoked inside
// IngestWorkerResult after evidence insert and before commit (strictly for failure/rollback tests).
func (s *Service) SetFindingsPersistHookForTest(fn func(ctx context.Context, tx *sql.Tx, job Job, executionResultID string, rawItems []byte) error) {
	s.findingsPersistTx = fn
}

// NewService constructs a Service from a PostgreSQL handle, Repository, and AuditRecorder.
func NewService(db *sql.DB, repo *Repository, audit AuditRecorder, opts ...ServiceOption) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("execution: repository must not be nil")
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	s := &Service{
		db:        db,
		repo:      repo,
		audit:     audit,
		nowFn:     func() time.Time { return time.Now().UTC() },
		txTimeout: DefaultTxTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.defectSvc == nil {
		if dRepo, err := defect.NewRepository(db); err == nil {
			if dSvc, err := defect.NewService(db, dRepo, audit); err == nil {
				s.defectSvc = dSvc
			}
		}
	}
	if s.broker == nil {
		s.broker = NewEventBroker(BrokerConfig{NowFunc: s.nowFn})
	}
	return s, nil
}

// EventBroker returns the live execution EventBroker wired into this Service.
func (s *Service) EventBroker() *EventBroker {
	if s == nil {
		return nil
	}
	return s.broker
}

// Close deterministically stops internal broker timers and closes active subscribers.
func (s *Service) Close() {
	if s != nil && s.broker != nil {
		s.broker.Close()
	}
}

// SetRuntimeTerminator wires the live runtime terminator once ExecutionManager is constructed.
func (s *Service) SetRuntimeTerminator(term RuntimeTerminator) {
	if s != nil {
		s.runtimeTerminator = term
	}
}

// Now returns the current UTC timestamp from the configured clock.
func (s *Service) Now() time.Time {
	return s.nowFn().UTC()
}

// ClaimRequest configures an atomic worker queue claim operation.
type ClaimRequest struct {
	WorkerID    string
	Modules     []string
	WorkerTypes []string
}

// ReapConfig defines heartbeat and startup grace thresholds for StaleJobReaper.
type ReapConfig struct {
	HeartbeatTimeout time.Duration
	StartupGrace     time.Duration
}

// CreateQueuedTx inserts a Queued execution job and its creation audit entry inside caller tx.
// Callers (E4-T04-D/E) remain responsible for consuming/validating approval and matching frozen_test_cases
// digest against plan_snapshot before invoking CreateQueuedTx.
func (s *Service) CreateQueuedTx(ctx context.Context, tx *sql.Tx, in CreateJobInput) (Job, error) {
	if tx == nil {
		return Job{}, ErrNilTx
	}
	job, err := s.repo.CreateTx(ctx, tx, in)
	if err != nil {
		return Job{}, err
	}
	projID := job.ProjectID
	trigBy := job.TriggeredBy
	if err := s.recordAuditTx(ctx, tx, AuditEventSpec{
		EventType:  "execution.queued",
		EntityType: "execution_jobs",
		EntityID:   job.ID,
		ProjectID:  projID,
		ActorID:    &trigBy,
		Metadata: map[string]any{
			"test_plan_id":       job.TestPlanID,
			"approval_id":        job.ApprovalID,
			"attempt_number":     job.AttemptNumber,
			"verified_plan_hash": job.VerifiedPlanHash,
			"module":             job.Module,
			"worker_type":        job.WorkerType,
			"status":             job.Status,
		},
	}); err != nil {
		return Job{}, err
	}
	return job, nil
}

// GetByID fetches an execution job by ID.
func (s *Service) GetByID(ctx context.Context, id string) (Job, error) {
	return s.repo.GetByID(ctx, id)
}

// ClaimNextJob atomically claims the next eligible Queued job using FOR UPDATE SKIP LOCKED,
// assigns req.WorkerID, transitions status to Validating, and records execution.claimed atomically.
// When no eligible queued job exists, it returns (Job{}, false, nil).
func (s *Service) ClaimNextJob(ctx context.Context, req ClaimRequest) (Job, bool, error) {
	normWorker, err := NormalizeWorkerID(req.WorkerID)
	if err != nil {
		return Job{}, false, err
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, false, fmt.Errorf("begin claim job tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	trans, err := s.repo.ClaimNextQueuedTx(txCtx, tx, normWorker, ClaimFilter{
		Modules:     req.Modules,
		WorkerTypes: req.WorkerTypes,
	}, s.Now())
	if err != nil {
		if errors.Is(err, ErrNoQueuedJobs) {
			return Job{}, false, nil
		}
		return Job{}, false, err
	}

	if err := s.recordAuditTx(txCtx, tx, trans.AuditEvent); err != nil {
		return Job{}, false, err
	}

	if err := tx.Commit(); err != nil {
		return Job{}, false, fmt.Errorf("commit claim job tx: %w", err)
	}
	s.broker.PublishStatus(trans.Job, nil, "")
	return trans.Job, true, nil
}

// HeartbeatTelemetry carries optional worker phase and status message metadata read from /work/out/heartbeat.json.
type HeartbeatTelemetry struct {
	Phase   string
	Message string
}

// RecordHeartbeat updates last_heartbeat_at for an active job owned by workerID without changing status.
// If at is zero, s.Now() is used.
func (s *Service) RecordHeartbeat(ctx context.Context, jobID, workerID string, at time.Time) (Job, error) {
	return s.RecordHeartbeatWithTelemetry(ctx, jobID, workerID, at, HeartbeatTelemetry{})
}

// RecordHeartbeatWithTelemetry commits last_heartbeat_at and publishes a sanitized heartbeat event post-commit.
func (s *Service) RecordHeartbeatWithTelemetry(
	ctx context.Context,
	jobID, workerID string,
	at time.Time,
	telemetry HeartbeatTelemetry,
) (Job, error) {
	if at.IsZero() {
		at = s.Now()
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin heartbeat tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	updated, err := s.repo.UpdateHeartbeatTx(txCtx, tx, jobID, workerID, at)
	if err != nil {
		return Job{}, err
	}

	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit heartbeat tx: %w", err)
	}
	hbTime := at.UTC()
	if updated.LastHeartbeatAt != nil {
		hbTime = updated.LastHeartbeatAt.UTC()
	}
	s.broker.PublishHeartbeat(updated.ID, updated.Status, telemetry.Phase, telemetry.Message, hbTime)
	return updated, nil
}

// Transition validates and persists an explicit execution job state change inside one transaction
// along with its immutable audit log entry.
func (s *Service) Transition(ctx context.Context, jobID, nextStatus string, opts TransitionOptions) (Job, error) {
	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin transition tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	cur, err := s.repo.LockForUpdateTx(txCtx, tx, jobID)
	if err != nil {
		return Job{}, err
	}

	trans, err := Transition(cur, nextStatus, opts, s.Now())
	if err != nil {
		return Job{}, err
	}

	updated, err := s.repo.PersistTransitionTx(txCtx, tx, cur.Status, trans.Job)
	if err != nil {
		return Job{}, err
	}

	if updated.Module == ModuleExploration {
		switch updated.Status {
		case StatusRunning:
			if expErr := exploration.MarkRunningTx(txCtx, tx, updated.ProjectID, updated.ID, s.Now()); expErr != nil {
				return Job{}, expErr
			}
		case StatusFailed, StatusTimedOut, StatusCancelled:
			errMsg := ""
			if updated.ErrorMessage != nil {
				errMsg = *updated.ErrorMessage
			}
			if expErr := exploration.MarkFailedTx(txCtx, tx, updated.ProjectID, updated.ID, errMsg, s.Now()); expErr != nil {
				return Job{}, expErr
			}
		}
	}

	if err := s.recordAuditTx(txCtx, tx, trans.AuditEvent); err != nil {
		return Job{}, err
	}

	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit transition tx: %w", err)
	}
	s.broker.PublishStatus(updated, nil, "")
	return updated, nil
}

// MarkTargetContacted atomically flips target_contacted from false to true and records an audit event.
// Re-calling on an already contacted job is idempotent.
func (s *Service) MarkTargetContacted(ctx context.Context, jobID string) (Job, error) {
	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin target_contacted tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	updated, changed, err := s.repo.MarkTargetContactedTx(txCtx, tx, jobID)
	if err != nil {
		return Job{}, err
	}
	if changed {
		if err := s.recordAuditTx(txCtx, tx, AuditEventSpec{
			EventType:  "execution.target_contacted",
			EntityType: "execution_jobs",
			EntityID:   updated.ID,
			ProjectID:  updated.ProjectID,
			Metadata: map[string]any{
				"test_plan_id":   updated.TestPlanID,
				"approval_id":    updated.ApprovalID,
				"attempt_number": updated.AttemptNumber,
				"worker_id":      updated.WorkerID,
				"status":         updated.Status,
			},
		}); err != nil {
			return Job{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit target_contacted tx: %w", err)
	}
	if changed {
		s.broker.PublishStatus(updated, nil, "")
	}
	return updated, nil
}

// SweepExpiredApprovals invokes the approval TTL sweeper cleanly and returns expired approval IDs.
// It delegates to ApprovalExpirer (E4-T03) so TTL rules, Rejected/Invalidated exclusions, and audit
// logging remain strictly governed by a single source of truth.
func (s *Service) SweepExpiredApprovals(ctx context.Context) ([]string, error) {
	if s.approvalExpirer == nil {
		return nil, ErrNilApprovalExpirer
	}
	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()
	return s.approvalExpirer.ExpireOverdue(txCtx)
}

// ReapStaleJobs locks active execution jobs exceeding HeartbeatTimeout or StartupGrace
// with FOR UPDATE SKIP LOCKED and atomically transitions them to Failed while preserving
// target_contacted and frozen_test_cases untouched. Safe and idempotent across concurrent reapers.
func (s *Service) ReapStaleJobs(ctx context.Context, cfg ReapConfig) (ReapReport, error) {
	hbTimeout := cfg.HeartbeatTimeout
	if hbTimeout <= 0 {
		hbTimeout = DefaultHeartbeatTimeout
	}
	startupGrace := cfg.StartupGrace
	if startupGrace <= 0 {
		startupGrace = DefaultStartupGrace
	}

	now := s.Now()
	hbCutoff := now.Add(-hbTimeout)
	graceCutoff := now.Add(-startupGrace)

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return ReapReport{}, fmt.Errorf("begin stale job reap tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	candidates, err := s.repo.LockStaleActiveJobsTx(txCtx, tx, hbCutoff, graceCutoff)
	if err != nil {
		return ReapReport{}, err
	}

	reaped := make([]Job, 0, len(candidates))
	for _, cur := range candidates {
		trans, ok, err := ReapStale(cur, now, hbTimeout, startupGrace)
		if err != nil {
			return ReapReport{}, err
		}
		if !ok {
			continue
		}
		updated, err := s.repo.MarkReapedFailedTx(txCtx, tx, cur.Status, trans.Job, hbCutoff, graceCutoff)
		if err != nil {
			if errors.Is(err, ErrInvalidTransition) {
				// Concurrent heartbeat refreshed lease right before update; skip cleanly.
				continue
			}
			return ReapReport{}, err
		}
		if err := s.recordAuditTx(txCtx, tx, trans.AuditEvent); err != nil {
			return ReapReport{}, err
		}
		if updated.Module == ModuleExploration {
			if expErr := exploration.MarkFailedTx(txCtx, tx, updated.ProjectID, updated.ID, "worker heartbeat expired or startup grace exceeded", now); expErr != nil {
				return ReapReport{}, expErr
			}
		}
		reaped = append(reaped, updated)
	}

	if err := tx.Commit(); err != nil {
		return ReapReport{}, fmt.Errorf("commit stale job reap tx: %w", err)
	}
	for _, job := range reaped {
		s.broker.PublishStatus(job, nil, "")
	}
	if s.runtimeTerminator != nil {
		for _, job := range reaped {
			termCtx, termCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, _ = s.runtimeTerminator.TerminateExecution(termCtx, job.ID)
			termCancel()
		}
	}
	return ReapReport{ReapedJobs: reaped}, nil
}

// NormalizePollInterval prevents aggressive database polling below MinPollInterval.
func NormalizePollInterval(interval time.Duration) (time.Duration, error) {
	if interval < MinPollInterval {
		return 0, fmt.Errorf("%w: poll interval %s must be >= %s", ErrValidation, interval, MinPollInterval)
	}
	return interval, nil
}

// RunPeriodic runs step immediately once and then on every interval tick until ctx is cancelled,
// enforcing MinPollInterval to prevent tight PostgreSQL polling loops.
func RunPeriodic(ctx context.Context, interval time.Duration, step func(context.Context) error) error {
	if step == nil {
		return fmt.Errorf("%w: periodic step function must not be nil", ErrValidation)
	}
	normInterval, err := NormalizePollInterval(interval)
	if err != nil {
		return err
	}

	if err := step(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}

	ticker := time.NewTicker(normInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := step(ctx); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
		}
	}
}

func (s *Service) withTxTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline || s.txTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, s.txTimeout)
}

func (s *Service) recordAuditTx(ctx context.Context, tx *sql.Tx, spec AuditEventSpec) error {
	projID := spec.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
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
