package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
)

// LookupExecutionOwnerID returns the owning project's user UUID for executionID.
func (s *Service) LookupExecutionOwnerID(ctx context.Context, rawExecutionID string) (string, error) {
	return s.repo.GetExecutionOwnerID(ctx, rawExecutionID)
}

// List returns paginated sanitized execution jobs belonging to projects owned by actorID.
func (s *Service) List(ctx context.Context, actorID string, filter ListFilter) (ListResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return ListResult{}, err
	}
	return s.repo.ListForOwner(ctx, normActor, normFilter)
}

// GetDetail returns sanitized execution job details and optional execution_results summary.
func (s *Service) GetDetail(ctx context.Context, actorID, rawExecutionID string) (Detail, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	return s.repo.GetDetailForOwner(ctx, normActor, rawExecutionID)
}

// EnqueueFromApproval validates ownership, recomputes live canonical snapshot & hash,
// verifies approval single-use + 24h TTL via ConsumeForPrimaryExecutionTx, freezes
// verified test cases onto execution_jobs.frozen_test_cases, and inserts a Queued job atomically.
func (s *Service) EnqueueFromApproval(
	ctx context.Context,
	actor ActorContext,
	rawApprovalID string,
	in EnqueueInput,
) (Job, error) {
	if s.approvalSvc == nil || s.planRepo == nil || s.targetRepo == nil || s.scopeRepo == nil {
		return Job{}, fmt.Errorf("%w: execution enqueue dependencies not configured", ErrValidation)
	}
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Job{}, ErrValidation
	}
	appID, ok := project.NormalizeUUID(rawApprovalID)
	if !ok {
		return Job{}, ErrValidation
	}

	var idempKey *string
	if in.IdempotencyKey != nil && strings.TrimSpace(*in.IdempotencyKey) != "" {
		k, valid := project.NormalizeUUID(*in.IdempotencyKey)
		if !valid {
			return Job{}, fmt.Errorf("%w: invalid idempotency_key UUID", ErrValidation)
		}
		idempKey = &k
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin enqueue execution tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	appRec, err := s.repo.LockApprovalForDispatchTx(txCtx, tx, appID)
	if err != nil {
		return Job{}, err
	}

	// Lock parent test_plan, target, scope, and test cases inside the same transaction.
	pl, projState, err := s.planRepo.LockForUpdateTx(txCtx, tx, appRec.TestPlanID)
	if err != nil {
		return Job{}, err
	}
	if projState.OwnerID != actorID {
		return Job{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Job{}, approval.ErrProjectArchived
	}
	if pl.Status == plan.StatusArchived {
		return Job{}, approval.ErrPlanArchived
	}

	// Idempotent replay handling BEFORE consuming quota again.
	if idempKey != nil {
		if existing, found, err := s.repo.GetByApprovalAndIdempotencyKeyTx(txCtx, tx, appID, *idempKey); err != nil {
			return Job{}, err
		} else if found {
			return existing.SanitizedForAPI(), nil
		}
	}

	tgtState, err := s.targetRepo.GetWithOwnerForUpdateTx(txCtx, tx, pl.TargetID)
	if err != nil {
		return Job{}, err
	}
	sc, err := s.scopeRepo.GetForUpdateTx(txCtx, tx, pl.TargetID)
	if err != nil {
		return Job{}, err
	}
	tcSnapshots, err := s.planRepo.GetTestCasesByPlanTx(txCtx, tx, pl.ProjectID, pl.ID)
	if err != nil {
		return Job{}, err
	}

	liveRes, snap, err := plan.BuildCanonicalSnapshot(
		pl.ProjectID,
		pl.ID,
		pl.Version,
		pl.Module,
		pl.ScanMode,
		pl.Tools,
		pl.Parameters,
		tgtState.Target,
		sc,
		tcSnapshots,
	)
	if err != nil {
		return Job{}, fmt.Errorf("build live snapshot during execute: %w", err)
	}

	if pl.Module == ModuleAutomation && pl.ScanMode == plan.ScanModeAutoRegistration {
		if !sc.AllowAutoRegister {
			return Job{}, fmt.Errorf("%w: auto_registration job requires target_scopes.allow_auto_register=true", ErrScopeViolation)
		}
		if !scopeAllowsMethod(sc.AllowedMethods, "POST") {
			return Job{}, fmt.Errorf("%w: auto_registration job requires HTTP POST in target_scopes.allowed_methods", ErrScopeViolation)
		}
		if _, dErr := LoadAutoRegistrationDiscoveryTx(
			txCtx, tx, pl.ProjectID, pl.TargetID, snap.Target.CanonicalURL, snap.Scope, pl.Parameters,
		); dErr != nil {
			return Job{}, dErr
		}
		if cErr := CheckAutoRegistrationDuplicatePlanConflictTx(txCtx, tx, pl.TargetID, pl.Parameters); cErr != nil {
			return Job{}, cErr
		}
	}

	frozenBytes, err := json.Marshal(tcSnapshots)
	if err != nil {
		return Job{}, fmt.Errorf("marshal frozen_test_cases: %w", err)
	}
	if _, err := ValidateFrozenTestCases(frozenBytes); err != nil {
		return Job{}, err
	}
	frozenDigest, err := planhash.ComputeTestCasesDigest(tcSnapshots)
	if err != nil {
		return Job{}, err
	}
	if !planhash.EqualHash(frozenDigest, snap.Plan.TestCasesDigest) {
		return Job{}, fmt.Errorf("%w: frozen test_cases_digest mismatch", approval.ErrPlanHashMismatch)
	}

	// Enforce unified E7-T04-4 security policy & internal/DB host blocking before consuming approval.
	if pl.Module == ModuleSecurity {
		if pErr := s.enforceSecurityEnqueuePolicy(txCtx, tx, actorID, appRec, pl.TargetID, pl.ScanMode, liveRes.PlanHash, snap); pErr != nil {
			return Job{}, pErr
		}
	}

	// Dual Gate #1: atomically verify Approved, 24h TTL, live plan hash, and consume single-use quota.
	if _, err := s.approvalSvc.ConsumeForPrimaryExecutionTx(txCtx, tx, approval.ActorContext{
		UserID:  actorID,
		ActorIP: actor.ActorIP,
	}, appID, liveRes.PlanHash); err != nil {
		return Job{}, err
	}

	workerType, err := selectWorkerType(pl.Module, pl.Tools)
	if err != nil {
		return Job{}, err
	}
	timeoutSec := extractTimeoutSeconds(pl.Parameters)

	created, err := s.CreateQueuedTx(txCtx, tx, CreateJobInput{
		AttemptNumber:    1,
		IdempotencyKey:   idempKey,
		ProjectID:        pl.ProjectID,
		TestPlanID:       pl.ID,
		ApprovalID:       appID,
		VerifiedPlanHash: liveRes.PlanHash,
		Module:           pl.Module,
		WorkerType:       workerType,
		FrozenTestCases:  frozenBytes,
		TimeoutSeconds:   timeoutSec,
		TriggeredBy:      actorID,
	})
	if err != nil {
		return Job{}, err
	}

	if created.Module == ModuleExploration {
		if _, expErr := exploration.CreateQueuedTx(txCtx, tx, exploration.CreateQueuedInput{
			ProjectID:      created.ProjectID,
			TargetID:       pl.TargetID,
			ExecutionJobID: created.ID,
			CreatedBy:      actorID,
		}); expErr != nil {
			return Job{}, expErr
		}
	}

	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit enqueue execution tx: %w", err)
	}
	sanitized := created.SanitizedForAPI()
	s.broker.PublishStatus(sanitized, nil, "")
	return sanitized, nil
}

func (s *Service) enforceSecurityEnqueuePolicy(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	appRec ApprovalDispatchRecord,
	targetID, scanMode, livePlanHash string,
	snap planhash.PlanSnapshot,
) error {
	polSnap := snap
	if strings.EqualFold(strings.TrimSpace(polSnap.Target.AuthorizationStatus), "declared_authorized") {
		polSnap.Target.AuthorizationStatus = "verified"
	}
	if polSnap.Target.ID == "" {
		polSnap.Target.ID = targetID
	}
	mode := secassessment.ModeSafeValidation
	env := secassessment.EnvProduction
	if polSnap.Target.IsPrivateLab {
		env = secassessment.EnvIsolatedLab
	}
	if strings.EqualFold(strings.TrimSpace(scanMode), plan.ScanModeActive) {
		mode = secassessment.ModeDeepExploitation
	}
	var expiresAt time.Time
	if appRec.ExpiresAt != nil {
		expiresAt = *appRec.ExpiresAt
	}
	polReq := secassessment.PolicyRequest{
		Mode:                       mode,
		Environment:                env,
		PlanHash:                   livePlanHash,
		ApprovalID:                 appRec.ID,
		ApprovalExpiresAt:          expiresAt,
		ApprovalStatus:             appRec.Status,
		ApprovedPlanHash:           appRec.PlanHash,
		ApprovedProjectID:          appRec.ProjectID,
		ApprovedTargetID:           targetID,
		ApprovedModule:             polSnap.Plan.Module,
		ExecutionsUsed:             appRec.ExecutionsUsed,
		MaxExecutions:              appRec.MaxExecutions,
		Now:                        s.Now(),
		Snapshot:                   polSnap,
		CleanupRequired:            true,
		EvidenceCollectionRequired: true,
	}
	auditSink := func(aCtx context.Context, entry auditlog.EntryInput) error {
		if s.audit == nil {
			return nil
		}
		if entry.EventType == "secassessment.policy_denied" || entry.EventType == "secassessment.policy_action_denied" {
			// Persist denial audits in an independent tx so they survive enqueue rollback.
			if s.db != nil {
				dtx, bErr := s.db.BeginTx(aCtx, nil)
				if bErr == nil {
					if _, rErr := s.audit.RecordTx(aCtx, dtx, entry); rErr == nil {
						_ = dtx.Commit()
						return nil
					}
					_ = dtx.Rollback()
				}
			}
			return nil
		}
		_, rErr := s.audit.RecordTx(aCtx, tx, entry)
		return rErr
	}
	actorCopy := actorID
	dec, err := secassessment.EvaluateAssessmentPolicyAudited(ctx, auditSink, &actorCopy, polReq)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrScopeViolation, err)
	}
	if err := secassessment.ValidateTargetActionAudited(ctx, auditSink, &actorCopy, dec, polReq, polSnap.Target.CanonicalURL, "GET"); err != nil {
		return fmt.Errorf("%w: %v", ErrScopeViolation, err)
	}
	return nil
}

// RetryZeroContact creates attempt_number=2 ONLY when parent execution meets IsZeroContactRetryEligible
// (attempt 1, Failed, target_contacted=false, container_id IS NULL, failure_classification=infra_startup_failure),
// has no existing child retry, and its bound approval remains valid under E4-T03 governance.
func (s *Service) RetryZeroContact(
	ctx context.Context,
	actor ActorContext,
	rawParentID string,
	in RetryInput,
) (Job, error) {
	if s.approvalSvc == nil || s.planRepo == nil || s.targetRepo == nil || s.scopeRepo == nil {
		return Job{}, fmt.Errorf("%w: execution retry dependencies not configured", ErrValidation)
	}
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Job{}, ErrValidation
	}
	parentID, ok := project.NormalizeUUID(rawParentID)
	if !ok {
		return Job{}, ErrValidation
	}
	reason, err := normalizeRetryReason(in.Reason)
	if err != nil {
		return Job{}, err
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin retry execution tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	parent, err := s.repo.LockForUpdateTx(txCtx, tx, parentID)
	if err != nil {
		return Job{}, err
	}
	ownerID, err := s.repo.GetExecutionOwnerID(txCtx, parent.ID)
	if err != nil {
		return Job{}, err
	}
	if ownerID != actorID {
		return Job{}, ErrForbidden
	}

	alreadyRetried, err := s.repo.HasChildRetryTx(txCtx, tx, parent.ID)
	if err != nil {
		return Job{}, err
	}
	if alreadyRetried {
		_ = tx.Rollback()
		s.recordRetryRejectedAudit(ctx, actor, parent, "retry_already_exists")
		return Job{}, fmt.Errorf("%w: retry attempt already created for this execution", ErrRetryBlocked)
	}

	if !IsZeroContactRetryEligible(parent) {
		rejectReason := classifyRetryRejection(parent)
		_ = tx.Rollback()
		s.recordRetryRejectedAudit(ctx, actor, parent, rejectReason)
		return Job{}, fmt.Errorf("%w: %s", ErrRetryBlocked, rejectReason)
	}

	// Verify frozen payload on parent remains valid and secret-free without re-reading mutable test_cases.
	frozenCases, err := ValidateFrozenTestCases(parent.FrozenTestCases)
	if err != nil {
		_ = tx.Rollback()
		s.recordRetryRejectedAudit(ctx, actor, parent, "frozen_payload_invalid")
		return Job{}, err
	}

	pl, _, err := s.planRepo.LockForUpdateTx(txCtx, tx, parent.TestPlanID)
	if err != nil {
		return Job{}, err
	}
	tgtState, err := s.targetRepo.GetWithOwnerForUpdateTx(txCtx, tx, pl.TargetID)
	if err != nil {
		return Job{}, err
	}
	sc, err := s.scopeRepo.GetForUpdateTx(txCtx, tx, pl.TargetID)
	if err != nil {
		return Job{}, err
	}
	liveRes, _, err := plan.BuildCanonicalSnapshot(
		pl.ProjectID,
		pl.ID,
		pl.Version,
		pl.Module,
		pl.ScanMode,
		pl.Tools,
		pl.Parameters,
		tgtState.Target,
		sc,
		frozenCases,
	)
	if err != nil {
		return Job{}, fmt.Errorf("build snapshot for retry verification: %w", err)
	}

	if _, _, err := s.approvalSvc.ValidateZeroContactRetryTx(txCtx, tx, actorID, parent.ID, liveRes.PlanHash); err != nil {
		_ = tx.Rollback()
		s.recordRetryRejectedAudit(ctx, actor, parent, "approval_governance_rejected")
		return Job{}, err
	}

	child, err := s.repo.CreateTx(txCtx, tx, CreateJobInput{
		ParentExecutionID: &parent.ID,
		AttemptNumber:     2,
		ProjectID:         parent.ProjectID,
		TestPlanID:        parent.TestPlanID,
		ApprovalID:        parent.ApprovalID,
		VerifiedPlanHash:  parent.VerifiedPlanHash,
		Module:            parent.Module,
		WorkerType:        parent.WorkerType,
		FrozenTestCases:   parent.FrozenTestCases,
		TimeoutSeconds:    parent.TimeoutSeconds,
		ResourceLimits:    parent.ResourceLimits,
		TriggeredBy:       actorID,
	})
	if err != nil {
		return Job{}, err
	}

	if child.Module == ModuleExploration {
		if _, expErr := exploration.CreateQueuedTx(txCtx, tx, exploration.CreateQueuedInput{
			ProjectID:      child.ProjectID,
			TargetID:       pl.TargetID,
			ExecutionJobID: child.ID,
			CreatedBy:      actorID,
		}); expErr != nil {
			return Job{}, expErr
		}
	}

	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "execution.retry_queued",
		EntityType: "execution_jobs",
		EntityID:   child.ID,
		ProjectID:  &child.ProjectID,
		Metadata: map[string]any{
			"parent_execution_id": parent.ID,
			"test_plan_id":        child.TestPlanID,
			"approval_id":         child.ApprovalID,
			"attempt_number":      child.AttemptNumber,
			"verified_plan_hash":  child.VerifiedPlanHash,
			"reason":              reason,
			"target_contacted":    false,
		},
	}); err != nil {
		return Job{}, fmt.Errorf("record execution.retry_queued audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit retry execution tx: %w", err)
	}
	sanitized := child.SanitizedForAPI()
	s.broker.PublishStatus(sanitized, nil, "")
	return sanitized, nil
}

// Cancel transitions Queued, Validating, or Running jobs to Cancelled cleanly and is idempotent
// when already Cancelled. Rejects other terminal states and post-run Collecting/Analyzing phases.
// When cancelling active Validating/Running executions without a Phase 5 Docker killer attached,
// it truthfully records runtime_terminated=false without falsely claiming the container stopped.
func (s *Service) Cancel(
	ctx context.Context,
	actor ActorContext,
	rawExecutionID string,
	in CancelInput,
) (Job, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Job{}, ErrValidation
	}
	execID, ok := project.NormalizeUUID(rawExecutionID)
	if !ok {
		return Job{}, ErrValidation
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin cancel execution tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	cur, err := s.repo.LockForUpdateTx(txCtx, tx, execID)
	if err != nil {
		return Job{}, err
	}
	ownerID, err := s.repo.GetExecutionOwnerID(txCtx, cur.ID)
	if err != nil {
		return Job{}, err
	}
	if ownerID != actorID {
		return Job{}, ErrForbidden
	}

	// Idempotent return when already Cancelled without altering finished_at or mutating state.
	if cur.Status == StatusCancelled {
		return cur.SanitizedForAPI(), nil
	}
	if IsTerminal(cur.Status) {
		return Job{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, cur.Status)
	}
	if !CanTransition(cur.Status, StatusCancelled) {
		return Job{}, fmt.Errorf("%w: cancellation disallowed from status %q", ErrInvalidTransition, cur.Status)
	}

	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "cancelled by QA Engineer"
	}

	runtimeActive := cur.Status == StatusValidating || cur.Status == StatusRunning
	statusMsg := "execution cancelled before dispatch"
	if runtimeActive {
		if s.runtimeTerminator != nil {
			statusMsg = "execution cancelled; stopping active runtime container"
		} else {
			statusMsg = "cancellation requested; worker container termination pending Phase 5 runtime integration"
		}
	}

	fc := FailureCancelled
	trans, err := Transition(cur, StatusCancelled, TransitionOptions{
		ActorID:               &actorID,
		FailureClassification: &fc,
		ErrorMessage:          &statusMsg,
		Reason:                reason,
	}, s.Now())
	if err != nil {
		return Job{}, err
	}

	trans.AuditEvent.Metadata["runtime_terminated"] = false
	if runtimeActive {
		trans.AuditEvent.Metadata["runtime_stop_pending"] = true
	}

	updated, err := s.repo.PersistTransitionTx(txCtx, tx, cur.Status, trans.Job)
	if err != nil {
		return Job{}, err
	}

	if updated.Module == ModuleExploration {
		if expErr := exploration.MarkFailedTx(txCtx, tx, updated.ProjectID, updated.ID, statusMsg, s.Now()); expErr != nil {
			return Job{}, expErr
		}
	}
	if updated.Module == ModuleAutomation {
		if arErr := MarkAutoRegPendingBlockedTx(txCtx, tx, s.audit, updated.ProjectID, updated.ID, statusMsg); arErr != nil {
			return Job{}, arErr
		}
	}

	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  trans.AuditEvent.EventType,
		EntityType: trans.AuditEvent.EntityType,
		EntityID:   trans.AuditEvent.EntityID,
		ProjectID:  &projID,
		Metadata:   trans.AuditEvent.Metadata,
	}); err != nil {
		return Job{}, fmt.Errorf("record execution.cancelled audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit cancel execution tx: %w", err)
	}
	sanitized := updated.SanitizedForAPI()
	s.broker.PublishStatus(sanitized, nil, "")

	if runtimeActive && s.runtimeTerminator != nil {
		terminated, termErr := s.runtimeTerminator.TerminateExecution(ctx, updated.ID)
		meta := map[string]any{
			"runtime_terminated": terminated,
			"attempt_number":     updated.AttemptNumber,
		}
		if termErr != nil {
			meta["error"] = normalizeMessage(termErr.Error())
		}
		s.recordAuditBestEffort(context.Background(), updated.ProjectID, "execution.runtime_terminated", "execution_jobs", updated.ID, meta)
	}
	return updated.SanitizedForAPI(), nil
}

func (s *Service) recordRetryRejectedAudit(ctx context.Context, actor ActorContext, parent Job, reason string) {
	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return
	}
	defer func() {
		_ = tx.Rollback()
	}()

	actorID := actor.UserID
	projID := parent.ProjectID
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "execution.retry_rejected",
		EntityType: "execution_jobs",
		EntityID:   parent.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"test_plan_id":             parent.TestPlanID,
			"approval_id":              parent.ApprovalID,
			"attempt_number":           parent.AttemptNumber,
			"parent_status":            parent.Status,
			"target_contacted":         parent.TargetContacted,
			"has_dispatch_reservation": IsDispatchSentinel(parent.ContainerID),
			"has_container_id":         PublicContainerID(parent.ContainerID) != nil,
			"reason":                   reason,
		},
	}); err != nil {
		return
	}
	_ = tx.Commit()
}

func classifyRetryRejection(parent Job) string {
	switch {
	case parent.TargetContacted:
		return "target_already_contacted"
	case IsDispatchSentinel(parent.ContainerID):
		return "dispatch_outcome_unknown_sentinel_retained"
	case parent.ContainerID != nil:
		return "container_already_assigned"
	case parent.AttemptNumber != 1:
		return "retry_limit_exceeded"
	case parent.Status != StatusFailed:
		return fmt.Sprintf("parent_status_%s_not_failed", strings.ToLower(parent.Status))
	case parent.FailureClassification == nil || *parent.FailureClassification != FailureInfraStartup:
		return "non_infra_failure_not_retryable"
	default:
		return "retry_policy_rejected"
	}
}

func normalizeRetryReason(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrValidation
	}
	trimmed := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(trimmed)
	if n < MinRetryReasonLength || n > MaxRetryReasonLength {
		return "", fmt.Errorf("%w: reason must be %d..%d characters", ErrValidation, MinRetryReasonLength, MaxRetryReasonLength)
	}
	return trimmed, nil
}

// ErrMultiToolPlanRequiresOrchestrator indicates a security plan specifies multiple distinct tools
// and cannot be executed as a single primary execution_job under single-worker approval governance.
var ErrMultiToolPlanRequiresOrchestrator = errors.New("execution: multi-tool security plan requires MultiToolSecurityOrchestrator with per-tool approvals")

func selectWorkerType(module string, tools []string) (string, error) {
	switch module {
	case ModuleExploration, ModuleAutomation:
		return WorkerPlaywright, nil
	case ModuleSourceAudit:
		return WorkerSourceAudit, nil
	case ModuleSecurity:
		seen := make(map[string]struct{}, len(tools))
		ordered := make([]string, 0, len(tools))
		for _, t := range tools {
			norm := strings.ToLower(strings.TrimSpace(t))
			if norm == "" {
				continue
			}
			switch norm {
			case WorkerZAP, WorkerNuclei:
				if _, dup := seen[norm]; !dup {
					seen[norm] = struct{}{}
					ordered = append(ordered, norm)
				}
			default:
				return "", fmt.Errorf("%w: unsupported security tool %q", ErrValidation, t)
			}
		}
		if len(ordered) == 0 {
			return WorkerZAP, nil
		}
		if len(ordered) > 1 {
			return "", fmt.Errorf("%w: %w: tools=%v", ErrValidation, ErrMultiToolPlanRequiresOrchestrator, ordered)
		}
		return ordered[0], nil
	default:
		return "", fmt.Errorf("%w: unsupported module %q", ErrValidation, module)
	}
}

func extractTimeoutSeconds(params map[string]any) int {
	if params == nil {
		return DefaultTimeoutSeconds
	}
	raw, ok := params["timeout_seconds"]
	if !ok {
		return DefaultTimeoutSeconds
	}
	var sec int
	switch v := raw.(type) {
	case float64:
		sec = int(v)
	case int:
		sec = v
	case int64:
		sec = int(v)
	default:
		return DefaultTimeoutSeconds
	}
	if sec < MinTimeoutSeconds || sec > MaxTimeoutSeconds {
		return DefaultTimeoutSeconds
	}
	return sec
}
