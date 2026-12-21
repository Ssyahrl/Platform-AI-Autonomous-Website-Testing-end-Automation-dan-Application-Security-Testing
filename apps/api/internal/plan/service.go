package plan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// AuditRecorder appends immutable audit records inside an active database transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ApprovalInvalidator atomically invalidates unconsumed approvals bound to a test plan.
type ApprovalInvalidator interface {
	InvalidateByPlanTx(ctx context.Context, tx *sql.Tx, actorID string, actorIP *string, projectID string, planID string, reason string) ([]string, error)
}

// ServiceOption customizes optional Service dependencies.
type ServiceOption func(*Service)

// WithApprovalInvalidator attaches an atomic approval invalidator invoked on material plan updates.
func WithApprovalInvalidator(inv ApprovalInvalidator) ServiceOption {
	return func(s *Service) {
		if inv != nil {
			s.approvalInvalidator = inv
		}
	}
}

// Service implements transactional test_plans CRUD, RFC 8785 canonical snapshot +
// SHA-256 plan_hash computation, scope/target/test-case validation, approval/execution
// locking, approval readiness evaluation, and audit logging.
type Service struct {
	db                  *sql.DB
	repo                *Repository
	targetRepo          *target.Repository
	scopeRepo           *scope.Repository
	audit               AuditRecorder
	approvalInvalidator ApprovalInvalidator
}

// NewService constructs a plan Service.
func NewService(
	db *sql.DB,
	repo *Repository,
	targetRepo *target.Repository,
	scopeRepo *scope.Repository,
	audit AuditRecorder,
	opts ...ServiceOption,
) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("plan: repository must not be nil")
	}
	if targetRepo == nil {
		return nil, ErrNilTargetRepository
	}
	if scopeRepo == nil {
		return nil, ErrNilScopeRepository
	}
	if audit == nil {
		return nil, ErrNilAuditService
	}
	s := &Service{
		db:         db,
		repo:       repo,
		targetRepo: targetRepo,
		scopeRepo:  scopeRepo,
		audit:      audit,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// LookupPlanOwnerID returns the owning user UUID for rawPlanID or ErrNotFound / ErrValidation.
func (s *Service) LookupPlanOwnerID(ctx context.Context, rawPlanID string) (string, error) {
	planID, ok := project.NormalizeUUID(rawPlanID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetPlanOwnerID(ctx, planID)
}

// Create validates target/scope/module rules, locks optional test cases, computes the RFC 8785
// canonical snapshot and SHA-256 plan_hash, inserts test_plans, binds test_cases, and logs
// test_plan.created atomically in a single PostgreSQL transaction.
func (s *Service) Create(ctx context.Context, actor ActorContext, rawProjectID string, in CreateInput) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return Detail{}, ErrValidation
	}
	norm, err := NormalizeCreateInput(in)
	if err != nil {
		return Detail{}, err
	}

	planID, err := target.NewRandomUUIDv4()
	if err != nil {
		return Detail{}, fmt.Errorf("generate plan uuid: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin create plan tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	projState, err := s.repo.LockProjectTx(ctx, tx, projectID)
	if err != nil {
		return Detail{}, err
	}
	if projState.OwnerID != actorID {
		return Detail{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Detail{}, ErrProjectArchived
	}

	tgtWithOwner, err := s.targetRepo.GetWithOwnerForUpdateTx(ctx, tx, norm.TargetID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return Detail{}, &PolicyRejection{
				ReasonCode: "TARGET_NOT_FOUND_IN_PROJECT",
				Message:    "Target was not found in this project",
			}
		}
		return Detail{}, fmt.Errorf("load target for plan: %w", err)
	}
	if tgtWithOwner.Target.ProjectID != projectID {
		// Prevent cross-project target leakage: reject without revealing whether the target exists elsewhere.
		return Detail{}, &PolicyRejection{
			ReasonCode: "TARGET_NOT_FOUND_IN_PROJECT",
			Message:    "Target was not found in this project",
		}
	}

	sc, err := s.scopeRepo.GetForUpdateTx(ctx, tx, tgtWithOwner.Target.ID)
	if err != nil {
		if errors.Is(err, scope.ErrNotFound) {
			return Detail{}, &PolicyRejection{
				ReasonCode: "TARGET_SCOPE_MISSING",
				Message:    "Target does not have a configured scope",
			}
		}
		return Detail{}, fmt.Errorf("load target scope for plan: %w", err)
	}

	if err := validateTargetAndScopeForPlan(norm.Module, norm.ScanMode, norm.Parameters, tgtWithOwner.Target, sc); err != nil {
		return Detail{}, err
	}
	if envPtr, hasEnv, envErr := ExtractAutonomousEnvelope(norm.Module, norm.Parameters); envErr == nil && hasEnv && len(envPtr.AuthorizedAccountIDs) > 0 {
		if accErr := s.repo.ValidateAuthorizedTargetAccountsTx(ctx, tx, projectID, tgtWithOwner.Target.ID, envPtr.AuthorizedAccountIDs); accErr != nil {
			return Detail{}, accErr
		}
	}

	if norm.AISessionID != nil {
		usable, err := s.repo.AISessionUsableTx(ctx, tx, actorID, projectID, *norm.AISessionID)
		if err != nil {
			return Detail{}, err
		}
		if !usable {
			return Detail{}, &PolicyRejection{
				ReasonCode: "AI_SESSION_NOT_USABLE",
				Message:    "ai_session_id does not exist or is not accessible in this project",
			}
		}
	}

	tcSnapshots, err := s.repo.LockAndValidateTestCasesTx(ctx, tx, projectID, tgtWithOwner.Target.ID, norm.TestCaseIDs)
	if err != nil {
		return Detail{}, err
	}

	hashRes, snap, err := BuildCanonicalSnapshot(
		projectID,
		planID,
		1,
		norm.Module,
		norm.ScanMode,
		norm.Tools,
		norm.Parameters,
		tgtWithOwner.Target,
		sc,
		tcSnapshots,
	)
	if err != nil {
		return Detail{}, err
	}

	created, err := s.repo.CreateTx(ctx, tx, CreateParams{
		ID:          planID,
		ProjectID:   projectID,
		TargetID:    tgtWithOwner.Target.ID,
		AISessionID: norm.AISessionID,
		Title:       norm.Title,
		Module:      norm.Module,
		ScanMode:    norm.ScanMode,
		Tools:       norm.Tools,
		Parameters:  norm.Parameters,
		PlanHash:    hashRes.PlanHash,
		Status:      norm.Status,
		CreatedBy:   actorID,
	})
	if err != nil {
		return Detail{}, err
	}

	if len(norm.TestCaseIDs) > 0 {
		if err := s.repo.BindTestCasesToPlanTx(ctx, tx, projectID, created.ID, norm.TestCaseIDs, false); err != nil {
			return Detail{}, err
		}
	}

	projID := created.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_plan.created",
		EntityType: "test_plans",
		EntityID:   created.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"target_id":       created.TargetID,
			"module":          created.Module,
			"scan_mode":       created.ScanMode,
			"version":         created.Version,
			"status":          created.Status,
			"plan_hash":       created.PlanHash,
			"test_case_count": len(tcSnapshots),
		},
	}); err != nil {
		return Detail{}, fmt.Errorf("record test_plan.created audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit create test plan tx: %w", err)
	}

	readiness := evaluateApprovalReadiness(created, tgtWithOwner.Target, sc, tcSnapshots, hashRes.PlanHash, nil)
	return Detail{
		Plan:              created,
		Target:            snap.Target,
		Scope:             snap.Scope,
		CanonicalSnapshot: json.RawMessage(hashRes.CanonicalSnapshot),
		TestCases:         tcSnapshots,
		ApprovalReadiness: readiness,
	}, nil
}

// List returns paginated test plans strictly belonging to rawProjectID after verifying ownership.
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

	state, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return ListResult{}, err
	}
	if state.OwnerID != normActor {
		return ListResult{}, ErrForbidden
	}

	return s.repo.ListByProject(ctx, projectID, normFilter)
}

// GetDetail returns the full test plan detail, live canonical snapshot, hash consistency
// verification, linked test cases, and approval readiness after verifying ownership.
func (s *Service) GetDetail(ctx context.Context, actorID, rawPlanID string) (Detail, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	planID, ok := project.NormalizeUUID(rawPlanID)
	if !ok {
		return Detail{}, ErrValidation
	}

	pl, ownerID, err := s.repo.GetByID(ctx, planID)
	if err != nil {
		return Detail{}, err
	}
	if ownerID != normActor {
		return Detail{}, ErrForbidden
	}

	tgtState, err := s.targetRepo.GetWithOwner(ctx, pl.TargetID)
	if err != nil {
		return Detail{}, fmt.Errorf("load plan target: %w", err)
	}
	sc, err := s.scopeRepo.GetByTargetID(ctx, pl.TargetID)
	if err != nil {
		return Detail{}, fmt.Errorf("load plan scope: %w", err)
	}
	tcSnapshots, err := s.repo.GetTestCasesByPlan(ctx, pl.ProjectID, pl.ID)
	if err != nil {
		return Detail{}, err
	}
	latestApproval, err := s.repo.GetLatestApproval(ctx, pl.ProjectID, pl.ID)
	if err != nil {
		return Detail{}, err
	}

	hashRes, snap, err := BuildCanonicalSnapshot(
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
		return Detail{}, err
	}

	readiness := evaluateApprovalReadiness(pl, tgtState.Target, sc, tcSnapshots, hashRes.PlanHash, latestApproval)
	return Detail{
		Plan:              pl,
		Target:            snap.Target,
		Scope:             snap.Scope,
		CanonicalSnapshot: json.RawMessage(hashRes.CanonicalSnapshot),
		TestCases:         tcSnapshots,
		ApprovalReadiness: readiness,
	}, nil
}

// Update atomically validates lifecycle and approval/execution locks, rebuilds the canonical
// snapshot & plan_hash on material edits (incrementing version so stale hashes are never reused),
// and records test_plan.updated without touching bound approvals/execution snapshots.
func (s *Service) Update(ctx context.Context, actor ActorContext, rawPlanID string, in UpdateInput) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	planID, ok := project.NormalizeUUID(rawPlanID)
	if !ok {
		return Detail{}, ErrValidation
	}
	if in.Title == nil && in.ScanMode == nil && in.Tools == nil &&
		in.Parameters == nil && in.TestCaseIDs == nil && in.Status == nil {
		return Detail{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin update test plan tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, projState, err := s.repo.LockForUpdateTx(ctx, tx, planID)
	if err != nil {
		return Detail{}, err
	}
	if projState.OwnerID != actorID {
		return Detail{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Detail{}, ErrProjectArchived
	}
	if existing.Status == StatusArchived {
		return Detail{}, ErrPlanArchived
	}

	hasApprovalLock, err := s.repo.HasActiveApprovalLockTx(ctx, tx, existing.ProjectID, existing.ID)
	if err != nil {
		return Detail{}, err
	}
	if hasApprovalLock && s.approvalInvalidator == nil {
		return Detail{}, ErrPlanLockedByApproval
	}

	hasExecJobs, err := s.repo.HasExecutionJobsTx(ctx, tx, existing.ProjectID, existing.ID)
	if err != nil {
		return Detail{}, err
	}

	nextTitle := existing.Title
	nextScanMode := existing.ScanMode
	nextTools := cloneStrings(existing.Tools)
	nextParams := cloneMap(existing.Parameters)
	nextStatus := existing.Status
	changedFields := make([]string, 0, 6)
	materialChange := false

	if in.Title != nil {
		t, normErr := NormalizeTitle(*in.Title)
		if normErr != nil {
			return Detail{}, normErr
		}
		if t != existing.Title {
			nextTitle = t
			changedFields = append(changedFields, "title")
			materialChange = true
		}
	}
	if in.ScanMode != nil {
		m, modeErr := ValidateModuleScanMode(existing.Module, *in.ScanMode, false)
		if modeErr != nil {
			return Detail{}, modeErr
		}
		if m != existing.ScanMode {
			nextScanMode = m
			changedFields = append(changedFields, "scan_mode")
			materialChange = true
		}
	}
	if in.Tools != nil {
		tools, toolsErr := NormalizeToolsForModule(existing.Module, *in.Tools, false)
		if toolsErr != nil {
			return Detail{}, toolsErr
		}
		if !equalStringSlices(tools, existing.Tools) {
			nextTools = tools
			changedFields = append(changedFields, "tools")
			materialChange = true
		}
	}
	if in.Parameters != nil {
		params, paramsErr := NormalizeParameters(*in.Parameters)
		if paramsErr != nil {
			return Detail{}, paramsErr
		}
		nextParams = params
		changedFields = append(changedFields, "parameters")
		materialChange = true
	}
	if in.Status != nil {
		st := strings.TrimSpace(*in.Status)
		if !IsValidStatus(st) {
			return Detail{}, ErrValidation
		}
		if st != existing.Status {
			nextStatus = st
			changedFields = append(changedFields, "status")
		}
	}

	var nextTCIDs []string
	replaceCases := false
	if in.TestCaseIDs != nil {
		if existing.Module != ModuleAutomation && len(*in.TestCaseIDs) > 0 {
			return Detail{}, &PolicyRejection{
				ReasonCode: "TEST_CASES_MODULE_MISMATCH",
				Message:    "test_case_ids can only be attached to automation test plans",
			}
		}
		normIDs, tcErr := NormalizeUUIDSlice(*in.TestCaseIDs)
		if tcErr != nil {
			return Detail{}, tcErr
		}
		nextTCIDs = normIDs
		replaceCases = true
		changedFields = append(changedFields, "test_case_ids")
		materialChange = true
	}

	if hasExecJobs {
		// Once a plan has execution_jobs history, never permit material mutation; only archiving
		// after all in-flight executions finish is permitted.
		if materialChange || nextStatus != StatusArchived {
			return Detail{}, ErrPlanLockedByExecution
		}
		inFlight, flightErr := s.repo.HasInFlightExecutionTx(ctx, tx, existing.ProjectID, existing.ID)
		if flightErr != nil {
			return Detail{}, flightErr
		}
		if inFlight {
			return Detail{}, ErrPlanLockedByExecution
		}
	}

	tgtState, err := s.targetRepo.GetWithOwnerForUpdateTx(ctx, tx, existing.TargetID)
	if err != nil {
		return Detail{}, fmt.Errorf("lock plan target: %w", err)
	}
	sc, err := s.scopeRepo.GetForUpdateTx(ctx, tx, tgtState.Target.ID)
	if err != nil {
		return Detail{}, fmt.Errorf("lock plan scope: %w", err)
	}

	if materialChange {
		if err := validateTargetAndScopeForPlan(existing.Module, nextScanMode, nextParams, tgtState.Target, sc); err != nil {
			return Detail{}, err
		}
		if envPtr, hasEnv, envErr := ExtractAutonomousEnvelope(existing.Module, nextParams); envErr == nil && hasEnv && len(envPtr.AuthorizedAccountIDs) > 0 {
			if accErr := s.repo.ValidateAuthorizedTargetAccountsTx(ctx, tx, existing.ProjectID, existing.TargetID, envPtr.AuthorizedAccountIDs); accErr != nil {
				return Detail{}, accErr
			}
		}
	}

	var tcSnapshots []planhash.TestCaseSnapshot
	if replaceCases {
		tcSnapshots, err = s.repo.LockAndValidateTestCasesTx(ctx, tx, existing.ProjectID, existing.TargetID, nextTCIDs)
		if err != nil {
			return Detail{}, err
		}
	} else {
		tcSnapshots, err = s.repo.GetTestCasesByPlanTx(ctx, tx, existing.ProjectID, existing.ID)
		if err != nil {
			return Detail{}, err
		}
	}

	// Evaluate whether live target/scope/cases already diverge from existing.PlanHash (e.g. target updated).
	liveCheck, _, err := BuildCanonicalSnapshot(
		existing.ProjectID,
		existing.ID,
		existing.Version,
		existing.Module,
		nextScanMode,
		nextTools,
		nextParams,
		tgtState.Target,
		sc,
		tcSnapshots,
	)
	if err != nil {
		return Detail{}, err
	}

	if len(changedFields) == 0 && liveCheck.PlanHash == existing.PlanHash {
		// Commit read-only tx cleanly without incrementing version or emitting spurious audit records.
		if err := tx.Commit(); err != nil {
			return Detail{}, fmt.Errorf("commit noop update plan tx: %w", err)
		}
		return s.GetDetail(ctx, actorID, existing.ID)
	}

	nextVersion := existing.Version
	nextPlanHash := existing.PlanHash
	var canonicalBytes []byte
	var finalSnap planhash.PlanSnapshot

	if materialChange || liveCheck.PlanHash != existing.PlanHash {
		nextVersion = existing.Version + 1
		rebuilt, rebuiltSnap, buildErr := BuildCanonicalSnapshot(
			existing.ProjectID,
			existing.ID,
			nextVersion,
			existing.Module,
			nextScanMode,
			nextTools,
			nextParams,
			tgtState.Target,
			sc,
			tcSnapshots,
		)
		if buildErr != nil {
			return Detail{}, buildErr
		}
		nextPlanHash = rebuilt.PlanHash
		canonicalBytes = rebuilt.CanonicalSnapshot
		finalSnap = rebuiltSnap
	} else {
		canonicalBytes = liveCheck.CanonicalSnapshot
		_, finalSnap, err = BuildCanonicalSnapshot(
			existing.ProjectID,
			existing.ID,
			existing.Version,
			existing.Module,
			nextScanMode,
			nextTools,
			nextParams,
			tgtState.Target,
			sc,
			tcSnapshots,
		)
		if err != nil {
			return Detail{}, err
		}
	}

	if replaceCases {
		if err := s.repo.BindTestCasesToPlanTx(ctx, tx, existing.ProjectID, existing.ID, nextTCIDs, true); err != nil {
			return Detail{}, err
		}
	}

	updated, err := s.repo.UpdateTx(
		ctx, tx,
		existing.ProjectID, existing.ID,
		nextTitle, nextScanMode, nextTools, nextParams,
		nextPlanHash, nextVersion, nextStatus,
	)
	if err != nil {
		return Detail{}, err
	}

	var invalidatedIDs []string
	if s.approvalInvalidator != nil && !hasExecJobs &&
		(materialChange || liveCheck.PlanHash != existing.PlanHash || (in.Status != nil && nextStatus != existing.Status)) {
		reason := "test_plan_updated"
		if nextStatus == StatusArchived {
			reason = "test_plan_archived"
		}
		invalidated, invErr := s.approvalInvalidator.InvalidateByPlanTx(
			ctx, tx, actorID, actor.ActorIP, updated.ProjectID, updated.ID, reason,
		)
		if invErr != nil {
			return Detail{}, fmt.Errorf("invalidate test_plan approvals: %w", invErr)
		}
		invalidatedIDs = invalidated
	}

	projID := updated.ProjectID
	auditMeta := map[string]any{
		"changed_fields": changedFields,
		"old_version":    existing.Version,
		"new_version":    updated.Version,
		"old_plan_hash":  existing.PlanHash,
		"new_plan_hash":  updated.PlanHash,
		"status":         updated.Status,
	}
	if len(invalidatedIDs) > 0 {
		auditMeta["invalidated_approval_ids"] = invalidatedIDs
	}
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_plan.updated",
		EntityType: "test_plans",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata:   auditMeta,
	}); err != nil {
		return Detail{}, fmt.Errorf("record test_plan.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit update test plan tx: %w", err)
	}

	latestApproval, err := s.repo.GetLatestApproval(ctx, updated.ProjectID, updated.ID)
	if err != nil {
		return Detail{}, err
	}
	readiness := evaluateApprovalReadiness(updated, tgtState.Target, sc, tcSnapshots, updated.PlanHash, latestApproval)

	return Detail{
		Plan:              updated,
		Target:            finalSnap.Target,
		Scope:             finalSnap.Scope,
		CanonicalSnapshot: json.RawMessage(canonicalBytes),
		TestCases:         tcSnapshots,
		ApprovalReadiness: readiness,
	}, nil
}

// Delete removes a test plan only if no execution_jobs history or active approval locks exist,
// detaching linked test_cases via ON DELETE SET NULL and recording test_plan.deleted atomically.
func (s *Service) Delete(ctx context.Context, actor ActorContext, rawPlanID string) error {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ErrValidation
	}
	planID, ok := project.NormalizeUUID(rawPlanID)
	if !ok {
		return ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete test plan tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, projState, err := s.repo.LockForUpdateTx(ctx, tx, planID)
	if err != nil {
		return err
	}
	if projState.OwnerID != actorID {
		return ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return ErrProjectArchived
	}

	hasExec, err := s.repo.HasExecutionJobsTx(ctx, tx, existing.ProjectID, existing.ID)
	if err != nil {
		return err
	}
	if hasExec {
		return ErrPlanLockedByExecution
	}

	hasApproval, err := s.repo.HasActiveApprovalLockTx(ctx, tx, existing.ProjectID, existing.ID)
	if err != nil {
		return err
	}
	if hasApproval {
		return ErrPlanLockedByApproval
	}

	if err := s.repo.DeleteTx(ctx, tx, existing.ProjectID, existing.ID); err != nil {
		return err
	}

	projID := existing.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_plan.deleted",
		EntityType: "test_plans",
		EntityID:   existing.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"title":     existing.Title,
			"module":    existing.Module,
			"plan_hash": existing.PlanHash,
			"version":   existing.Version,
		},
	}); err != nil {
		return fmt.Errorf("record test_plan.deleted audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete test plan tx: %w", err)
	}
	return nil
}

func validateTargetAndScopeForPlan(
	module string,
	scanMode string,
	parameters map[string]any,
	tgt target.Target,
	sc scope.Scope,
) error {
	if tgt.AuthorizationStatus == target.AuthStatusRevoked {
		return &PolicyRejection{
			ReasonCode: "TARGET_AUTHORIZATION_REVOKED",
			Message:    "Cannot create or update a test plan for a revoked target",
		}
	}

	switch module {
	case ModuleExploration, ModuleAutomation, ModuleSecurity:
		if tgt.TargetType != target.TypeWebURL {
			return &PolicyRejection{
				ReasonCode: "TARGET_TYPE_MISMATCH",
				Message:    fmt.Sprintf("Module %q requires a web_url target", module),
			}
		}
	case ModuleSourceAudit:
		if tgt.TargetType != target.TypeGitHubRepo {
			return &PolicyRejection{
				ReasonCode: "TARGET_TYPE_MISMATCH",
				Message:    "Module \"source_audit\" requires a github_repo target",
			}
		}
	}

	if module == ModuleSecurity && scanMode == ScanModeActive && !sc.AllowActiveScan {
		return &PolicyRejection{
			ReasonCode: "ACTIVE_SCAN_NOT_ALLOWED",
			Message:    "Active security scan requires target_scopes.allow_active_scan = true",
		}
	}
	if module == ModuleAutomation && scanMode == ScanModeAutoRegistration && !sc.AllowAutoRegister {
		return &PolicyRejection{
			ReasonCode: "AUTO_REGISTRATION_NOT_ALLOWED",
			Message:    "Auto-registration scan requires target_scopes.allow_auto_register = true",
		}
	}
	if _, err := NormalizeParameters(parameters); err != nil {
		return err
	}
	if envPtr, hasEnv, envErr := ExtractAutonomousEnvelope(module, parameters); envErr != nil {
		return envErr
	} else if hasEnv {
		if err := planhash.ValidateEnvelopeWithinScope(*envPtr, toScopeSnapshot(sc)); err != nil {
			return err
		}
	}
	return nil
}

func evaluateApprovalReadiness(
	pl Plan,
	tgt target.Target,
	sc scope.Scope,
	cases []planhash.TestCaseSnapshot,
	liveHash string,
	latestApproval *ApprovalSummary,
) ApprovalReadiness {
	reasons := make([]string, 0)
	hashMatches := pl.PlanHash == liveHash

	if pl.Status == StatusArchived {
		reasons = append(reasons, "Test plan is archived")
	}
	if !hashMatches {
		reasons = append(reasons, "Stored plan_hash diverges from current target/scope/test-case snapshot; update plan before approval")
	}
	if tgt.AuthorizationStatus != target.AuthStatusDeclaredAuthorized {
		reasons = append(reasons, fmt.Sprintf("Target authorization_status must be 'declared_authorized' (currently %q)", tgt.AuthorizationStatus))
	}
	if pl.Module == ModuleAutomation && pl.ScanMode == ScanModeFunctional {
		_, hasAutonomousEnvelope, envErr := ExtractAutonomousEnvelope(pl.Module, pl.Parameters)
		if envErr != nil {
			reasons = append(reasons, fmt.Sprintf("Invalid autonomous_envelope configuration: %v", envErr))
		}
		if len(cases) == 0 && !hasAutonomousEnvelope {
			reasons = append(reasons, "Functional automation plan requires at least one approved, enabled test case")
		}
		for _, tc := range cases {
			if tc.ReviewStatus != "approved" || !tc.IsEnabled {
				reasons = append(reasons, fmt.Sprintf("Linked test case %s must be approved and enabled", tc.TestCaseCode))
				break
			}
		}
	}
	if pl.Module == ModuleSecurity && pl.ScanMode == ScanModeActive && !sc.AllowActiveScan {
		reasons = append(reasons, "Target scope disallows active security scanning (allow_active_scan=false)")
	}
	if pl.Module == ModuleAutomation && pl.ScanMode == ScanModeAutoRegistration && !sc.AllowAutoRegister {
		reasons = append(reasons, "Target scope disallows auto-registration (allow_auto_register=false)")
	}

	var activeApprovalID *string
	if latestApproval != nil && (latestApproval.Status == "Pending Approval" || (latestApproval.Status == "Approved" && latestApproval.ExecutionsUsed == 0)) {
		id := latestApproval.ID
		activeApprovalID = &id
		reasons = append(reasons, fmt.Sprintf("Active approval %s (%s) already exists for this plan", latestApproval.ID, latestApproval.Status))
	}

	return ApprovalReadiness{
		ReadyForApproval:         len(reasons) == 0,
		PlanHashMatchesLiveState: hashMatches,
		CanonicalSnapshotHash:    liveHash,
		ActiveApprovalID:         activeApprovalID,
		LatestApproval:           latestApproval,
		BlockingReasons:          reasons,
	}
}

func cloneMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
