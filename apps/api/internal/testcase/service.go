package testcase

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// AuditRecorder appends immutable audit records inside an active PostgreSQL transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ApprovalInvalidator atomically invalidates unconsumed approvals bound to an affected test plan.
type ApprovalInvalidator interface {
	InvalidateByPlanTx(ctx context.Context, tx *sql.Tx, actorID string, actorIP *string, projectID string, planID string, reason string) ([]string, error)
}

// ServiceOption customizes optional Service dependencies.
type ServiceOption func(*Service)

// WithApprovalInvalidator attaches an atomic approval invalidator invoked when bound test cases change materially.
func WithApprovalInvalidator(inv ApprovalInvalidator) ServiceOption {
	return func(s *Service) {
		if inv != nil {
			s.approvalInvalidator = inv
		}
	}
}

// Service implements transactional QA test case CRUD, provenance verification,
// review & enable/disable workflows, execution-history preservation, and audit logging.
type Service struct {
	db                  *sql.DB
	repo                *Repository
	planRepo            *plan.Repository
	targetRepo          *target.Repository
	scopeRepo           *scope.Repository
	audit               AuditRecorder
	approvalInvalidator ApprovalInvalidator
}

// NewService constructs a testcase Service.
func NewService(
	db *sql.DB,
	repo *Repository,
	planRepo *plan.Repository,
	targetRepo *target.Repository,
	scopeRepo *scope.Repository,
	audit AuditRecorder,
	opts ...ServiceOption,
) (*Service, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if repo == nil {
		return nil, errors.New("testcase: repository must not be nil")
	}
	if planRepo == nil {
		return nil, ErrNilPlanRepository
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
		planRepo:   planRepo,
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

// LookupTestCaseOwnerID returns the owning user UUID for rawTestCaseID or ErrNotFound/ErrValidation.
func (s *Service) LookupTestCaseOwnerID(ctx context.Context, rawTestCaseID string) (string, error) {
	id, ok := project.NormalizeUUID(rawTestCaseID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetTestCaseOwnerID(ctx, id)
}

// Create validates input, verifies project/target/feature/plan/observation provenance,
// creates a test case strictly initialized to review_status='ai_suggested', syncs any
// unlocked test_plan hash, and logs test_case.created atomically.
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

	caseID, err := target.NewRandomUUIDv4()
	if err != nil {
		return Detail{}, fmt.Errorf("generate test case uuid: %w", err)
	}
	code := AutoGenerateCode(caseID)
	if norm.TestCaseCode != nil {
		code = *norm.TestCaseCode
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin create test case tx: %w", err)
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

	tgtState, err := s.targetRepo.GetWithOwnerForUpdateTx(ctx, tx, norm.TargetID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return Detail{}, &PolicyRejection{
				ReasonCode: "TARGET_NOT_FOUND_IN_PROJECT",
				Message:    "Target was not found in this project",
			}
		}
		return Detail{}, fmt.Errorf("lock target for test case: %w", err)
	}
	if tgtState.Target.ProjectID != projectID {
		return Detail{}, &PolicyRejection{
			ReasonCode: "TARGET_NOT_FOUND_IN_PROJECT",
			Message:    "Target was not found in this project",
		}
	}

	if norm.FeatureID != nil {
		exists, featErr := s.repo.FeatureExistsInProjectTx(ctx, tx, projectID, *norm.FeatureID)
		if featErr != nil {
			return Detail{}, featErr
		}
		if !exists {
			return Detail{}, &PolicyRejection{
				ReasonCode: "FEATURE_NOT_FOUND_IN_PROJECT",
				Message:    "Feature was not found in this project",
			}
		}
	}

	if err := s.validateObservationProvenanceTx(ctx, tx, projectID, tgtState.Target.ID, norm.ObservationID, norm.ExplorationID); err != nil {
		return Detail{}, err
	}

	if norm.TestPlanID != nil {
		if err := s.validateAssignablePlanTx(ctx, tx, projectID, tgtState.Target.ID, *norm.TestPlanID); err != nil {
			return Detail{}, err
		}
	}

	created, err := s.repo.CreateTx(ctx, tx, CreateParams{
		ID:             caseID,
		ProjectID:      projectID,
		TargetID:       tgtState.Target.ID,
		FeatureID:      norm.FeatureID,
		TestPlanID:     norm.TestPlanID,
		ObservationID:  norm.ObservationID,
		TestCaseCode:   code,
		Classification: norm.Classification,
		Title:          norm.Title,
		Objective:      norm.Objective,
		SourceType:     norm.SourceType,
		Priority:       norm.Priority,
		Preconditions:  norm.Preconditions,
		TestData:       norm.TestData,
		Steps:          norm.Steps,
		ExpectedResult: norm.ExpectedResult,
		Assertions:     norm.Assertions,
		Dependencies:   norm.Dependencies,
		Assignee1:      norm.Assignee1,
		Assignee2:      norm.Assignee2,
		Notes:          norm.Notes,
		IsEnabled:      *norm.IsEnabled,
		OrderIndex:     norm.OrderIndex,
		CreatedBy:      actorID,
	})
	if err != nil {
		return Detail{}, err
	}

	if created.TestPlanID != nil {
		if err := s.refreshUnlockedPlanHashTx(ctx, tx, actorID, actor.ActorIP, projectID, *created.TestPlanID, "test_case_added"); err != nil {
			return Detail{}, err
		}
	}

	meta := map[string]any{
		"test_case_code": created.TestCaseCode,
		"source_type":    created.SourceType,
		"review_status":  created.ReviewStatus,
		"target_id":      created.TargetID,
	}
	if created.FeatureID != nil {
		meta["feature_id"] = *created.FeatureID
	}
	if created.TestPlanID != nil {
		meta["test_plan_id"] = *created.TestPlanID
	}
	if created.ObservationID != nil {
		meta["observation_id"] = *created.ObservationID
	}

	projID := created.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_case.created",
		EntityType: "test_cases",
		EntityID:   created.ID,
		ProjectID:  &projID,
		Metadata:   meta,
	}); err != nil {
		return Detail{}, fmt.Errorf("record test_case.created audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit create test case tx: %w", err)
	}
	return s.GetDetail(ctx, actorID, created.ID)
}

// List returns paginated test cases and dynamic summary counters strictly scoped to projectID.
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

// ListForExport validates project ownership and returns up to maxRows test cases matching filter.
func (s *Service) ListForExport(ctx context.Context, actorID, rawProjectID string, filter ListFilter, maxRows int) ([]TestCase, bool, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return nil, false, ErrValidation
	}
	projectID, ok := project.NormalizeUUID(rawProjectID)
	if !ok {
		return nil, false, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return nil, false, err
	}

	state, err := s.repo.GetProjectOwnerState(ctx, projectID)
	if err != nil {
		return nil, false, err
	}
	if state.OwnerID != normActor {
		return nil, false, ErrForbidden
	}

	return s.repo.ListForExport(ctx, projectID, normFilter, maxRows)
}

// GetDetail returns TestCase detail, provenance, review metadata, and execution history after ownership check.
func (s *Service) GetDetail(ctx context.Context, actorID, rawTestCaseID string) (Detail, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Detail{}, ErrValidation
	}
	testCaseID, ok := project.NormalizeUUID(rawTestCaseID)
	if !ok {
		return Detail{}, ErrValidation
	}

	detail, ownerID, err := s.repo.GetDetailWithOwner(ctx, testCaseID)
	if err != nil {
		return Detail{}, err
	}
	if ownerID != normActor {
		return Detail{}, ErrForbidden
	}
	return detail, nil
}

// Update updates allowed fields while preserving execution history. When an approved test case
// undergoes material content changes, review_status resets to 'ai_suggested' for re-review.
func (s *Service) Update(ctx context.Context, actor ActorContext, rawTestCaseID string, in UpdateInput) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	testCaseID, ok := project.NormalizeUUID(rawTestCaseID)
	if !ok {
		return Detail{}, ErrValidation
	}
	if !hasAnyUpdateField(in) {
		return Detail{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin update test case tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, projState, err := s.repo.LockForUpdateTx(ctx, tx, testCaseID)
	if err != nil {
		return Detail{}, err
	}
	if projState.OwnerID != actorID {
		return Detail{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Detail{}, ErrProjectArchived
	}

	if err := s.guardTestCaseMutableTx(ctx, tx, existing); err != nil {
		return Detail{}, err
	}

	next := existing
	changedFields := make([]string, 0, 16)
	contentChanged := false
	oldPlanID := existing.TestPlanID

	if in.ClearFeatureID {
		if next.FeatureID != nil {
			next.FeatureID = nil
			changedFields = append(changedFields, "feature_id")
		}
	} else if in.FeatureID != nil {
		fid, ferr := NormalizeOptionalUUID(in.FeatureID)
		if ferr != nil {
			return Detail{}, ferr
		}
		if fid != nil {
			exists, existsErr := s.repo.FeatureExistsInProjectTx(ctx, tx, existing.ProjectID, *fid)
			if existsErr != nil {
				return Detail{}, existsErr
			}
			if !exists {
				return Detail{}, &PolicyRejection{
					ReasonCode: "FEATURE_NOT_FOUND_IN_PROJECT",
					Message:    "Feature was not found in this project",
				}
			}
		}
		if !equalStrPtr(next.FeatureID, fid) {
			next.FeatureID = fid
			changedFields = append(changedFields, "feature_id")
		}
	}

	if in.ClearTestPlanID {
		if next.TestPlanID != nil {
			next.TestPlanID = nil
			changedFields = append(changedFields, "test_plan_id")
		}
	} else if in.TestPlanID != nil {
		pid, perr := NormalizeOptionalUUID(in.TestPlanID)
		if perr != nil {
			return Detail{}, perr
		}
		if pid != nil && !equalStrPtr(existing.TestPlanID, pid) {
			if err := s.validateAssignablePlanTx(ctx, tx, existing.ProjectID, existing.TargetID, *pid); err != nil {
				return Detail{}, err
			}
		}
		if !equalStrPtr(next.TestPlanID, pid) {
			next.TestPlanID = pid
			changedFields = append(changedFields, "test_plan_id")
		}
	}

	if in.TestCaseCode != nil {
		code, cerr := NormalizeCode(*in.TestCaseCode)
		if cerr != nil {
			return Detail{}, cerr
		}
		if code != existing.TestCaseCode {
			next.TestCaseCode = code
			changedFields = append(changedFields, "test_case_code")
			contentChanged = true
		}
	}
	if in.Classification != nil {
		cls := strings.TrimSpace(*in.Classification)
		if !IsValidClassification(cls) {
			return Detail{}, ErrValidation
		}
		if cls != existing.Classification {
			next.Classification = cls
			changedFields = append(changedFields, "classification")
			contentChanged = true
		}
	}
	if in.Title != nil {
		t, terr := NormalizeTitle(*in.Title)
		if terr != nil {
			return Detail{}, terr
		}
		if t != existing.Title {
			next.Title = t
			changedFields = append(changedFields, "title")
			contentChanged = true
		}
	}
	if in.Objective != nil {
		obj, oerr := NormalizeText(*in.Objective, 0, MaxTextLength, false)
		if oerr != nil {
			return Detail{}, oerr
		}
		if obj != existing.Objective {
			next.Objective = obj
			changedFields = append(changedFields, "objective")
			contentChanged = true
		}
	}
	if in.Priority != nil {
		pr := strings.TrimSpace(*in.Priority)
		if !IsValidPriority(pr) {
			return Detail{}, ErrValidation
		}
		if pr != existing.Priority {
			next.Priority = pr
			changedFields = append(changedFields, "priority")
			contentChanged = true
		}
	}
	if in.Preconditions != nil {
		pc, perr := NormalizeText(*in.Preconditions, 0, MaxTextLength, false)
		if perr != nil {
			return Detail{}, perr
		}
		if pc != existing.Preconditions {
			next.Preconditions = pc
			changedFields = append(changedFields, "preconditions")
			contentChanged = true
		}
	}
	if in.TestData != nil {
		td, tderr := NormalizeJSONObject(*in.TestData)
		if tderr != nil {
			return Detail{}, tderr
		}
		next.TestData = td
		changedFields = append(changedFields, "test_data")
		contentChanged = true
	}
	if in.Steps != nil {
		st, sterr := NormalizeJSONArray(*in.Steps)
		if sterr != nil {
			return Detail{}, sterr
		}
		next.Steps = st
		changedFields = append(changedFields, "steps")
		contentChanged = true
	}
	if in.ExpectedResult != nil {
		er, ererr := NormalizeText(*in.ExpectedResult, 1, MaxTextLength, true)
		if ererr != nil {
			return Detail{}, ererr
		}
		if er != existing.ExpectedResult {
			next.ExpectedResult = er
			changedFields = append(changedFields, "expected_result")
			contentChanged = true
		}
	}
	if in.Assertions != nil {
		as, aserr := NormalizeJSONArray(*in.Assertions)
		if aserr != nil {
			return Detail{}, aserr
		}
		next.Assertions = as
		changedFields = append(changedFields, "assertions")
		contentChanged = true
	}
	if in.Dependencies != nil {
		dp, dperr := NormalizeStringSlice(*in.Dependencies)
		if dperr != nil {
			return Detail{}, dperr
		}
		next.Dependencies = dp
		changedFields = append(changedFields, "dependencies")
		contentChanged = true
	}
	if in.Assignee1 != nil {
		a1, aerr := NormalizeText(*in.Assignee1, 0, MaxAssigneeLength, true)
		if aerr != nil {
			return Detail{}, aerr
		}
		if a1 != existing.Assignee1 {
			next.Assignee1 = a1
			changedFields = append(changedFields, "assignee_1")
		}
	}
	if in.Assignee2 != nil {
		a2, aerr := NormalizeText(*in.Assignee2, 0, MaxAssigneeLength, true)
		if aerr != nil {
			return Detail{}, aerr
		}
		if a2 != existing.Assignee2 {
			next.Assignee2 = a2
			changedFields = append(changedFields, "assignee_2")
		}
	}
	if in.Notes != nil {
		nt, nerr := NormalizeText(*in.Notes, 0, MaxTextLength, false)
		if nerr != nil {
			return Detail{}, nerr
		}
		if nt != existing.Notes {
			next.Notes = nt
			changedFields = append(changedFields, "notes")
		}
	}
	if in.IsEnabled != nil && *in.IsEnabled != existing.IsEnabled {
		next.IsEnabled = *in.IsEnabled
		changedFields = append(changedFields, "is_enabled")
	}
	if in.OrderIndex != nil {
		if *in.OrderIndex < 0 {
			return Detail{}, ErrValidation
		}
		if *in.OrderIndex != existing.OrderIndex {
			next.OrderIndex = *in.OrderIndex
			changedFields = append(changedFields, "order_index")
		}
	}

	if len(changedFields) == 0 {
		if err := tx.Commit(); err != nil {
			return Detail{}, fmt.Errorf("commit noop update test case tx: %w", err)
		}
		return s.GetDetail(ctx, actorID, existing.ID)
	}

	reviewReset := false
	if contentChanged && existing.ReviewStatus == ReviewApproved {
		next.ReviewStatus = ReviewAISuggested
		reviewReset = true
		changedFields = append(changedFields, "review_status")
	}

	updated, err := s.repo.UpdateTx(ctx, tx, next)
	if err != nil {
		return Detail{}, err
	}

	if err := s.syncAffectedUnlockedPlansTx(ctx, tx, actorID, actor.ActorIP, updated.ProjectID, oldPlanID, updated.TestPlanID); err != nil {
		return Detail{}, err
	}

	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_case.updated",
		EntityType: "test_cases",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"changed_fields":               changedFields,
			"review_reset_to_ai_suggested": reviewReset,
			"review_status":                updated.ReviewStatus,
			"is_enabled":                   updated.IsEnabled,
		},
	}); err != nil {
		return Detail{}, fmt.Errorf("record test_case.updated audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit update test case tx: %w", err)
	}
	return s.GetDetail(ctx, actorID, updated.ID)
}

// Review records an owner-only approve or reject decision and writes an immutable
// test_case.reviewed audit record capturing reviewer ID and timestamp.
func (s *Service) Review(ctx context.Context, actor ActorContext, rawTestCaseID string, in ReviewInput) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	testCaseID, ok := project.NormalizeUUID(rawTestCaseID)
	if !ok {
		return Detail{}, ErrValidation
	}
	norm, err := NormalizeReviewInput(in)
	if err != nil {
		return Detail{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin review test case tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, projState, err := s.repo.LockForUpdateTx(ctx, tx, testCaseID)
	if err != nil {
		return Detail{}, err
	}
	if projState.OwnerID != actorID {
		return Detail{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Detail{}, ErrProjectArchived
	}
	if err := s.guardTestCaseMutableTx(ctx, tx, existing); err != nil {
		return Detail{}, err
	}

	updated, err := s.repo.UpdateReviewStatusTx(ctx, tx, existing.ProjectID, existing.ID, norm.Decision)
	if err != nil {
		return Detail{}, err
	}

	if updated.TestPlanID != nil && updated.ReviewStatus != existing.ReviewStatus {
		if err := s.refreshUnlockedPlanHashTx(ctx, tx, actorID, actor.ActorIP, updated.ProjectID, *updated.TestPlanID, "test_case_reviewed"); err != nil {
			return Detail{}, err
		}
	}

	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_case.reviewed",
		EntityType: "test_cases",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"decision":               norm.Decision,
			"previous_review_status": existing.ReviewStatus,
			"review_status":          updated.ReviewStatus,
			"review_note":            norm.ReviewNote,
		},
	}); err != nil {
		return Detail{}, fmt.Errorf("record test_case.reviewed audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit review test case tx: %w", err)
	}
	return s.GetDetail(ctx, actorID, updated.ID)
}

// SetEnabled enables or disables a test case without deleting execution history.
func (s *Service) SetEnabled(ctx context.Context, actor ActorContext, rawTestCaseID string, enabled bool) (Detail, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Detail{}, ErrValidation
	}
	testCaseID, ok := project.NormalizeUUID(rawTestCaseID)
	if !ok {
		return Detail{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Detail{}, fmt.Errorf("begin set test case enabled tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, projState, err := s.repo.LockForUpdateTx(ctx, tx, testCaseID)
	if err != nil {
		return Detail{}, err
	}
	if projState.OwnerID != actorID {
		return Detail{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Detail{}, ErrProjectArchived
	}
	if err := s.guardTestCaseMutableTx(ctx, tx, existing); err != nil {
		return Detail{}, err
	}

	if existing.IsEnabled == enabled {
		if err := tx.Commit(); err != nil {
			return Detail{}, fmt.Errorf("commit noop set enabled tx: %w", err)
		}
		return s.GetDetail(ctx, actorID, existing.ID)
	}

	updated, err := s.repo.SetEnabledTx(ctx, tx, existing.ProjectID, existing.ID, enabled)
	if err != nil {
		return Detail{}, err
	}
	if updated.TestPlanID != nil {
		if err := s.refreshUnlockedPlanHashTx(ctx, tx, actorID, actor.ActorIP, updated.ProjectID, *updated.TestPlanID, "test_case_toggled"); err != nil {
			return Detail{}, err
		}
	}

	eventType := "test_case.disabled"
	if enabled {
		eventType = "test_case.enabled"
	}
	projID := updated.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  eventType,
		EntityType: "test_cases",
		EntityID:   updated.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"test_case_code": updated.TestCaseCode,
			"is_enabled":     updated.IsEnabled,
		},
	}); err != nil {
		return Detail{}, fmt.Errorf("record %s audit log: %w", eventType, err)
	}

	if err := tx.Commit(); err != nil {
		return Detail{}, fmt.Errorf("commit set enabled tx: %w", err)
	}
	return s.GetDetail(ctx, actorID, updated.ID)
}

// Delete removes an execution-free test case while refusing hard delete if any
// test_case_executions history exists or if its bound plan has an active approval.
func (s *Service) Delete(ctx context.Context, actor ActorContext, rawTestCaseID string) error {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return ErrValidation
	}
	testCaseID, ok := project.NormalizeUUID(rawTestCaseID)
	if !ok {
		return ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete test case tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, projState, err := s.repo.LockForUpdateTx(ctx, tx, testCaseID)
	if err != nil {
		return err
	}
	if projState.OwnerID != actorID {
		return ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return ErrProjectArchived
	}

	execCount, err := s.repo.CountExecutionsTx(ctx, tx, existing.ProjectID, existing.ID)
	if err != nil {
		return err
	}
	if execCount > 0 {
		return ErrTestCaseHasExecutions
	}
	if err := s.guardTestCaseMutableTx(ctx, tx, existing); err != nil {
		return err
	}

	if err := s.repo.DeleteTx(ctx, tx, existing.ProjectID, existing.ID); err != nil {
		return err
	}

	if existing.TestPlanID != nil {
		if err := s.refreshUnlockedPlanHashTx(ctx, tx, actorID, actor.ActorIP, existing.ProjectID, *existing.TestPlanID, "test_case_deleted"); err != nil {
			return err
		}
	}

	projID := existing.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    &actorID,
		ActorIP:    actor.ActorIP,
		EventType:  "test_case.deleted",
		EntityType: "test_cases",
		EntityID:   existing.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"test_case_code": existing.TestCaseCode,
			"source_type":    existing.SourceType,
		},
	}); err != nil {
		return fmt.Errorf("record test_case.deleted audit log: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete test case tx: %w", err)
	}
	return nil
}

func (s *Service) validateObservationProvenanceTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	targetID string,
	observationID *string,
	explorationID *string,
) error {
	if observationID != nil {
		obs, found, err := s.repo.GetObservationContextTx(ctx, tx, projectID, *observationID)
		if err != nil {
			return err
		}
		if !found {
			return &PolicyRejection{
				ReasonCode: "OBSERVATION_NOT_FOUND_IN_PROJECT",
				Message:    "Observation was not found in this project",
			}
		}
		if obs.TargetID != targetID {
			return &PolicyRejection{
				ReasonCode: "OBSERVATION_TARGET_MISMATCH",
				Message:    "Observation belongs to an exploration for a different target",
			}
		}
		if explorationID != nil && obs.ExplorationID != *explorationID {
			return &PolicyRejection{
				ReasonCode: "OBSERVATION_EXPLORATION_MISMATCH",
				Message:    "Observation does not belong to the specified exploration_id",
			}
		}
		return nil
	}
	if explorationID != nil {
		exists, expTargetID, err := s.repo.ExplorationTargetInProjectTx(ctx, tx, projectID, *explorationID)
		if err != nil {
			return err
		}
		if !exists {
			return &PolicyRejection{
				ReasonCode: "EXPLORATION_NOT_FOUND_IN_PROJECT",
				Message:    "Exploration was not found in this project",
			}
		}
		if expTargetID != targetID {
			return &PolicyRejection{
				ReasonCode: "EXPLORATION_TARGET_MISMATCH",
				Message:    "Exploration belongs to a different target",
			}
		}
	}
	return nil
}

func (s *Service) validateAssignablePlanTx(ctx context.Context, tx *sql.Tx, projectID, targetID, planID string) error {
	pl, _, err := s.planRepo.LockForUpdateTx(ctx, tx, planID)
	if err != nil {
		if errors.Is(err, plan.ErrNotFound) {
			return &PolicyRejection{
				ReasonCode: "TEST_PLAN_NOT_FOUND_IN_PROJECT",
				Message:    "Test plan was not found in this project",
			}
		}
		return fmt.Errorf("lock test plan for test case: %w", err)
	}
	if pl.ProjectID != projectID {
		return &PolicyRejection{
			ReasonCode: "TEST_PLAN_NOT_FOUND_IN_PROJECT",
			Message:    "Test plan was not found in this project",
		}
	}
	if pl.TargetID != targetID {
		return &PolicyRejection{
			ReasonCode: "TEST_PLAN_TARGET_MISMATCH",
			Message:    "Test plan belongs to a different target",
		}
	}
	if pl.Module != plan.ModuleAutomation {
		return &PolicyRejection{
			ReasonCode: "TEST_PLAN_MODULE_MISMATCH",
			Message:    "Test cases can only be linked to automation test plans",
		}
	}
	if pl.Status == plan.StatusArchived {
		return ErrPlanLocked
	}
	hasApproval, err := s.planRepo.HasActiveApprovalLockTx(ctx, tx, projectID, planID)
	if err != nil {
		return err
	}
	if hasApproval && s.approvalInvalidator == nil {
		return ErrBoundToActiveApproval
	}
	hasExec, err := s.planRepo.HasExecutionJobsTx(ctx, tx, projectID, planID)
	if err != nil {
		return err
	}
	if hasExec {
		return ErrPlanLocked
	}
	return nil
}

func (s *Service) guardTestCaseMutableTx(ctx context.Context, tx *sql.Tx, tc TestCase) error {
	if tc.LatestExecutionStatus == "QUEUED" || tc.LatestExecutionStatus == "RUNNING" {
		return ErrExecutionInFlight
	}
	inFlight, err := s.repo.HasInFlightExecutionTx(ctx, tx, tc.ProjectID, tc.ID)
	if err != nil {
		return err
	}
	if inFlight {
		return ErrExecutionInFlight
	}
	if tc.TestPlanID != nil && s.approvalInvalidator == nil {
		hasApproval, err := s.planRepo.HasActiveApprovalLockTx(ctx, tx, tc.ProjectID, *tc.TestPlanID)
		if err != nil {
			return err
		}
		if hasApproval {
			return ErrBoundToActiveApproval
		}
	}
	return nil
}

func (s *Service) syncAffectedUnlockedPlansTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	actorIP *string,
	projectID string,
	oldPlanID, newPlanID *string,
) error {
	if oldPlanID != nil {
		if err := s.refreshUnlockedPlanHashTx(ctx, tx, actorID, actorIP, projectID, *oldPlanID, "test_case_updated"); err != nil {
			return err
		}
	}
	if newPlanID != nil && !equalStrPtr(oldPlanID, newPlanID) {
		if err := s.refreshUnlockedPlanHashTx(ctx, tx, actorID, actorIP, projectID, *newPlanID, "test_case_attached"); err != nil {
			return err
		}
	}
	return nil
}

// refreshUnlockedPlanHashTx checks if live canonical plan_hash diverged from pl.PlanHash;
// if unchanged (e.g. non-hash metadata edit), leaves version and approvals intact.
// When diverged and the plan has no execution_jobs history, atomically invalidates
// unconsumed approvals and recomputes canonical plan_hash + bumps version.
func (s *Service) refreshUnlockedPlanHashTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	actorIP *string,
	projectID, planID, reason string,
) error {
	pl, _, err := s.planRepo.LockForUpdateTx(ctx, tx, planID)
	if err != nil {
		return err
	}
	if pl.ProjectID != projectID || pl.Status == plan.StatusArchived {
		return nil
	}
	hasExec, err := s.planRepo.HasExecutionJobsTx(ctx, tx, projectID, planID)
	if err != nil {
		return err
	}
	if hasExec {
		return nil
	}
	if s.approvalInvalidator == nil {
		hasApproval, lockErr := s.planRepo.HasActiveApprovalLockTx(ctx, tx, projectID, planID)
		if lockErr != nil {
			return lockErr
		}
		if hasApproval {
			return nil
		}
	}

	tgtState, err := s.targetRepo.GetWithOwnerForUpdateTx(ctx, tx, pl.TargetID)
	if err != nil {
		return fmt.Errorf("lock target for plan_hash sync: %w", err)
	}
	sc, err := s.scopeRepo.GetForUpdateTx(ctx, tx, pl.TargetID)
	if err != nil {
		return fmt.Errorf("lock scope for plan_hash sync: %w", err)
	}
	cases, err := s.planRepo.GetTestCasesByPlanTx(ctx, tx, projectID, planID)
	if err != nil {
		return err
	}

	// Only invalidate unconsumed approvals & bump version when snapshot hash actually diverges.
	liveAtCurrentVersion, _, err := plan.BuildCanonicalSnapshot(
		pl.ProjectID,
		pl.ID,
		pl.Version,
		pl.Module,
		pl.ScanMode,
		pl.Tools,
		pl.Parameters,
		tgtState.Target,
		sc,
		cases,
	)
	if err != nil {
		return err
	}
	if liveAtCurrentVersion.PlanHash == pl.PlanHash {
		return nil
	}

	if s.approvalInvalidator != nil {
		if _, invErr := s.approvalInvalidator.InvalidateByPlanTx(
			ctx, tx, actorID, actorIP, projectID, planID, reason,
		); invErr != nil {
			return fmt.Errorf("invalidate plan approvals on test case mutation: %w", invErr)
		}
	}

	nextVersion := pl.Version + 1
	res, _, err := plan.BuildCanonicalSnapshot(
		pl.ProjectID,
		pl.ID,
		nextVersion,
		pl.Module,
		pl.ScanMode,
		pl.Tools,
		pl.Parameters,
		tgtState.Target,
		sc,
		cases,
	)
	if err != nil {
		return err
	}

	if _, err := s.planRepo.UpdateTx(
		ctx, tx,
		pl.ProjectID, pl.ID,
		pl.Title, pl.ScanMode, pl.Tools, pl.Parameters,
		res.PlanHash, nextVersion, pl.Status,
	); err != nil {
		return err
	}
	return nil
}

func hasAnyUpdateField(in UpdateInput) bool {
	return in.FeatureID != nil || in.ClearFeatureID ||
		in.TestPlanID != nil || in.ClearTestPlanID ||
		in.TestCaseCode != nil || in.Classification != nil ||
		in.Title != nil || in.Objective != nil ||
		in.Priority != nil || in.Preconditions != nil ||
		in.TestData != nil || in.Steps != nil ||
		in.ExpectedResult != nil || in.Assertions != nil ||
		in.Dependencies != nil || in.Assignee1 != nil ||
		in.Assignee2 != nil || in.Notes != nil ||
		in.IsEnabled != nil || in.OrderIndex != nil
}

func equalStrPtr(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
