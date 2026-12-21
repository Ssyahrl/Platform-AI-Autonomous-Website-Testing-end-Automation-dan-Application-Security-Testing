package approval

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

const (
	// DefaultPage is the 1-based default list page.
	DefaultPage = project.DefaultPage
	// DefaultLimit is the default list page size.
	DefaultLimit = project.DefaultLimit
	// MaxLimit is the maximum list page size.
	MaxLimit = project.MaxLimit
)

var (
	// ErrNilPlanRepository indicates a nil *plan.Repository was supplied.
	ErrNilPlanRepository = errors.New("approval: plan repository must not be nil")
	// ErrNilTargetRepository indicates a nil *target.Repository was supplied.
	ErrNilTargetRepository = errors.New("approval: target repository must not be nil")
	// ErrNilScopeRepository indicates a nil *scope.Repository was supplied.
	ErrNilScopeRepository = errors.New("approval: scope repository must not be nil")
	// ErrProjectArchived indicates approval mutations cannot run on an archived project (HTTP 409).
	ErrProjectArchived = errors.New("approval: archived project cannot be modified")
	// ErrPlanArchived indicates approvals cannot be requested or approved for an archived plan (HTTP 409).
	ErrPlanArchived = errors.New("approval: archived test plan cannot be approved")
	// ErrActiveApprovalExists indicates the plan already has an active Pending or Approved approval (HTTP 409).
	ErrActiveApprovalExists = errors.New("approval: test plan already has an active approval")
	// ErrPlanNotReady indicates target/scope/test-case semantic readiness failed (HTTP 422).
	ErrPlanNotReady = errors.New("approval: test plan is not ready for approval")
	// ErrRetryNotEligible indicates attempt_number=2 retry failed zero-contact/status rules (HTTP 409).
	ErrRetryNotEligible = errors.New("approval: zero-contact retry not permitted")
)

// AuditRecorder appends immutable audit records inside an active PostgreSQL transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, tx *sql.Tx, input auditlog.EntryInput) (auditlog.Entry, error)
}

// ActorContext aliases project.ActorContext for audit attribution.
type ActorContext = project.ActorContext

// ServiceOption customizes optional Service behavior (primarily clock injection for testing).
type ServiceOption func(*Service)

// WithClock overrides the UTC clock source used for approval timestamps and TTL enforcement.
func WithClock(nowFn func() time.Time) ServiceOption {
	return func(s *Service) {
		if nowFn != nil {
			s.nowFn = nowFn
		}
	}
}

// Service implements transactional approval governance, anti-TOCTOU hash checks,
// atomic invalidation, 24h expiration, single-use consumption, and zero-contact retry validation.
type Service struct {
	db         *sql.DB
	repo       *Repository
	planRepo   *plan.Repository
	targetRepo *target.Repository
	scopeRepo  *scope.Repository
	audit      AuditRecorder
	nowFn      func() time.Time
}

// NewService constructs an approval Service.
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
		return nil, errors.New("approval: repository must not be nil")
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
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// Now returns the current UTC time from the configured clock.
func (s *Service) Now() time.Time {
	return s.nowFn().UTC()
}

// LookupApprovalOwnerID returns the owning project's user UUID for rawApprovalID.
func (s *Service) LookupApprovalOwnerID(ctx context.Context, rawApprovalID string) (string, error) {
	id, ok := project.NormalizeUUID(rawApprovalID)
	if !ok {
		return "", ErrValidation
	}
	return s.repo.GetApprovalOwnerID(ctx, id)
}

// RequestForPlan submits an active, ready test plan for approval in state Pending Approval,
// locking its canonical RFC 8785 snapshot & SHA-256 plan_hash and recording approval.requested.
func (s *Service) RequestForPlan(ctx context.Context, actor ActorContext, rawPlanID string) (Approval, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Approval{}, ErrValidation
	}
	planID, ok := project.NormalizeUUID(rawPlanID)
	if !ok {
		return Approval{}, ErrValidation
	}

	appID, err := target.NewRandomUUIDv4()
	if err != nil {
		return Approval{}, fmt.Errorf("generate approval uuid: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Approval{}, fmt.Errorf("begin request approval tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	pl, projState, err := s.planRepo.LockForUpdateTx(ctx, tx, planID)
	if err != nil {
		if errors.Is(err, plan.ErrNotFound) {
			return Approval{}, ErrNotFound
		}
		return Approval{}, fmt.Errorf("lock plan for approval request: %w", err)
	}
	if projState.OwnerID != actorID {
		return Approval{}, ErrForbidden
	}
	if projState.Status == project.StatusArchived {
		return Approval{}, ErrProjectArchived
	}
	if pl.Status == plan.StatusArchived {
		return Approval{}, ErrPlanArchived
	}

	// Expire any overdue active Approved approvals on this plan first inside TX if applicable,
	// then ensure no active Pending Approval or unexpired/unconsumed Approved approval exists.
	now := s.Now()
	activeList, err := s.repo.LockActiveUnconsumedByPlanTx(ctx, tx, pl.ProjectID, pl.ID)
	if err != nil {
		return Approval{}, err
	}
	for _, act := range activeList {
		if act.IsExpiredAt(now) {
			if _, expErr := s.expireInsideTx(ctx, tx, actor.ActorIP, act, now); expErr != nil {
				return Approval{}, expErr
			}
			continue
		}
		return Approval{}, ErrActiveApprovalExists
	}

	tgtState, err := s.targetRepo.GetWithOwnerForUpdateTx(ctx, tx, pl.TargetID)
	if err != nil {
		return Approval{}, fmt.Errorf("lock plan target: %w", err)
	}
	sc, err := s.scopeRepo.GetForUpdateTx(ctx, tx, pl.TargetID)
	if err != nil {
		return Approval{}, fmt.Errorf("lock plan scope: %w", err)
	}
	tcSnapshots, err := s.planRepo.GetTestCasesByPlanTx(ctx, tx, pl.ProjectID, pl.ID)
	if err != nil {
		return Approval{}, err
	}

	if err := validateReadinessForSubmission(pl, tgtState.Target, sc, tcSnapshots); err != nil {
		return Approval{}, err
	}

	hashRes, _, err := plan.BuildCanonicalSnapshot(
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
		return Approval{}, fmt.Errorf("build canonical snapshot for approval: %w", err)
	}
	if hashRes.PlanHash != pl.PlanHash {
		return Approval{}, ErrPlanHashMismatch
	}

	trans, err := NewPendingApproval(
		appID,
		pl.ProjectID,
		pl.ID,
		pl.Version,
		pl.PlanHash,
		hashRes.CanonicalSnapshot,
		actorID,
		now,
	)
	if err != nil {
		return Approval{}, err
	}

	created, err := s.repo.CreateTx(ctx, tx, trans.Approval)
	if err != nil {
		return Approval{}, err
	}

	if err := s.recordTransitionAuditTx(ctx, tx, actor.ActorIP, trans.AuditEvent); err != nil {
		return Approval{}, err
	}

	if err := tx.Commit(); err != nil {
		return Approval{}, fmt.Errorf("commit request approval tx: %w", err)
	}
	return created, nil
}

// GetDetail returns one Approval after verifying project ownership.
func (s *Service) GetDetail(ctx context.Context, actorID, rawApprovalID string) (Approval, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Approval{}, ErrValidation
	}
	appID, ok := project.NormalizeUUID(rawApprovalID)
	if !ok {
		return Approval{}, ErrValidation
	}

	app, ownerID, err := s.repo.GetByIDWithOwner(ctx, appID)
	if err != nil {
		return Approval{}, err
	}
	if ownerID != normActor {
		return Approval{}, ErrForbidden
	}
	return app, nil
}

// List returns paginated approvals strictly owned by actorID.
// If filter.ProjectID is specified, project existence and ownership are verified explicitly.
func (s *Service) List(ctx context.Context, actorID string, filter ListFilter) (ListResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return ListResult{}, ErrValidation
	}
	normFilter, err := NormalizeListFilter(filter)
	if err != nil {
		return ListResult{}, err
	}

	if normFilter.ProjectID != nil {
		var owner string
		err := s.db.QueryRowContext(ctx, `SELECT created_by::text FROM projects WHERE id = $1::uuid`, *normFilter.ProjectID).Scan(&owner)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ListResult{}, ErrNotFound
			}
			return ListResult{}, fmt.Errorf("lookup filter project owner: %w", err)
		}
		if owner != normActor {
			return ListResult{}, ErrForbidden
		}
	}

	return s.repo.ListByOwner(ctx, normActor, normFilter, s.Now())
}

// Approve validates ownership, expected_plan_hash, live plan hash, and immutable snapshot integrity,
// transitions Pending Approval -> Approved (24h TTL, single-use), and records approval.approved atomically.
func (s *Service) Approve(
	ctx context.Context,
	actor ActorContext,
	rawApprovalID string,
	expectedPlanHash string,
	decisionNote string,
) (Approval, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Approval{}, ErrValidation
	}
	appID, ok := project.NormalizeUUID(rawApprovalID)
	if !ok {
		return Approval{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Approval{}, fmt.Errorf("begin approve tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	cur, ownerID, projStatus, err := s.repo.LockForUpdateTx(ctx, tx, appID)
	if err != nil {
		return Approval{}, err
	}
	if ownerID != actorID {
		return Approval{}, ErrForbidden
	}
	if projStatus == project.StatusArchived {
		return Approval{}, ErrProjectArchived
	}

	// Also lock the parent test_plan, target, scope, and test cases so no concurrent edit can race.
	pl, _, err := s.planRepo.LockForUpdateTx(ctx, tx, cur.TestPlanID)
	if err != nil {
		return Approval{}, fmt.Errorf("lock plan for approve: %w", err)
	}
	if pl.Status == plan.StatusArchived {
		return Approval{}, ErrPlanArchived
	}
	tgtState, err := s.targetRepo.GetWithOwnerForUpdateTx(ctx, tx, pl.TargetID)
	if err != nil {
		return Approval{}, fmt.Errorf("lock target for approve: %w", err)
	}
	sc, err := s.scopeRepo.GetForUpdateTx(ctx, tx, pl.TargetID)
	if err != nil {
		return Approval{}, fmt.Errorf("lock scope for approve: %w", err)
	}
	tcSnapshots, err := s.planRepo.GetTestCasesByPlanTx(ctx, tx, pl.ProjectID, pl.ID)
	if err != nil {
		return Approval{}, err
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
		tcSnapshots,
	)
	if err != nil {
		return Approval{}, fmt.Errorf("compute live plan_hash during approve: %w", err)
	}
	if pl.PlanHash != cur.PlanHash {
		return Approval{}, fmt.Errorf("%w: stored plan hash changed since approval request", ErrPlanHashMismatch)
	}

	trans, err := Approve(cur, actorID, strings.TrimSpace(expectedPlanHash), liveRes.PlanHash, decisionNote, s.Now())
	if err != nil {
		return Approval{}, err
	}

	updated, err := s.repo.UpdateDecisionTx(ctx, tx, trans.Approval)
	if err != nil {
		return Approval{}, err
	}

	if err := s.recordTransitionAuditTx(ctx, tx, actor.ActorIP, trans.AuditEvent); err != nil {
		return Approval{}, err
	}

	if err := tx.Commit(); err != nil {
		return Approval{}, fmt.Errorf("commit approve tx: %w", err)
	}
	return updated, nil
}

// Reject validates ownership and decision_note, transitions Pending Approval -> Rejected,
// and records approval.rejected atomically.
func (s *Service) Reject(ctx context.Context, actor ActorContext, rawApprovalID, decisionNote string) (Approval, error) {
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Approval{}, ErrValidation
	}
	appID, ok := project.NormalizeUUID(rawApprovalID)
	if !ok {
		return Approval{}, ErrValidation
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Approval{}, fmt.Errorf("begin reject tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	cur, ownerID, projStatus, err := s.repo.LockForUpdateTx(ctx, tx, appID)
	if err != nil {
		return Approval{}, err
	}
	if ownerID != actorID {
		return Approval{}, ErrForbidden
	}
	if projStatus == project.StatusArchived {
		return Approval{}, ErrProjectArchived
	}

	trans, err := Reject(cur, actorID, decisionNote, s.Now())
	if err != nil {
		return Approval{}, err
	}

	updated, err := s.repo.UpdateDecisionTx(ctx, tx, trans.Approval)
	if err != nil {
		return Approval{}, err
	}

	if err := s.recordTransitionAuditTx(ctx, tx, actor.ActorIP, trans.AuditEvent); err != nil {
		return Approval{}, err
	}

	if err := tx.Commit(); err != nil {
		return Approval{}, fmt.Errorf("commit reject tx: %w", err)
	}
	return updated, nil
}

// InvalidateByPlanTx atomically invalidates all Draft, Pending Approval, and unconsumed Approved
// approvals for planID inside tx, recording approval.invalidated audit events.
// Consumed approvals (executions_used = 1) are strictly preserved and never invalidated.
func (s *Service) InvalidateByPlanTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	actorIP *string,
	projectID string,
	planID string,
	reason string,
) ([]string, error) {
	if tx == nil {
		return nil, ErrNilTx
	}
	locked, err := s.repo.LockActiveUnconsumedByPlanTx(ctx, tx, projectID, planID)
	if err != nil {
		return nil, err
	}
	return s.invalidateListTx(ctx, tx, actorID, actorIP, locked, reason)
}

// InvalidateByTargetTx atomically invalidates all Draft, Pending Approval, and unconsumed Approved
// approvals belonging to test_plans for targetID inside tx, recording approval.invalidated audit events.
func (s *Service) InvalidateByTargetTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	actorIP *string,
	projectID string,
	targetID string,
	reason string,
) ([]string, error) {
	if tx == nil {
		return nil, ErrNilTx
	}
	locked, err := s.repo.LockActiveUnconsumedByTargetTx(ctx, tx, projectID, targetID)
	if err != nil {
		return nil, err
	}
	return s.invalidateListTx(ctx, tx, actorID, actorIP, locked, reason)
}

func (s *Service) invalidateListTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	actorIP *string,
	approvals []Approval,
	reason string,
) ([]string, error) {
	if len(approvals) == 0 {
		return []string{}, nil
	}
	now := s.Now()
	invalidatedIDs := make([]string, 0, len(approvals))
	for _, cur := range approvals {
		if cur.IsConsumed() {
			continue
		}
		var actorPtr *string
		if strings.TrimSpace(actorID) != "" {
			idCopy := actorID
			actorPtr = &idCopy
		}
		trans, err := Invalidate(cur, actorPtr, reason, now)
		if err != nil {
			return nil, err
		}
		updated, err := s.repo.MarkInvalidatedTx(ctx, tx, trans.Approval)
		if err != nil {
			return nil, err
		}
		if err := s.recordTransitionAuditTx(ctx, tx, actorIP, trans.AuditEvent); err != nil {
			return nil, err
		}
		invalidatedIDs = append(invalidatedIDs, updated.ID)
	}
	return invalidatedIDs, nil
}

// ExpireOverdue transitions any Approved approvals whose expires_at <= now to persisted
// status Expired and records approval.expired audit events atomically.
func (s *Service) ExpireOverdue(ctx context.Context) ([]string, error) {
	now := s.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin expire overdue approvals tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	overdue, err := s.repo.LockExpiredApprovedTx(ctx, tx, now)
	if err != nil {
		return nil, err
	}
	expiredIDs := make([]string, 0, len(overdue))
	for _, cur := range overdue {
		exp, err := s.expireInsideTx(ctx, tx, nil, cur, now)
		if err != nil {
			return nil, err
		}
		expiredIDs = append(expiredIDs, exp.ID)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit expire overdue approvals tx: %w", err)
	}
	return expiredIDs, nil
}

func (s *Service) expireInsideTx(ctx context.Context, tx *sql.Tx, actorIP *string, cur Approval, now time.Time) (Approval, error) {
	trans, err := Expire(cur, now)
	if err != nil {
		return Approval{}, err
	}
	updated, err := s.repo.MarkExpiredTx(ctx, tx, cur.ID, now)
	if err != nil {
		return Approval{}, err
	}
	if err := s.recordTransitionAuditTx(ctx, tx, actorIP, trans.AuditEvent); err != nil {
		return Approval{}, err
	}
	return updated, nil
}

// ConsumeForPrimaryExecutionTx validates ownership, livePlanHash, TTL, and snapshot integrity,
// atomically consumes the approval's single-use quota (executions_used = 1) inside caller tx,
// and logs approval.consumed in the same transaction so any downstream job insert failure rolls back quota.
func (s *Service) ConsumeForPrimaryExecutionTx(
	ctx context.Context,
	tx *sql.Tx,
	actor ActorContext,
	rawApprovalID string,
	livePlanHash string,
) (Approval, error) {
	if tx == nil {
		return Approval{}, ErrNilTx
	}
	actorID, ok := project.NormalizeUUID(actor.UserID)
	if !ok {
		return Approval{}, ErrValidation
	}
	appID, ok := project.NormalizeUUID(rawApprovalID)
	if !ok {
		return Approval{}, ErrValidation
	}

	cur, ownerID, projStatus, err := s.repo.LockForUpdateTx(ctx, tx, appID)
	if err != nil {
		return Approval{}, err
	}
	if ownerID != actorID {
		return Approval{}, ErrForbidden
	}
	if projStatus == project.StatusArchived {
		return Approval{}, ErrProjectArchived
	}

	now := s.Now()
	if cur.Status == StatusApproved && cur.IsExpiredAt(now) {
		if _, expErr := s.expireInsideTx(ctx, tx, actor.ActorIP, cur, now); expErr != nil {
			return Approval{}, expErr
		}
		return Approval{}, ErrAlreadyExpired
	}

	trans, err := Consume(cur, actorID, livePlanHash, now)
	if err != nil {
		return Approval{}, err
	}

	consumed, err := s.repo.ConsumeAtomicTx(ctx, tx, cur.ID, livePlanHash, now)
	if err != nil {
		return Approval{}, err
	}

	if err := s.recordTransitionAuditTx(ctx, tx, actor.ActorIP, trans.AuditEvent); err != nil {
		return Approval{}, err
	}
	return consumed, nil
}

// ValidateZeroContactRetryTx validates that an attempt_number=2 retry can reuse the existing
// consumed approval without re-consuming quota or creating a new approval, staying compatible
// with trg_exec_jobs_approval_gate.
func (s *Service) ValidateZeroContactRetryTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID string,
	rawParentExecutionID string,
	livePlanHash string,
) (Approval, ParentExecutionState, error) {
	if tx == nil {
		return Approval{}, ParentExecutionState{}, ErrNilTx
	}
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return Approval{}, ParentExecutionState{}, ErrValidation
	}
	parentID, ok := project.NormalizeUUID(rawParentExecutionID)
	if !ok {
		return Approval{}, ParentExecutionState{}, ErrValidation
	}

	parent, err := s.repo.LockParentExecutionForRetryTx(ctx, tx, parentID)
	if err != nil {
		return Approval{}, ParentExecutionState{}, err
	}

	cur, ownerID, projStatus, err := s.repo.LockForUpdateTx(ctx, tx, parent.ApprovalID)
	if err != nil {
		return Approval{}, ParentExecutionState{}, err
	}
	if ownerID != normActor {
		return Approval{}, ParentExecutionState{}, ErrForbidden
	}
	if projStatus == project.StatusArchived {
		return Approval{}, ParentExecutionState{}, ErrProjectArchived
	}

	now := s.Now()
	if cur.Status != StatusApproved {
		return Approval{}, ParentExecutionState{}, ErrInvalidTransition
	}
	if cur.IsExpiredAt(now) {
		return Approval{}, ParentExecutionState{}, ErrAlreadyExpired
	}
	if cur.ExecutionsUsed != 1 {
		return Approval{}, ParentExecutionState{}, fmt.Errorf("%w: retry requires prior attempt_number=1 consumption", ErrRetryNotEligible)
	}
	if cur.PlanHash != livePlanHash {
		return Approval{}, ParentExecutionState{}, ErrPlanHashMismatch
	}
	if err := verifyImmutableSnapshot(cur); err != nil {
		return Approval{}, ParentExecutionState{}, err
	}

	if parent.AttemptNumber != 1 || parent.Status != "Failed" || parent.TargetContacted {
		return Approval{}, ParentExecutionState{}, fmt.Errorf("%w: parent execution must be attempt 1, Failed, and target_contacted=false", ErrRetryNotEligible)
	}

	return cur, parent, nil
}

func (s *Service) recordTransitionAuditTx(ctx context.Context, tx *sql.Tx, actorIP *string, ev AuditEventSpec) error {
	projID := ev.ProjectID
	if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
		ActorID:    ev.ActorID,
		ActorIP:    actorIP,
		EventType:  ev.EventType,
		EntityType: ev.EntityType,
		EntityID:   ev.EntityID,
		ProjectID:  &projID,
		Metadata:   ev.Metadata,
	}); err != nil {
		return fmt.Errorf("record %s audit log: %w", ev.EventType, err)
	}
	return nil
}

// NormalizeListFilter validates and applies pagination defaults to ListFilter.
func NormalizeListFilter(in ListFilter) (ListFilter, error) {
	out := ListFilter{
		Page:  in.Page,
		Limit: in.Limit,
	}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return ListFilter{}, ErrValidation
	}
	if in.ProjectID != nil {
		id, ok := project.NormalizeUUID(*in.ProjectID)
		if !ok {
			return ListFilter{}, ErrValidation
		}
		out.ProjectID = &id
	}
	if in.TestPlanID != nil {
		id, ok := project.NormalizeUUID(*in.TestPlanID)
		if !ok {
			return ListFilter{}, ErrValidation
		}
		out.TestPlanID = &id
	}
	if in.Status != nil {
		s := strings.TrimSpace(*in.Status)
		if !IsValidPersistedStatus(s) {
			return ListFilter{}, ErrValidation
		}
		out.Status = &s
	}
	return out, nil
}

func validateReadinessForSubmission(pl plan.Plan, tgt target.Target, sc scope.Scope, cases []planhash.TestCaseSnapshot) error {
	if tgt.AuthorizationStatus != target.AuthStatusDeclaredAuthorized {
		return fmt.Errorf("%w: target authorization_status must be declared_authorized (currently %q)", ErrPlanNotReady, tgt.AuthorizationStatus)
	}
	if pl.Module == plan.ModuleAutomation && pl.ScanMode == plan.ScanModeFunctional {
		if len(cases) == 0 {
			return fmt.Errorf("%w: functional automation plan requires at least one approved, enabled test case", ErrPlanNotReady)
		}
		for _, tc := range cases {
			if tc.ReviewStatus != "approved" || !tc.IsEnabled {
				return fmt.Errorf("%w: linked test case %s must be approved and enabled", ErrPlanNotReady, tc.TestCaseCode)
			}
		}
	}
	if pl.Module == plan.ModuleSecurity && pl.ScanMode == plan.ScanModeActive && !sc.AllowActiveScan {
		return fmt.Errorf("%w: active security scan requires target_scopes.allow_active_scan=true", ErrPlanNotReady)
	}
	if pl.Module == plan.ModuleAutomation && pl.ScanMode == plan.ScanModeAutoRegistration && !sc.AllowAutoRegister {
		return fmt.Errorf("%w: auto_registration scan requires target_scopes.allow_auto_register=true", ErrPlanNotReady)
	}
	return nil
}
