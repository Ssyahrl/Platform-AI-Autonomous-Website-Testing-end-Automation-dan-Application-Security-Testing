package approval

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

var allowedTransitions = map[string]map[string]struct{}{
	StatusDraft: {
		StatusPendingApproval: {},
		StatusInvalidated:     {},
	},
	StatusPendingApproval: {
		StatusApproved:    {},
		StatusRejected:    {},
		StatusInvalidated: {},
	},
	StatusApproved: {
		StatusExpired:     {},
		StatusInvalidated: {},
	},
	StatusRejected:    {},
	StatusInvalidated: {},
	StatusExpired:     {},
}

// CanTransition reports whether transitioning persisted status from `from` to `to`
// is allowed by the SENTRIQ approval state machine.
func CanTransition(from, to string) bool {
	targets, ok := allowedTransitions[from]
	if !ok {
		return false
	}
	_, allowed := targets[to]
	return allowed
}

// NewPendingApproval constructs a new Pending Approval instance bound to an immutable
// RFC 8785 canonical plan_snapshot and verified SHA-256 plan_hash.
func NewPendingApproval(
	id string,
	projectID string,
	testPlanID string,
	planVersion int,
	planHash string,
	planSnapshot []byte,
	requestedBy string,
	now time.Time,
) (TransitionResult, error) {
	normID, ok := project.NormalizeUUID(id)
	if !ok {
		return TransitionResult{}, fmt.Errorf("%w: invalid approval id", ErrValidation)
	}
	normProject, ok := project.NormalizeUUID(projectID)
	if !ok {
		return TransitionResult{}, fmt.Errorf("%w: invalid project id", ErrValidation)
	}
	normPlan, ok := project.NormalizeUUID(testPlanID)
	if !ok {
		return TransitionResult{}, fmt.Errorf("%w: invalid test_plan id", ErrValidation)
	}
	normRequester, ok := project.NormalizeUUID(requestedBy)
	if !ok {
		return TransitionResult{}, fmt.Errorf("%w: invalid requester user id", ErrValidation)
	}

	hashStr, snapBytes, err := validatePlanBinding(normProject, normPlan, planVersion, planHash, planSnapshot)
	if err != nil {
		return TransitionResult{}, err
	}
	if !planhash.IsValidSHA256Hex(hashStr) {
		return TransitionResult{}, fmt.Errorf("%w: invalid plan_hash format", ErrPlanHashMismatch)
	}
	computedHash, err := planhash.HashJSON(snapBytes)
	if err != nil || !planhash.EqualHash(computedHash, hashStr) {
		return TransitionResult{}, ErrInvalidSnapshot
	}
	canonicalBytes, err := planhash.Canonicalize(snapBytes)
	if err != nil {
		return TransitionResult{}, ErrInvalidSnapshot
	}

	reqAt := now.UTC()
	app := Approval{
		ID:             normID,
		ProjectID:      normProject,
		TestPlanID:     normPlan,
		PlanVersion:    planVersion,
		PlanHash:       hashStr,
		PlanSnapshot:   json.RawMessage(canonicalBytes),
		Status:         StatusPendingApproval,
		RequestedBy:    normRequester,
		DecisionNote:   "",
		MaxExecutions:  DefaultMaxExecutions,
		ExecutionsUsed: 0,
		RequestedAt:    reqAt,
	}

	return TransitionResult{
		Approval: app,
		AuditEvent: AuditEventSpec{
			EventType:  "approval.requested",
			EntityType: "approvals",
			EntityID:   app.ID,
			ProjectID:  app.ProjectID,
			ActorID:    &normRequester,
			Metadata: map[string]any{
				"test_plan_id":   app.TestPlanID,
				"plan_version":   app.PlanVersion,
				"plan_hash":      app.PlanHash,
				"status":         app.Status,
				"max_executions": app.MaxExecutions,
			},
		},
	}, nil
}

// Approve transitions a Pending Approval to Approved (24h TTL, single-use) after verifying
// expectedPlanHash == cur.PlanHash, livePlanHash == cur.PlanHash, and immutable snapshot integrity.
func Approve(
	cur Approval,
	actorID string,
	expectedPlanHash string,
	livePlanHash string,
	decisionNote string,
	now time.Time,
) (TransitionResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return TransitionResult{}, ErrValidation
	}
	if !CanTransition(cur.Status, StatusApproved) {
		return TransitionResult{}, fmt.Errorf("%w: cannot approve from status %q", ErrInvalidTransition, cur.Status)
	}
	if cur.IsConsumed() {
		return TransitionResult{}, ErrAlreadyConsumed
	}
	if !planhash.EqualHash(expectedPlanHash, cur.PlanHash) {
		return TransitionResult{}, fmt.Errorf("%w: expected_plan_hash does not match approval plan_hash", ErrPlanHashMismatch)
	}
	if !planhash.EqualHash(livePlanHash, cur.PlanHash) {
		return TransitionResult{}, fmt.Errorf("%w: live test plan hash diverged from approval plan_hash", ErrPlanHashMismatch)
	}
	if err := verifyImmutableSnapshot(cur); err != nil {
		return TransitionResult{}, err
	}
	note, err := NormalizeDecisionNote(decisionNote, 0)
	if err != nil {
		return TransitionResult{}, err
	}

	decidedAt := now.UTC()
	expiresAt := decidedAt.Add(ApprovalTTL)
	next := cur
	next.Status = StatusApproved
	next.DecidedBy = &normActor
	next.DecidedAt = &decidedAt
	next.ExpiresAt = &expiresAt
	next.InvalidatedAt = nil
	next.DecisionNote = note

	return TransitionResult{
		Approval: next,
		AuditEvent: AuditEventSpec{
			EventType:  "approval.approved",
			EntityType: "approvals",
			EntityID:   next.ID,
			ProjectID:  next.ProjectID,
			ActorID:    &normActor,
			Metadata: map[string]any{
				"test_plan_id":   next.TestPlanID,
				"plan_version":   next.PlanVersion,
				"plan_hash":      next.PlanHash,
				"expires_at":     expiresAt.Format(time.RFC3339),
				"max_executions": next.MaxExecutions,
			},
		},
	}, nil
}

// Reject transitions a Pending Approval to Rejected, requiring a rationale note.
func Reject(cur Approval, actorID, decisionNote string, now time.Time) (TransitionResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return TransitionResult{}, ErrValidation
	}
	if !CanTransition(cur.Status, StatusRejected) {
		return TransitionResult{}, fmt.Errorf("%w: cannot reject from status %q", ErrInvalidTransition, cur.Status)
	}
	note, err := NormalizeDecisionNote(decisionNote, MinRejectNoteLength)
	if err != nil {
		return TransitionResult{}, err
	}

	decidedAt := now.UTC()
	next := cur
	next.Status = StatusRejected
	next.DecidedBy = &normActor
	next.DecidedAt = &decidedAt
	next.DecisionNote = note

	return TransitionResult{
		Approval: next,
		AuditEvent: AuditEventSpec{
			EventType:  "approval.rejected",
			EntityType: "approvals",
			EntityID:   next.ID,
			ProjectID:  next.ProjectID,
			ActorID:    &normActor,
			Metadata: map[string]any{
				"test_plan_id":  next.TestPlanID,
				"plan_version":  next.PlanVersion,
				"plan_hash":     next.PlanHash,
				"decision_note": next.DecisionNote,
			},
		},
	}, nil
}

// Invalidate transitions an active, unconsumed approval (Draft, Pending Approval, or Approved
// with executions_used=0) to Invalidated when material target/scope/plan/test-case edits occur.
func Invalidate(cur Approval, actorID *string, reason string, now time.Time) (TransitionResult, error) {
	if !CanTransition(cur.Status, StatusInvalidated) {
		return TransitionResult{}, fmt.Errorf("%w: cannot invalidate from status %q", ErrInvalidTransition, cur.Status)
	}
	if cur.IsConsumed() {
		return TransitionResult{}, fmt.Errorf("%w: consumed approval cannot be invalidated", ErrAlreadyConsumed)
	}
	normReason, err := NormalizeReason(reason)
	if err != nil {
		return TransitionResult{}, err
	}

	var normActorPtr *string
	if actorID != nil {
		normActor, ok := project.NormalizeUUID(*actorID)
		if !ok {
			return TransitionResult{}, ErrValidation
		}
		normActorPtr = &normActor
	}

	invAt := now.UTC()
	prevStatus := cur.Status
	next := cur
	next.Status = StatusInvalidated
	next.InvalidatedAt = &invAt

	return TransitionResult{
		Approval: next,
		AuditEvent: AuditEventSpec{
			EventType:  "approval.invalidated",
			EntityType: "approvals",
			EntityID:   next.ID,
			ProjectID:  next.ProjectID,
			ActorID:    normActorPtr,
			Metadata: map[string]any{
				"test_plan_id":    next.TestPlanID,
				"plan_version":    next.PlanVersion,
				"plan_hash":       next.PlanHash,
				"previous_status": prevStatus,
				"reason":          normReason,
			},
		},
	}, nil
}

// Expire transitions an Approved approval whose expires_at <= now to persisted status Expired.
func Expire(cur Approval, now time.Time) (TransitionResult, error) {
	if !CanTransition(cur.Status, StatusExpired) {
		return TransitionResult{}, fmt.Errorf("%w: cannot expire from status %q", ErrInvalidTransition, cur.Status)
	}
	if cur.ExpiresAt == nil || cur.ExpiresAt.After(now.UTC()) {
		return TransitionResult{}, fmt.Errorf("%w: approval has not yet reached expires_at", ErrInvalidTransition)
	}

	next := cur
	next.Status = StatusExpired

	return TransitionResult{
		Approval: next,
		AuditEvent: AuditEventSpec{
			EventType:  "approval.expired",
			EntityType: "approvals",
			EntityID:   next.ID,
			ProjectID:  next.ProjectID,
			Metadata: map[string]any{
				"test_plan_id":    next.TestPlanID,
				"plan_version":    next.PlanVersion,
				"plan_hash":       next.PlanHash,
				"executions_used": next.ExecutionsUsed,
				"expires_at":      cur.ExpiresAt.UTC().Format(time.RFC3339),
			},
		},
	}, nil
}

// ValidateCanConsume verifies all preconditions required before an Approved approval can be
// consumed for an execution job: status=Approved, single-use quota unused, unexpired TTL,
// livePlanHash match, and immutable plan_snapshot hash integrity.
func ValidateCanConsume(cur Approval, livePlanHash string, now time.Time) error {
	switch cur.Status {
	case StatusApproved:
	case StatusExpired:
		return ErrAlreadyExpired
	case StatusRejected, StatusInvalidated, StatusPendingApproval, StatusDraft:
		return fmt.Errorf("%w: status %q is not executable", ErrInvalidTransition, cur.Status)
	default:
		return fmt.Errorf("%w: unknown status %q", ErrInvalidTransition, cur.Status)
	}

	if cur.IsConsumed() {
		return ErrAlreadyConsumed
	}
	if cur.IsExpiredAt(now) {
		return ErrAlreadyExpired
	}
	if !planhash.EqualHash(livePlanHash, cur.PlanHash) {
		return fmt.Errorf("%w: execution plan hash changed since approval", ErrPlanHashMismatch)
	}
	return verifyImmutableSnapshot(cur)
}

// Consume atomically marks the approval's single-use quota as used (executions_used = 1)
// while keeping persisted status = "Approved" for zero-contact attempt_number=2 trigger compatibility.
func Consume(cur Approval, actorID, livePlanHash string, now time.Time) (TransitionResult, error) {
	normActor, ok := project.NormalizeUUID(actorID)
	if !ok {
		return TransitionResult{}, ErrValidation
	}
	if err := ValidateCanConsume(cur, livePlanHash, now); err != nil {
		return TransitionResult{}, err
	}

	next := cur
	next.ExecutionsUsed = cur.MaxExecutions

	return TransitionResult{
		Approval: next,
		AuditEvent: AuditEventSpec{
			EventType:  "approval.consumed",
			EntityType: "approvals",
			EntityID:   next.ID,
			ProjectID:  next.ProjectID,
			ActorID:    &normActor,
			Metadata: map[string]any{
				"test_plan_id":    next.TestPlanID,
				"plan_version":    next.PlanVersion,
				"plan_hash":       next.PlanHash,
				"executions_used": next.ExecutionsUsed,
				"effective_state": EffectiveStateConsumed,
			},
		},
	}, nil
}

func verifyImmutableSnapshot(a Approval) error {
	if !isCanonicalJSONObject(a.PlanSnapshot) {
		return ErrInvalidSnapshot
	}
	computed, err := planhash.HashJSON(a.PlanSnapshot)
	if err != nil || !planhash.EqualHash(computed, a.PlanHash) {
		return ErrInvalidSnapshot
	}
	return nil
}

// ExtractApprovedAutonomousEnvelope verifies snapshot integrity on an Approved approval
// and returns the locked AutonomousEnvelope for schema_version="1.3" plans (or nil for static "1.2").
func ExtractApprovedAutonomousEnvelope(a Approval) (*planhash.AutonomousEnvelope, error) {
	if a.Status != StatusApproved {
		return nil, fmt.Errorf("%w: approval status is %q, require Approved", ErrInvalidTransition, a.Status)
	}
	if err := verifyImmutableSnapshot(a); err != nil {
		return nil, err
	}
	var snap planhash.PlanSnapshot
	if err := json.Unmarshal(a.PlanSnapshot, &snap); err != nil {
		return nil, ErrInvalidSnapshot
	}
	if snap.SchemaVersion == planhash.SchemaVersionStatic {
		if snap.Plan.AutonomousEnvelope != nil {
			return nil, ErrInvalidSnapshot
		}
		return nil, nil
	}
	if snap.SchemaVersion != planhash.SchemaVersionAutonomous || snap.Plan.AutonomousEnvelope == nil {
		return nil, ErrInvalidSnapshot
	}
	normEnv, err := planhash.NormalizeAndValidateEnvelope(*snap.Plan.AutonomousEnvelope)
	if err != nil {
		return nil, ErrInvalidSnapshot
	}
	return &normEnv, nil
}

// ValidateReplanWithinApproval guarantees that dynamic replanning candidate parameters stay
// strictly within the immutable AutonomousEnvelope locked by an Approved approval (ADR-016).
func ValidateReplanWithinApproval(a Approval, candidate planhash.AutonomousEnvelope) error {
	lockedEnv, err := ExtractApprovedAutonomousEnvelope(a)
	if err != nil {
		return err
	}
	if lockedEnv == nil {
		return fmt.Errorf("%w: static schema_version 1.2 approval does not permit autonomous replanning", planhash.ErrEnvelopeExpansionRequiresApproval)
	}
	return planhash.CheckEnvelopeExpansion(*lockedEnv, candidate)
}
