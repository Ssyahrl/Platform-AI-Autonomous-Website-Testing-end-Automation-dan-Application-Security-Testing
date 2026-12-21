package approval

import (
	"errors"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

func buildTestApprovalFixture(t *testing.T) (Approval, string, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 14, 17, 0, 0, 0, time.UTC)

	snapRes, err := planhash.BuildPlanHash(planhash.PlanSnapshot{
		ProjectID: "11111111-1111-4111-8111-111111111111",
		Target: planhash.TargetSnapshot{
			ID:                  "22222222-2222-4222-8222-222222222222",
			TargetType:          "web_url",
			CanonicalURL:        "https://staging.example.test",
			AuthorizationStatus: "declared_authorized",
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:      []string{"staging.example.test"},
			IncludePaths:      []string{"/*"},
			AllowedMethods:    []string{"GET", "POST"},
			MaxRequestsPerSec: 10,
			MaxCrawlDepth:     3,
			PrivacyLevel:      "standard",
			ConsentPolicy:     "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:         "33333333-3333-4333-8333-333333333333",
			Version:    1,
			Module:     "automation",
			ScanMode:   "functional",
			Tools:      []string{"playwright"},
			Parameters: map[string]any{"timeout_seconds": 600},
		},
	}, nil)
	if err != nil {
		t.Fatalf("BuildPlanHash: %v", err)
	}

	res, err := NewPendingApproval(
		"44444444-4444-4444-8444-444444444444",
		"11111111-1111-4111-8111-111111111111",
		"33333333-3333-4333-8333-333333333333",
		1,
		snapRes.PlanHash,
		snapRes.CanonicalSnapshot,
		"55555555-5555-4555-8555-555555555555",
		now,
	)
	if err != nil {
		t.Fatalf("NewPendingApproval: %v", err)
	}
	if res.AuditEvent.EventType != "approval.requested" {
		t.Fatalf("expected approval.requested event, got %q", res.AuditEvent.EventType)
	}
	return res.Approval, snapRes.PlanHash, now
}

func TestApprovalTransitionMatrixAndTerminalGuards(t *testing.T) {
	actorID := "66666666-6666-4666-8666-666666666666"

	// 1. Happy path: Pending Approval -> Approved -> Consumed -> Expired rejected -> Invalidated rejected.
	pending, hash, t0 := buildTestApprovalFixture(t)
	if pending.Status != StatusPendingApproval || pending.EffectiveState(t0) != StatusPendingApproval {
		t.Fatalf("expected Pending Approval, got %s (%s)", pending.Status, pending.EffectiveState(t0))
	}

	// Reject Approve with wrong expected_plan_hash or diverged live hash.
	otherHash := "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := Approve(pending, actorID, otherHash, hash, "note", t0); !errors.Is(err, ErrPlanHashMismatch) {
		t.Fatalf("Approve expected_plan_hash mismatch err = %v, want ErrPlanHashMismatch", err)
	}
	if _, err := Approve(pending, actorID, hash, otherHash, "note", t0); !errors.Is(err, ErrPlanHashMismatch) {
		t.Fatalf("Approve livePlanHash mismatch err = %v, want ErrPlanHashMismatch", err)
	}

	approvedRes, err := Approve(pending, actorID, hash, hash, "Scope verified", t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	approved := approvedRes.Approval
	if approved.Status != StatusApproved || approved.ExpiresAt == nil || !approved.ExpiresAt.Equal(t0.Add(time.Minute+24*time.Hour)) {
		t.Fatalf("unexpected Approved fields: %+v", approved)
	}
	if approvedRes.AuditEvent.EventType != "approval.approved" {
		t.Fatalf("expected approval.approved audit event, got %q", approvedRes.AuditEvent.EventType)
	}

	// Cannot approve or reject an already Approved approval.
	if _, err := Approve(approved, actorID, hash, hash, "", t0.Add(2*time.Minute)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("re-Approve err = %v, want ErrInvalidTransition", err)
	}
	if _, err := Reject(approved, actorID, "too late", t0.Add(2*time.Minute)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Reject Approved err = %v, want ErrInvalidTransition", err)
	}

	// Consume once succeeds -> EffectiveState becomes Consumed while Status stays Approved.
	consumeRes, err := Consume(approved, actorID, hash, t0.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("Consume failed: %v", err)
	}
	consumed := consumeRes.Approval
	if consumed.Status != StatusApproved || consumed.ExecutionsUsed != 1 || consumed.EffectiveState(t0.Add(2*time.Hour)) != EffectiveStateConsumed {
		t.Fatalf("unexpected Consumed state: status=%s used=%d eff=%s", consumed.Status, consumed.ExecutionsUsed, consumed.EffectiveState(t0.Add(2*time.Hour)))
	}
	if consumeRes.AuditEvent.EventType != "approval.consumed" {
		t.Fatalf("expected approval.consumed event, got %q", consumeRes.AuditEvent.EventType)
	}

	// Second consume attempt MUST fail with ErrAlreadyConsumed (single-use enforcement).
	if _, err := Consume(consumed, actorID, hash, t0.Add(3*time.Hour)); !errors.Is(err, ErrAlreadyConsumed) {
		t.Fatalf("second Consume err = %v, want ErrAlreadyConsumed", err)
	}
	if _, err := Invalidate(consumed, &actorID, "edit after execution", t0.Add(3*time.Hour)); !errors.Is(err, ErrAlreadyConsumed) {
		t.Fatalf("Invalidate consumed err = %v, want ErrAlreadyConsumed", err)
	}
}

func TestApprovalExpirationInvalidationRejectionAndTamperGuards(t *testing.T) {
	actorID := "66666666-6666-4666-8666-666666666666"
	pending, hash, t0 := buildTestApprovalFixture(t)

	// 1. Rejection requires >= 3 char decision_note and moves to terminal Rejected.
	if _, err := Reject(pending, actorID, "no", t0); !errors.Is(err, ErrMissingDecisionNote) {
		t.Fatalf("short Reject note err = %v, want ErrMissingDecisionNote", err)
	}
	rejRes, err := Reject(pending, actorID, "Missing scope bounds", t0)
	if err != nil {
		t.Fatalf("Reject failed: %v", err)
	}
	if rejRes.Approval.Status != StatusRejected || rejRes.AuditEvent.EventType != "approval.rejected" {
		t.Fatalf("unexpected Rejected result: %+v", rejRes)
	}
	if _, err := Approve(rejRes.Approval, actorID, hash, hash, "", t0); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Approve after Reject err = %v, want ErrInvalidTransition", err)
	}
	if _, err := Consume(rejRes.Approval, actorID, hash, t0); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Consume after Reject err = %v, want ErrInvalidTransition", err)
	}

	// 2. TTL 24h Expiration guard.
	approvedRes, err := Approve(pending, actorID, hash, hash, "OK", t0)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	approved := approvedRes.Approval

	// Before TTL (23h59m59s): Expire fails; ValidateCanConsume succeeds.
	beforeTTL := t0.Add(24*time.Hour - time.Second)
	if _, err := Expire(approved, beforeTTL); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("early Expire err = %v, want ErrInvalidTransition", err)
	}
	if err := ValidateCanConsume(approved, hash, beforeTTL); err != nil {
		t.Fatalf("ValidateCanConsume before TTL failed: %v", err)
	}

	// At exact TTL (24h): EffectiveState is Expired, Consume fails, Expire transitions cleanly.
	atTTL := t0.Add(24 * time.Hour)
	if approved.EffectiveState(atTTL) != StatusExpired {
		t.Fatalf("expected EffectiveState=Expired at TTL, got %s", approved.EffectiveState(atTTL))
	}
	if _, err := Consume(approved, actorID, hash, atTTL); !errors.Is(err, ErrAlreadyExpired) {
		t.Fatalf("Consume at TTL err = %v, want ErrAlreadyExpired", err)
	}
	expRes, err := Expire(approved, atTTL)
	if err != nil || expRes.Approval.Status != StatusExpired || expRes.AuditEvent.EventType != "approval.expired" {
		t.Fatalf("Expire at TTL failed: res=%+v err=%v", expRes, err)
	}
	if _, err := Invalidate(expRes.Approval, &actorID, "late", atTTL); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Invalidate Expired err = %v, want ErrInvalidTransition", err)
	}

	// 3. Invalidation on unconsumed Approved or Pending Approval blocks Consume.
	invRes, err := Invalidate(approved, &actorID, "scope changed", t0.Add(time.Minute))
	if err != nil || invRes.Approval.Status != StatusInvalidated || invRes.AuditEvent.EventType != "approval.invalidated" {
		t.Fatalf("Invalidate Approved failed: res=%+v err=%v", invRes, err)
	}
	if _, err := Consume(invRes.Approval, actorID, hash, t0.Add(2*time.Minute)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Consume Invalidated err = %v, want ErrInvalidTransition", err)
	}

	// 4. Immutable snapshot tampering detection.
	tampered := approved
	tampered.PlanSnapshot = []byte(`{"tampered":true}`)
	if err := ValidateCanConsume(tampered, hash, t0.Add(time.Minute)); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("tampered PlanSnapshot err = %v, want ErrInvalidSnapshot", err)
	}
}

func TestAutonomousEnvelopeApprovalAndReplanBounds(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	actorID := "66666666-6666-4666-8666-666666666666"

	// 1. Static 1.2 approval returns nil envelope and forbids autonomous replanning.
	pending12, hash12, t0 := buildTestApprovalFixture(t)
	app12Res, err := Approve(pending12, actorID, hash12, hash12, "Static ok", t0)
	if err != nil {
		t.Fatalf("Approve 1.2: %v", err)
	}
	if env, err := ExtractApprovedAutonomousEnvelope(app12Res.Approval); err != nil || env != nil {
		t.Fatalf("expected (nil, nil) on 1.2 approval, got (%+v, %v)", env, err)
	}
	baseEnv := planhash.AutonomousEnvelope{
		Mode:                 planhash.EnvelopeModeHybrid,
		AllowedHosts:         []string{"staging.example.test"},
		IncludePaths:         []string{"/*"},
		ExcludePaths:         []string{"/logout"},
		AllowedMethods:       []string{"GET", "POST"},
		MutationPolicy:       planhash.MutationPolicyFormTestBounded,
		MaxPages:             25,
		MaxReasoningSteps:    50,
		MaxReplans:           3,
		RepeatStateLimit:     2,
		AuthorizedAccountIDs: []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
	}
	if err := ValidateReplanWithinApproval(app12Res.Approval, baseEnv); !errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval) {
		t.Fatalf("1.2 replan err = %v, want ErrEnvelopeExpansionRequiresApproval", err)
	}

	// 2. Autonomous 1.3 approval allows bounded narrowing and blocks expansion/tampering.
	snap13, err := planhash.BuildPlanHash(planhash.PlanSnapshot{
		SchemaVersion: planhash.SchemaVersionAutonomous,
		ProjectID:     "11111111-1111-4111-8111-111111111111",
		Target: planhash.TargetSnapshot{
			ID:                  "22222222-2222-4222-8222-222222222222",
			TargetType:          "web_url",
			CanonicalURL:        "https://staging.example.test",
			AuthorizationStatus: "declared_authorized",
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:      []string{"staging.example.test"},
			IncludePaths:      []string{"/*"},
			ExcludePaths:      []string{"/logout"},
			AllowedMethods:    []string{"GET", "POST"},
			MaxRequestsPerSec: 10,
			MaxCrawlDepth:     3,
			PrivacyLevel:      "standard",
			ConsentPolicy:     "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:                 "33333333-3333-4333-8333-333333333333",
			Version:            1,
			Module:             "automation",
			ScanMode:           "functional",
			Tools:              []string{"playwright"},
			Parameters:         map[string]any{"timeout_seconds": 600},
			AutonomousEnvelope: &baseEnv,
		},
	}, nil)
	if err != nil {
		t.Fatalf("BuildPlanHash 1.3: %v", err)
	}
	pend13, err := NewPendingApproval(
		"44444444-4444-4444-8444-444444444445",
		"11111111-1111-4111-8111-111111111111",
		"33333333-3333-4333-8333-333333333333",
		1, snap13.PlanHash, snap13.CanonicalSnapshot, actorID, now,
	)
	if err != nil {
		t.Fatalf("NewPendingApproval 1.3: %v", err)
	}
	if _, err := ExtractApprovedAutonomousEnvelope(pend13.Approval); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("pending ExtractApprovedAutonomousEnvelope err = %v, want ErrInvalidTransition", err)
	}

	app13Res, err := Approve(pend13.Approval, actorID, snap13.PlanHash, snap13.PlanHash, "Autonomous envelope ok", now)
	if err != nil {
		t.Fatalf("Approve 1.3: %v", err)
	}
	lockedEnv, err := ExtractApprovedAutonomousEnvelope(app13Res.Approval)
	if err != nil || lockedEnv == nil || lockedEnv.MaxPages != 25 {
		t.Fatalf("ExtractApprovedAutonomousEnvelope failed: env=%+v err=%v", lockedEnv, err)
	}

	narrowed := *lockedEnv
	narrowed.Mode = planhash.EnvelopeModeTesting
	narrowed.IncludePaths = []string{"/checkout/*"}
	narrowed.MaxPages = 15
	if err := ValidateReplanWithinApproval(app13Res.Approval, narrowed); err != nil {
		t.Fatalf("valid narrowed replan rejected: %v", err)
	}

	expanded := *lockedEnv
	expanded.MaxPages = 26
	if err := ValidateReplanWithinApproval(app13Res.Approval, expanded); !errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval) {
		t.Fatalf("expanded MaxPages replan err = %v, want ErrEnvelopeExpansionRequiresApproval", err)
	}
}
