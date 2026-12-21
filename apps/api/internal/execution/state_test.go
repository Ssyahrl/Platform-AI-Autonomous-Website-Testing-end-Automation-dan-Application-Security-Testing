package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
)

type stubAudit struct {
	err error
}

func (s stubAudit) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	if s.err != nil {
		return auditlog.Entry{}, s.err
	}
	return auditlog.Entry{}, nil
}

func sampleJob(status string) Job {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	worker := "pw-worker-01"
	return Job{
		ID:               "11111111-1111-4111-8111-111111111111",
		AttemptNumber:    1,
		ProjectID:        "22222222-2222-4222-8222-222222222222",
		TestPlanID:       "33333333-3333-4333-8333-333333333333",
		ApprovalID:       "44444444-4444-4444-8444-444444444444",
		VerifiedPlanHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Module:           ModuleAutomation,
		WorkerType:       WorkerPlaywright,
		Status:           status,
		WorkerID:         &worker,
		FrozenTestCases:  json.RawMessage(`[{"id":"55555555-5555-4555-8555-555555555555","target_id":"66666666-6666-4666-8666-666666666666","title":"Login happy path"}]`),
		TimeoutSeconds:   600,
		ResourceLimits:   json.RawMessage(`{}`),
		TriggeredBy:      "77777777-7777-4777-8777-777777777777",
		QueuedAt:         now,
		StartedAt:        &now,
	}
}

func TestStateMachineValidAndInvalidTransitions(t *testing.T) {
	t.Parallel()

	validPairs := [][2]string{
		{StatusQueued, StatusValidating},
		{StatusQueued, StatusCancelled},
		{StatusQueued, StatusFailed},
		{StatusValidating, StatusRunning},
		{StatusValidating, StatusFailed},
		{StatusValidating, StatusTimedOut},
		{StatusValidating, StatusCancelled},
		{StatusRunning, StatusCollecting},
		{StatusRunning, StatusFailed},
		{StatusRunning, StatusTimedOut},
		{StatusRunning, StatusCancelled},
		{StatusCollecting, StatusAnalyzing},
		{StatusCollecting, StatusCompleted},
		{StatusCollecting, StatusFailed},
		{StatusCollecting, StatusTimedOut},
		{StatusAnalyzing, StatusCompleted},
		{StatusAnalyzing, StatusFailed},
		{StatusAnalyzing, StatusTimedOut},
	}
	for _, p := range validPairs {
		if !CanTransition(p[0], p[1]) {
			t.Fatalf("expected valid transition %s -> %s", p[0], p[1])
		}
		job := sampleJob(p[0])
		if p[0] == StatusQueued {
			job.WorkerID = nil
			job.StartedAt = nil
		}
		res, err := Transition(job, p[1], TransitionOptions{}, time.Now().UTC())
		if err != nil {
			t.Fatalf("Transition(%s -> %s) unexpected err: %v", p[0], p[1], err)
		}
		if res.Job.Status != p[1] {
			t.Fatalf("Transition(%s -> %s) status=%s", p[0], p[1], res.Job.Status)
		}
		if string(res.Job.FrozenTestCases) != string(job.FrozenTestCases) {
			t.Fatalf("Transition(%s -> %s) mutated frozen_test_cases", p[0], p[1])
		}
	}

	invalidPairs := [][2]string{
		{StatusQueued, StatusRunning},
		{StatusQueued, StatusCollecting},
		{StatusQueued, StatusCompleted},
		{StatusQueued, StatusTimedOut},
		{StatusValidating, StatusQueued},
		{StatusValidating, StatusCollecting},
		{StatusValidating, StatusCompleted},
		{StatusRunning, StatusValidating},
		{StatusRunning, StatusCompleted},
		{StatusCollecting, StatusRunning},
		{StatusCollecting, StatusCancelled},
		{StatusAnalyzing, StatusCollecting},
		{StatusAnalyzing, StatusCancelled},
	}
	for _, p := range invalidPairs {
		if CanTransition(p[0], p[1]) {
			t.Fatalf("expected disallowed transition %s -> %s", p[0], p[1])
		}
		if _, err := Transition(sampleJob(p[0]), p[1], TransitionOptions{}, time.Now().UTC()); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("Transition(%s -> %s) err = %v, want ErrInvalidTransition", p[0], p[1], err)
		}
	}

	// Terminal states must reject ALL outgoing transitions (including repeated transition).
	terminals := []string{StatusCompleted, StatusFailed, StatusTimedOut, StatusCancelled}
	all := []string{StatusQueued, StatusValidating, StatusRunning, StatusCollecting, StatusAnalyzing, StatusCompleted, StatusFailed, StatusTimedOut, StatusCancelled}
	for _, term := range terminals {
		if !IsTerminal(term) {
			t.Fatalf("expected IsTerminal(%s)=true", term)
		}
		for _, target := range all {
			if CanTransition(term, target) {
				t.Fatalf("terminal status %s must not transition to %s", term, target)
			}
			_, err := Transition(sampleJob(term), target, TransitionOptions{}, time.Now().UTC())
			if !errors.Is(err, ErrJobTerminal) || !errors.Is(err, ErrInvalidTransition) {
				t.Fatalf("Transition(%s -> %s) err = %v, want ErrInvalidTransition + ErrJobTerminal", term, target, err)
			}
		}
		if _, err := Claim(sampleJob(term), "w1", time.Now().UTC()); !errors.Is(err, ErrJobTerminal) {
			t.Fatalf("Claim on terminal %s err = %v, want ErrJobTerminal", term, err)
		}
	}

	// Unknown status validation.
	if _, err := Transition(sampleJob(StatusRunning), "UnknownStatus", TransitionOptions{}, time.Now().UTC()); !errors.Is(err, ErrValidation) {
		t.Fatalf("unknown status err = %v, want ErrValidation", err)
	}
}

func TestHeartbeatDomainRules(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 10, 5, 0, 0, time.UTC)

	// Valid across all active states.
	for _, st := range []string{StatusValidating, StatusRunning, StatusCollecting, StatusAnalyzing} {
		job := sampleJob(st)
		updated, err := ApplyHeartbeat(job, "pw-worker-01", now)
		if err != nil {
			t.Fatalf("ApplyHeartbeat(%s) err: %v", st, err)
		}
		if updated.Status != st {
			t.Fatalf("heartbeat modified status: %s -> %s", st, updated.Status)
		}
		if updated.LastHeartbeatAt == nil || !updated.LastHeartbeatAt.Equal(now) {
			t.Fatalf("last_heartbeat_at = %v, want %v", updated.LastHeartbeatAt, now)
		}
	}

	// Empty or control-char worker IDs rejected.
	for _, bad := range []string{"", "   ", "worker\n1", "worker\x00"} {
		if _, err := ApplyHeartbeat(sampleJob(StatusRunning), bad, now); !errors.Is(err, ErrValidation) {
			t.Fatalf("bad worker %q err = %v, want ErrValidation", bad, err)
		}
	}

	// Worker mismatch rejected.
	if _, err := ApplyHeartbeat(sampleJob(StatusRunning), "other-worker", now); !errors.Is(err, ErrWorkerMismatch) {
		t.Fatalf("mismatched worker err = %v, want ErrWorkerMismatch", err)
	}

	// Queued job rejected (no active assignment).
	queued := sampleJob(StatusQueued)
	if _, err := ApplyHeartbeat(queued, "pw-worker-01", now); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("queued heartbeat err = %v, want ErrInvalidTransition", err)
	}

	// Terminal job rejected.
	if _, err := ApplyHeartbeat(sampleJob(StatusCompleted), "pw-worker-01", now); !errors.Is(err, ErrJobTerminal) {
		t.Fatalf("terminal heartbeat err = %v, want ErrJobTerminal", err)
	}

	// Late / out-of-order heartbeat rejected.
	withHB := sampleJob(StatusRunning)
	prev := now
	withHB.LastHeartbeatAt = &prev
	if _, err := ApplyHeartbeat(withHB, "pw-worker-01", now.Add(-5*time.Second)); !errors.Is(err, ErrLateHeartbeat) {
		t.Fatalf("late heartbeat err = %v, want ErrLateHeartbeat", err)
	}
}

func TestReapStaleDomainRules(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	// 1. Fresh job with nil last_heartbeat_at inside startup grace MUST NOT be reaped.
	freshValidating := sampleJob(StatusValidating)
	freshValidating.StartedAt = &base
	freshValidating.LastHeartbeatAt = nil
	if _, stale, err := ReapStale(freshValidating, base.Add(30*time.Second), 45*time.Second, 60*time.Second); err != nil || stale {
		t.Fatalf("fresh job within startup grace incorrectly flagged stale=%v err=%v", stale, err)
	}

	// 2. Validating job past startup grace without heartbeat -> infra_startup_failure, target_contacted preserved.
	resStartup, stale, err := ReapStale(freshValidating, base.Add(65*time.Second), 45*time.Second, 60*time.Second)
	if err != nil || !stale {
		t.Fatalf("expected stale validating job past startup grace: stale=%v err=%v", stale, err)
	}
	if resStartup.Job.Status != StatusFailed || resStartup.Job.FailureClassification == nil || *resStartup.Job.FailureClassification != FailureInfraStartup {
		t.Fatalf("unexpected startup reap result: status=%s fc=%v", resStartup.Job.Status, resStartup.Job.FailureClassification)
	}
	if resStartup.Job.TargetContacted {
		t.Fatal("target_contacted must stay false")
	}

	// 3. Running job past heartbeat timeout preserves target_contacted=true and sets worker_crash.
	running := sampleJob(StatusRunning)
	running.TargetContacted = true
	hb := base.Add(20 * time.Second)
	running.LastHeartbeatAt = &hb
	resCrash, stale, err := ReapStale(running, base.Add(70*time.Second), 45*time.Second, 60*time.Second)
	if err != nil || !stale {
		t.Fatalf("expected stale running job: stale=%v err=%v", stale, err)
	}
	if resCrash.Job.Status != StatusFailed || *resCrash.Job.FailureClassification != FailureWorkerCrash || !resCrash.Job.TargetContacted {
		t.Fatalf("unexpected crash reap result: %+v", resCrash.Job)
	}

	// 4. Re-running ReapStale on terminal Failed job is idempotent no-op.
	if _, staleAgain, err := ReapStale(resCrash.Job, base.Add(120*time.Second), 45*time.Second, 60*time.Second); err != nil || staleAgain {
		t.Fatalf("expected terminal reap no-op, got stale=%v err=%v", staleAgain, err)
	}
}

func TestFrozenTestCaseValidationAndSecretScanning(t *testing.T) {
	t.Parallel()

	// Valid frozen array with symbolic value_ref passes cleanly.
	validRaw := json.RawMessage(`[{
		"id":"55555555-5555-4555-8555-555555555555",
		"target_id":"66666666-6666-4666-8666-666666666666",
		"test_case_code":"TC-001",
		"title":"Login flow",
		"test_data":{"password_ref":"account.primary"},
		"steps":[{"action":"fill","target":"#pw","value_ref":"account.password","expected":"filled"}]
	}]`)
	cases, err := ValidateFrozenTestCases(validRaw)
	if err != nil || len(cases) != 1 {
		t.Fatalf("expected valid frozen test cases, got len=%d err=%v", len(cases), err)
	}

	// Non-array JSON rejected.
	for _, bad := range []string{`{}`, `"str"`, `123`, `null`, `[{"id":"not-uuid","target_id":"66666666-6666-4666-8666-666666666666","title":"X"}]`} {
		if _, err := ValidateFrozenTestCases(json.RawMessage(bad)); !errors.Is(err, ErrFrozenPayloadInvalid) {
			t.Fatalf("expected ErrFrozenPayloadInvalid for %s, got %v", bad, err)
		}
	}

	// Plaintext secrets rejected.
	secretPayloads := []string{
		`[{"id":"55555555-5555-4555-8555-555555555555","target_id":"66666666-6666-4666-8666-666666666666","title":"Bad","test_data":{"password":"hunter2"}}]`,
		`[{"id":"55555555-5555-4555-8555-555555555555","target_id":"66666666-6666-4666-8666-666666666666","title":"Bad","test_data":{"header":"ghp_secretToken123"}}]`,
		`[{"id":"55555555-5555-4555-8555-555555555555","target_id":"66666666-6666-4666-8666-666666666666","title":"Bad","test_data":{"api_key":"abc123"}}]`,
	}
	for _, sp := range secretPayloads {
		if _, err := ValidateFrozenTestCases(json.RawMessage(sp)); !errors.Is(err, ErrFrozenPayloadSecretDetected) {
			t.Fatalf("expected ErrFrozenPayloadSecretDetected for %s, got %v", sp, err)
		}
	}
}

func TestServiceValidationAndConcurrentClaimSafetyUnit(t *testing.T) {
	t.Parallel()

	db := &sql.DB{}
	repo, err := NewRepository(db)
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	if _, err := NewService(nil, repo, stubAudit{}); !errors.Is(err, ErrNilDB) {
		t.Fatalf("nil db err = %v, want ErrNilDB", err)
	}
	if _, err := NewService(db, nil, stubAudit{}); err == nil {
		t.Fatal("expected nil repo error")
	}
	if _, err := NewService(db, repo, nil); !errors.Is(err, ErrNilAuditService) {
		t.Fatalf("nil audit err = %v, want ErrNilAuditService", err)
	}

	svc, err := NewService(db, repo, stubAudit{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := svc.SweepExpiredApprovals(context.Background()); !errors.Is(err, ErrNilApprovalExpirer) {
		t.Fatalf("SweepExpiredApprovals without expirer err = %v, want ErrNilApprovalExpirer", err)
	}
	if _, err := NormalizePollInterval(100 * time.Millisecond); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for sub-minimum poll interval, got %v", err)
	}

	// Verify pure concurrent claim state checks produce no data race under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			j := sampleJob(StatusQueued)
			j.WorkerID = nil
			j.StartedAt = nil
			if _, err := Claim(j, fmt.Sprintf("w-%d", idx), time.Now().UTC()); err != nil {
				t.Errorf("concurrent domain Claim err: %v", err)
			}
		}(i)
	}
	wg.Wait()
}
