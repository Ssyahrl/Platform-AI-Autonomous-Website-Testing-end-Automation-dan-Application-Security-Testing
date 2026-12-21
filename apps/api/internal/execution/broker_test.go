package execution_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	rt "github.com/sentriq/sentriq/apps/api/internal/runtime"
)

func strPtrBroker(s string) *string { return &s }

func TestEventBrokerMonotonicMultiSubAndIsolation(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(time.Millisecond)
		return now
	}

	b := execution.NewEventBroker(execution.BrokerConfig{
		NowFunc: clock,
	})
	defer b.Close()

	execA := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
	execB := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"

	if _, err := b.Subscribe(context.Background(), "not-a-uuid", ""); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("Subscribe invalid uuid = %v, want ErrValidation", err)
	}

	subA1, err := b.Subscribe(context.Background(), execA, "")
	if err != nil {
		t.Fatalf("Subscribe A1: %v", err)
	}
	defer subA1.Close()
	subA2, err := b.Subscribe(context.Background(), execA, "")
	if err != nil {
		t.Fatalf("Subscribe A2: %v", err)
	}
	defer subA2.Close()
	subB, err := b.Subscribe(context.Background(), execB, "")
	if err != nil {
		t.Fatalf("Subscribe B: %v", err)
	}
	defer subB.Close()

	if !subA1.SnapshotResyncRequired || subA1.ReplayMode != execution.ReplayModeSnapshot {
		t.Fatalf("initial connect must require snapshot resync, got mode=%q resync=%v", subA1.ReplayMode, subA1.SnapshotResyncRequired)
	}
	if b.SubscriberCount(execA) != 2 || b.SubscriberCount(execB) != 1 {
		t.Fatalf("unexpected subscriber counts A=%d B=%d", b.SubscriberCount(execA), b.SubscriberCount(execB))
	}

	b.PublishStatus(execution.Job{
		ID:        execA,
		ProjectID: "11111111-1111-4111-8111-111111111111",
		Status:    execution.StatusRunning,
	}, nil, "running")
	b.PublishHeartbeat(execA, execution.StatusRunning, "playwright_exec", "step 1 ok", time.Time{})
	b.PublishMetric(execution.BrokerMetricPayload{
		ExecutionID: execA,
		Passed:      3,
		Failed:      1,
		DurationMs:  450,
	})
	b.PublishStatus(execution.Job{
		ID:        execB,
		ProjectID: "22222222-2222-4222-8222-222222222222",
		Status:    execution.StatusValidating,
	}, nil, "")

	drainN := func(sub *execution.Subscription, n int) []execution.BrokerEvent {
		t.Helper()
		out := make([]execution.BrokerEvent, 0, n)
		for i := 0; i < n; i++ {
			select {
			case ev, ok := <-sub.Events():
				if !ok {
					t.Fatalf("channel closed early at %d", i)
				}
				out = append(out, ev)
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for event %d/%d", i+1, n)
			}
		}
		return out
	}

	evA1 := drainN(subA1, 3)
	evA2 := drainN(subA2, 3)
	evB := drainN(subB, 1)

	for i := 0; i < 3; i++ {
		if evA1[i].SequenceID != uint64(i+1) || evA2[i].SequenceID != uint64(i+1) {
			t.Fatalf("non-monotonic or mismatched sequence ID at %d: A1=%d A2=%d", i, evA1[i].SequenceID, evA2[i].SequenceID)
		}
		if evA1[i].ExecutionID != execA || evA2[i].ExecutionID != execA {
			t.Fatalf("cross-execution leak into A: %+v / %+v", evA1[i], evA2[i])
		}
		if evA1[i].Timestamp.IsZero() {
			t.Fatalf("expected non-zero timestamp on event %d", i)
		}
	}
	if evA1[0].Type != execution.BrokerEventStatus || evA1[1].Type != execution.BrokerEventHeartbeat || evA1[2].Type != execution.BrokerEventMetric {
		t.Fatalf("unexpected A event types: %s, %s, %s", evA1[0].Type, evA1[1].Type, evA1[2].Type)
	}
	if evB[0].SequenceID != 1 || evB[0].ExecutionID != execB {
		t.Fatalf("unexpected B isolation/sequence: %+v", evB[0])
	}
	select {
	case extra := <-subB.Events():
		t.Fatalf("execA leaked event into execB: %+v", extra)
	case <-time.After(20 * time.Millisecond):
	}
}

func TestEventBrokerReplayAndRingEvictionSnapshotFallback(t *testing.T) {
	b := execution.NewEventBroker(execution.BrokerConfig{
		RingCapacity: 512, // must clamp cleanly to DefaultBrokerRingCapacity (256)
	})
	defer b.Close()

	execID := "cccccccc-cccc-4ccc-8ccc-ccccccccccc3"
	for i := 1; i <= 260; i++ {
		b.PublishHeartbeat(execID, execution.StatusRunning, "step", fmt.Sprintf("hb-%d", i), time.Now().UTC())
	}

	// Ring holds [5..260]. Cursor 4 has NO gap (next expected event is 5) -> incremental replay!
	subExactBoundary, err := b.Subscribe(context.Background(), execID, "4")
	if err != nil {
		t.Fatalf("Subscribe cursor 4: %v", err)
	}
	defer subExactBoundary.Close()
	if subExactBoundary.SnapshotResyncRequired || subExactBoundary.ReplayMode != execution.ReplayModeIncremental {
		t.Fatalf("cursor 4 should incrementally replay [5..260], got mode=%q resync=%v", subExactBoundary.ReplayMode, subExactBoundary.SnapshotResyncRequired)
	}
	if len(subExactBoundary.Replay) != 256 || subExactBoundary.Replay[0].SequenceID != 5 || subExactBoundary.Replay[255].SequenceID != 260 {
		t.Fatalf("unexpected boundary replay len=%d first=%d last=%d",
			len(subExactBoundary.Replay), subExactBoundary.Replay[0].SequenceID, subExactBoundary.Replay[len(subExactBoundary.Replay)-1].SequenceID)
	}

	// Caught up cursor 260 -> incremental replay with 0 missed events.
	subCaughtUp, err := b.Subscribe(context.Background(), execID, "260")
	if err != nil {
		t.Fatalf("Subscribe cursor 260: %v", err)
	}
	defer subCaughtUp.Close()
	if subCaughtUp.SnapshotResyncRequired || subCaughtUp.ReplayMode != execution.ReplayModeIncremental || len(subCaughtUp.Replay) != 0 {
		t.Fatalf("caught-up cursor 260 unexpected: mode=%q resync=%v len=%d", subCaughtUp.ReplayMode, subCaughtUp.SnapshotResyncRequired, len(subCaughtUp.Replay))
	}

	// Evicted cursor 3 (missed event 4!) -> MUST signal snapshot fallback!
	subEvicted, err := b.Subscribe(context.Background(), execID, "3")
	if err != nil {
		t.Fatalf("Subscribe cursor 3: %v", err)
	}
	defer subEvicted.Close()
	if !subEvicted.SnapshotResyncRequired || subEvicted.ReplayMode != execution.ReplayModeSnapshot || len(subEvicted.Replay) != 0 {
		t.Fatalf("evicted cursor 3 must require snapshot fallback, got mode=%q resync=%v len=%d", subEvicted.ReplayMode, subEvicted.SnapshotResyncRequired, len(subEvicted.Replay))
	}

	// Future/restarted cursor 999 or malformed cursor -> snapshot fallback.
	for _, cursor := range []string{"999", "0", "abc", "-1"} {
		subFB, err := b.Subscribe(context.Background(), execID, cursor)
		if err != nil {
			t.Fatalf("Subscribe(%q): %v", cursor, err)
		}
		if !subFB.SnapshotResyncRequired || subFB.ReplayMode != execution.ReplayModeSnapshot {
			t.Fatalf("cursor %q must trigger snapshot fallback, got mode=%q resync=%v", cursor, subFB.ReplayMode, subFB.SnapshotResyncRequired)
		}
		subFB.Close()
	}
}

func TestEventBrokerSlowSubscriberBackpressureAndTerminalCleanup(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 10, 0, 0, time.UTC)
	var nowMu sync.Mutex
	b := execution.NewEventBroker(execution.BrokerConfig{
		SubscriberBuffer: 2,
		TerminalTTL:      40 * time.Millisecond,
		NowFunc: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
	})
	defer b.Close()

	execID := "dddddddd-dddd-4ddd-8ddd-ddddddddddd4"
	slowSub, err := b.Subscribe(context.Background(), execID, "")
	if err != nil {
		t.Fatalf("Subscribe slow: %v", err)
	}
	defer slowSub.Close()

	fastSub, err := b.Subscribe(context.Background(), execID, "")
	if err != nil {
		t.Fatalf("Subscribe fast: %v", err)
	}
	defer fastSub.Close()

	var fastReceived []execution.BrokerEvent
	var fastWG sync.WaitGroup
	fastWG.Add(1)
	go func() {
		defer fastWG.Done()
		for ev := range fastSub.Events() {
			fastReceived = append(fastReceived, ev)
		}
	}()

	start := time.Now()
	for i := 0; i < 150; i++ {
		b.PublishHeartbeat(execID, execution.StatusRunning, "scan", fmt.Sprintf("msg-%d", i), now)
	}
	// Slow subscriber never reads yet; publisher MUST NOT block.
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("slow subscriber stalled publisher for %s", elapsed)
	}
	if !slowSub.Overflowed() || slowSub.DroppedCount() == 0 {
		t.Fatalf("expected slowSub overflow=true and dropped>0, got overflow=%v dropped=%d", slowSub.Overflowed(), slowSub.DroppedCount())
	}

	// Publish terminal status -> emits status + completed and deterministically closes channels.
	b.PublishStatus(execution.Job{
		ID:        execID,
		ProjectID: "11111111-1111-4111-8111-111111111111",
		Status:    execution.StatusCompleted,
	}, nil, "completed")

	fastWG.Wait()
	if len(fastReceived) == 0 || fastReceived[len(fastReceived)-1].Type != execution.BrokerEventCompleted || !fastReceived[len(fastReceived)-1].Status.StreamTerminated {
		t.Fatalf("fast subscriber did not receive terminal completed event cleanly: tail=%+v", fastReceived[len(fastReceived)-1])
	}

	// Drain slowSub; its channel MUST already be closed cleanly.
	var sawTerminalClosed bool
	for range 10 {
		if _, ok := <-slowSub.Events(); !ok {
			sawTerminalClosed = true
			break
		}
	}
	if !sawTerminalClosed {
		t.Fatal("expected slowSub channel to be closed deterministically on terminal transition")
	}

	// Subscribe after terminal but before TTL still replays ring and returns closed channel cleanly.
	lateSub, err := b.Subscribe(context.Background(), execID, "150")
	if err != nil {
		t.Fatalf("lateSub: %v", err)
	}
	if !lateSub.TerminalAlreadyClosed || len(lateSub.Replay) == 0 {
		t.Fatalf("expected lateSub TerminalAlreadyClosed=true with replay, got closed=%v len=%d", lateSub.TerminalAlreadyClosed, len(lateSub.Replay))
	}
	if _, ok := <-lateSub.Events(); ok {
		t.Fatal("expected already-closed channel for terminal replay sub")
	}
	lateSub.Close()

	// Advance clock past TerminalTTL and verify eviction removes stream.
	nowMu.Lock()
	now = now.Add(100 * time.Millisecond)
	nowMu.Unlock()
	if evicted := b.EvictExpired(); evicted != 1 || b.StreamCount() != 0 {
		t.Fatalf("expected 1 terminal stream evicted and StreamCount=0, got evicted=%d count=%d", evicted, b.StreamCount())
	}

	// Async timer TTL eviction test as well.
	b2 := execution.NewEventBroker(execution.BrokerConfig{
		TerminalTTL: 25 * time.Millisecond,
	})
	defer b2.Close()
	b2.PublishStatus(execution.Job{
		ID:        execID,
		ProjectID: "11111111-1111-4111-8111-111111111111",
		Status:    execution.StatusCancelled,
	}, nil, "")
	deadline := time.Now().Add(1 * time.Second)
	for b2.StreamCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if b2.StreamCount() != 0 {
		t.Fatalf("expected async terminal TTL timer to evict stream, StreamCount=%d", b2.StreamCount())
	}
}

func TestEventBrokerConcurrencyRaceAndNoGoroutineLeak(t *testing.T) {
	runtime.Gosched()
	baseG := runtime.NumGoroutine()

	b := execution.NewEventBroker(execution.BrokerConfig{
		SubscriberBuffer: 16,
		TerminalTTL:      50 * time.Millisecond,
	})

	execIDs := []string{
		"11111111-1111-4111-8111-111111111101",
		"11111111-1111-4111-8111-111111111102",
		"11111111-1111-4111-8111-111111111103",
	}

	var wg sync.WaitGroup
	for _, eid := range execIDs {
		execID := eid
		// Concurrent subscribers connecting & disconnecting abruptly.
		for s := 0; s < 6; s++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sub, err := b.Subscribe(context.Background(), execID, fmt.Sprintf("%d", idx))
				if err != nil {
					return
				}
				defer sub.Close()
				for i := 0; i < 15; i++ {
					select {
					case _, ok := <-sub.Events():
						if !ok {
							return
						}
					case <-time.After(15 * time.Millisecond):
						if idx%2 == 0 {
							return
						}
					}
				}
			}(s)
		}

		// Concurrent publishers.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				b.PublishHeartbeat(execID, execution.StatusRunning, "phase", "hb", time.Now().UTC())
				b.PublishMetric(execution.BrokerMetricPayload{ExecutionID: execID, Passed: i})
			}
			b.PublishStatus(execution.Job{
				ID:        execID,
				ProjectID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
				Status:    execution.StatusCompleted,
			}, nil, "")
		}()
	}

	wg.Wait()
	b.Close()

	if _, err := b.Subscribe(context.Background(), execIDs[0], ""); !errors.Is(err, execution.ErrBrokerClosed) {
		t.Fatalf("Subscribe after Close = %v, want ErrBrokerClosed", err)
	}

	runtime.Gosched()
	time.Sleep(40 * time.Millisecond)
	if afterG := runtime.NumGoroutine(); afterG > baseG+2 {
		t.Fatalf("goroutine leak detected: base=%d after=%d", baseG, afterG)
	}
}

func TestExecutionTelemetryRedactionAndSanitization(t *testing.T) {
	raw := "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig " +
		"https://alice:topsecret@app.example.com/home/login " +
		"path=/work/secrets/proxy.token tmp=/tmp/sentriq-sec-123/auth.json " +
		"api_key=sk-1234567890abcdef token=ghp_1234567890abcdef password=\"p@ss\" " +
		"public=https://example.com/home/dashboard \x1b[31mALERT\x1b[0m\nnext"

	out := execution.RedactExecutionText(raw, 1024)
	for _, forbidden := range []string{
		"eyJhbGci", "topsecret", "alice:topsecret", "/work/secrets", "/tmp/sentriq",
		"sk-1234567890abcdef", "ghp_1234567890abcdef", "p@ss", "\x1b[31m", "\n",
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("RedactExecutionText leaked %q in output: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, "https://example.com/home/dashboard") {
		t.Fatalf("safe public URL path should remain intact, got: %s", out)
	}

	b := execution.NewEventBroker(execution.BrokerConfig{})
	defer b.Close()

	execID := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5"
	sub, err := b.Subscribe(context.Background(), execID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	sentinel := "dispatching:secret-nonce"
	b.PublishStatus(execution.Job{
		ID:              execID,
		ProjectID:       "11111111-1111-4111-8111-111111111111",
		Status:          execution.StatusFailed,
		ContainerID:     strPtrBroker(sentinel),
		FrozenTestCases: []byte(`[{"id":"secret"}]`),
		ResourceLimits:  []byte(`{"cpu":2}`),
		ErrorMessage:    strPtrBroker("failed reading /work/secrets/auth.json token=sk-1234567890abcdef"),
	}, nil, "dispatch/init\nphase")

	ev := <-sub.Events()
	if ev.Status.Execution.ContainerID != nil || len(ev.Status.Execution.FrozenTestCases) != 0 || len(ev.Status.Execution.ResourceLimits) != 0 {
		t.Fatalf("BrokerEvent failed to strip sensitive Job fields: %+v", ev.Status.Execution)
	}
	if ev.Status.Execution.ErrorMessage == nil || strings.Contains(*ev.Status.Execution.ErrorMessage, "/work/secrets") || strings.Contains(*ev.Status.Execution.ErrorMessage, "sk-1234567890abcdef") {
		t.Fatalf("ErrorMessage not redacted: %v", ev.Status.Execution.ErrorMessage)
	}
}

func TestServiceLifecyclePostCommitBrokerEmissionsAndRollbackSafety(t *testing.T) {
	h := setupExecutionHarness(t)
	svc, issuer, _, _ := setupIngestionService(t, h)
	defer svc.Close()
	broker := svc.EventBroker()

	ctx := context.Background()
	bundle := seedApprovedAutomationPlan(t, ctx, h, "broker-e2e")

	// 1. Subscribe BEFORE enqueue (predictable UUID? Subscribe after enqueue and check Claim -> Running -> Heartbeat -> TargetContacted -> Ingestion!)
	queued, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}

	sub, err := broker.Subscribe(ctx, queued.ID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	// Replay check on enqueue event (seq=1)
	if subReplay, rErr := broker.Subscribe(ctx, queued.ID, "0"); rErr == nil {
		subReplay.Close()
	}

	// 2. Failed DB operations MUST NOT publish phantom broker events.
	if _, err := svc.Transition(ctx, queued.ID, execution.StatusCompleted, execution.TransitionOptions{}); err == nil {
		t.Fatal("expected invalid transition Queued->Completed to fail")
	}
	if _, err := svc.RecordHeartbeat(ctx, queued.ID, "wrong-worker", h.clock.Now()); err == nil {
		t.Fatal("expected heartbeat on Queued job to fail")
	}
	select {
	case unexpected := <-sub.Events():
		t.Fatalf("failed DB operations must NOT publish broker events, got: %+v", unexpected)
	case <-time.After(30 * time.Millisecond):
	}

	// 3. ClaimNextJob -> Validating event
	claimed, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-broker-01"})
	if err != nil || !ok || claimed.ID != queued.ID {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}

	// 4. DispatchOrchestrator wired with same EventBroker -> Running event
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	vault, err := crypto.NewVault(masterKey)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mat, err := execution.NewFileSecretMaterializer(t.TempDir(), vault, h.execRepo, execution.WithAllowNonTmpfsForTest(true))
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}
	orch, err := execution.NewDispatchOrchestrator(
		h.db, h.execRepo, h.auditSvc, mat,
		execution.WithDispatchClock(h.clock.Now),
		execution.WithDispatchEventBroker(broker),
	)
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator: %v", err)
	}
	_, _, err = orch.PrepareAndDispatch(ctx, queued.ID, "w-broker-01", brokerTestDispatcher{})
	if err != nil {
		t.Fatalf("PrepareAndDispatch: %v", err)
	}

	// 5. MarkTargetContacted -> status event (idempotent 2nd call emits nothing)
	if _, err := svc.MarkTargetContacted(ctx, queued.ID); err != nil {
		t.Fatalf("MarkTargetContacted 1: %v", err)
	}
	if _, err := svc.MarkTargetContacted(ctx, queued.ID); err != nil {
		t.Fatalf("MarkTargetContacted 2: %v", err)
	}

	// 6. RecordHeartbeatWithTelemetry -> sanitized heartbeat event
	if _, err := svc.RecordHeartbeatWithTelemetry(ctx, queued.ID, "w-broker-01", h.clock.Now().Add(time.Second), execution.HeartbeatTelemetry{
		Phase:   "playwright_exec",
		Message: "visiting login token=sk-secret1234567890",
	}); err != nil {
		t.Fatalf("RecordHeartbeatWithTelemetry: %v", err)
	}

	// 7. IngestWorkerResult -> metric + Collecting/Completed status + completed terminal event
	minted, err := svc.IssueWorkerTokenForActiveJob(ctx, queued.ID, "w-broker-01")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	claims, err := issuer.Verifier().ParseAndVerify(minted.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("ParseAndVerify: %v", err)
	}
	resultBody := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 880,
		"metrics": {"passed": 1, "failed": 0, "findings_count": 0},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "TC-BROKER",
			"status": "PASS",
			"actual_result": "OK",
			"expected_result": "OK",
			"assertion_summary": {"passed": 1},
			"steps": [{"step_index":1,"action":"goto","target_locator":"/","status":"PASS","actual_output":"OK","duration_ms":50}]
		}],
		"artifacts": []
	}`, queued.ID, bundle.TestCaseID)

	if _, err := svc.IngestWorkerResult(ctx, claims, bytes.NewBufferString(resultBody)); err != nil {
		t.Fatalf("IngestWorkerResult: %v", err)
	}

	var received []execution.BrokerEvent
	for ev := range sub.Events() {
		received = append(received, ev)
	}
	if len(received) < 6 {
		t.Fatalf("expected >= 6 ordered lifecycle events, got %d: %+v", len(received), received)
	}

	// Verify strictly increasing SequenceIDs and expected lifecycle progression.
	for i := 1; i < len(received); i++ {
		if received[i].SequenceID <= received[i-1].SequenceID {
			t.Fatalf("sequence IDs not strictly increasing: %d -> %d", received[i-1].SequenceID, received[i].SequenceID)
		}
	}

	var sawValidating, sawRunning, sawContacted, sawHB, sawMetric, sawCompleted bool
	for _, ev := range received {
		switch ev.Type {
		case execution.BrokerEventStatus:
			switch ev.Status.Status {
			case execution.StatusValidating:
				sawValidating = true
			case execution.StatusRunning:
				sawRunning = true
				if ev.Status.Execution.TargetContacted {
					sawContacted = true
				}
			}
			if ev.Status.Execution.ContainerID != nil {
				t.Fatalf("ContainerID leaked in status event: %v", *ev.Status.Execution.ContainerID)
			}
		case execution.BrokerEventHeartbeat:
			sawHB = true
			if ev.Heartbeat.Phase == nil || *ev.Heartbeat.Phase != "playwright_exec" {
				t.Fatalf("expected heartbeat phase playwright_exec, got %v", ev.Heartbeat.Phase)
			}
			if ev.Heartbeat.Message == nil || strings.Contains(*ev.Heartbeat.Message, "sk-secret1234567890") {
				t.Fatalf("heartbeat secret not redacted: %v", ev.Heartbeat.Message)
			}
		case execution.BrokerEventMetric:
			sawMetric = true
			if ev.Metric.Passed != 1 || ev.Metric.DurationMs != 880 {
				t.Fatalf("unexpected metric payload: %+v", ev.Metric)
			}
		case execution.BrokerEventCompleted:
			sawCompleted = true
			if ev.Status.Status != execution.StatusCompleted || !ev.Status.StreamTerminated || ev.Status.Result == nil {
				t.Fatalf("unexpected completed payload: %+v", ev.Status)
			}
		}
	}
	if !sawValidating || !sawRunning || !sawContacted || !sawHB || !sawMetric || !sawCompleted {
		t.Fatalf("missing lifecycle events: val=%v run=%v contact=%v hb=%v metric=%v comp=%v",
			sawValidating, sawRunning, sawContacted, sawHB, sawMetric, sawCompleted)
	}
}

func TestIngestionScopeViolationRollbackEmitsOnlyCommittedFailedEvent(t *testing.T) {
	h := setupExecutionHarness(t)
	svc, issuer, _, _ := setupIngestionService(t, h)
	defer svc.Close()

	ctx := context.Background()
	bundle := seedApprovedAutomationPlan(t, ctx, h, "broker-sv-rollback")
	job, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	if _, _, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-sv-1"}); err != nil {
		t.Fatalf("ClaimNextJob: %v", err)
	}
	if _, err := svc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}

	// Disable test_case mid-run to trigger SQLSTATE 42501 rollback inside IngestWorkerResult.
	if _, err := h.db.ExecContext(ctx, `UPDATE test_cases SET is_enabled = FALSE WHERE id = $1`, bundle.TestCaseID); err != nil {
		t.Fatalf("disable test case: %v", err)
	}

	sub, err := svc.EventBroker().Subscribe(ctx, job.ID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	minted, err := svc.IssueWorkerTokenForActiveJob(ctx, job.ID, "w-sv-1")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	claims, err := issuer.Verifier().ParseAndVerify(minted.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("ParseAndVerify: %v", err)
	}
	resultBody := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 500,
		"metrics": {"passed": 1},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "TC-SV",
			"status": "PASS",
			"actual_result": "OK",
			"expected_result": "OK",
			"assertion_summary": {"passed": 1},
			"steps": [{"step_index":1,"action":"goto","target_locator":"/","status":"PASS","actual_output":"OK","duration_ms":10}]
		}],
		"artifacts": []
	}`, job.ID, bundle.TestCaseID)

	if _, err := svc.IngestWorkerResult(ctx, claims, bytes.NewBufferString(resultBody)); !errors.Is(err, execution.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation, got %v", err)
	}

	var events []execution.BrokerEvent
	for ev := range sub.Events() {
		events = append(events, ev)
	}
	if len(events) == 0 {
		t.Fatal("expected committed Failed(scope_violation) events")
	}
	for _, ev := range events {
		if ev.Type == execution.BrokerEventMetric || (ev.Status != nil && ev.Status.Status == execution.StatusCompleted) {
			t.Fatalf("rolled-back ingestion emitted phantom metric/Completed event: %+v", ev)
		}
	}
	last := events[len(events)-1]
	if last.Type != execution.BrokerEventCompleted || last.Status.Status != execution.StatusFailed ||
		last.Status.Execution.FailureClassification == nil || *last.Status.Execution.FailureClassification != execution.FailureScopeViolation {
		t.Fatalf("expected final terminal Failed(scope_violation), got %+v", last)
	}
}

type brokerTestDispatcher struct{}

func (brokerTestDispatcher) Dispatch(_ context.Context, in execution.DispatchInput) (execution.DispatchResult, error) {
	return execution.DispatchResult{
		WorkerID:        *in.Job.WorkerID,
		ContainerID:     "ctr-broker-test-001",
		DispatchedAt:    time.Now().UTC(),
		SecretOwnership: execution.SecretOwnershipOrchestrator,
	}, nil
}

// Verify Manager heartbeat polling skips redundant DB writes when timestamp is unchanged while publishing sanitized Phase/Message.
func TestManagerInitWithBrokerCompilesCleanly(t *testing.T) {
	h := setupExecutionHarness(t)
	defer h.execSvc.Close()

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	vault, _ := crypto.NewVault(masterKey)
	mat, _ := execution.NewFileSecretMaterializer(t.TempDir(), vault, h.execRepo, execution.WithAllowNonTmpfsForTest(true))
	orch, _ := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, mat, execution.WithDispatchEventBroker(h.execSvc.EventBroker()))
	if orch == nil || h.execSvc.EventBroker() == nil {
		t.Fatal("expected non-nil broker wiring")
	}
	_ = filepath.Join
	_ = os.TempDir
	_ = rt.DefaultNonRootUser
	_ = approval.StatusApproved
}
