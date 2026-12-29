package execution_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
)

func mustMakeSyntheticJPEG(t *testing.T, w, h int, shade uint8) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	c := color.RGBA{R: shade, G: 120, B: 200, A: 255}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 75}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestEventBrokerLogRedactionTruncationAndRateLimiting(t *testing.T) {
	now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	b := execution.NewEventBroker(execution.BrokerConfig{
		LogRateLimitPerSec: 5,
		LogRateBurst:       5,
		NowFunc: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})
	defer b.Close()

	execID := "11111111-1111-4111-8111-111111111111"
	sub, err := b.Subscribe(context.Background(), execID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	// 1. Secret/URL credential redaction and 4096-char truncation.
	secretLine := "Authorization: Bearer tok_super_secret_123456 https://qa:hunter2@target.example.com/login api_key=sk-1234567890abcdef " + strings.Repeat("Z", 5000)
	if !b.PublishLog(execID, "stderr", "", secretLine, now) {
		t.Fatal("expected first log to publish")
	}
	ev := <-sub.Events()
	if ev.Type != execution.BrokerEventLog || ev.Log == nil {
		t.Fatalf("expected log event, got %+v", ev)
	}
	if ev.Log.Stream != "stderr" || ev.Log.Level != "warn" {
		t.Fatalf("unexpected log metadata: %+v", ev.Log)
	}
	if len(ev.Log.Message) > execution.MaxLogMessageBytes || !strings.HasSuffix(ev.Log.Message, " [TRUNCATED]") {
		t.Fatalf("log line not capped at 4096 or missing [TRUNCATED]: len=%d", len(ev.Log.Message))
	}
	for _, leak := range []string{"tok_super_secret", "hunter2", "sk-1234567890abcdef"} {
		if strings.Contains(ev.Log.Message, leak) {
			t.Fatalf("secret leaked in log event (%q): %s", leak, ev.Log.Message)
		}
	}

	// 2. Burst rate limiting: remaining 4 tokens accepted, 6th dropped immediately.
	for i := 0; i < 4; i++ {
		if !b.PublishLog(execID, "stdout", "info", fmt.Sprintf("burst-%d", i), now) {
			t.Fatalf("expected burst log %d to pass", i)
		}
	}
	if b.PublishLog(execID, "stdout", "info", "excess-rate-limited", now) {
		t.Fatal("expected 6th log within same millisecond to be rate-limited")
	}

	// Advance clock 1s -> tokens refill.
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	if !b.PublishLog(execID, "stdout", "info", "refilled-ok", now) {
		t.Fatal("expected log after rate refill to succeed")
	}
}

func TestBrowserSessionRepositoryLifecycleAndConcurrency(t *testing.T) {
	h := setupExecutionHarness(t)
	svc, _, _, _ := setupIngestionService(t, h)
	defer svc.Close()

	ctx := context.Background()
	bundle := seedApprovedAutomationPlan(t, ctx, h, "bs-life")
	job, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}

	// Create second user to verify cross-owner 403 isolation.
	var otherUserID string
	if err := h.db.QueryRowContext(ctx, `
INSERT INTO users (email, full_name, password_hash, role, account_status, is_active)
VALUES ('other-bs@sentriq.local', 'Other QA', 'fake-hash', 'qa_engineer', 'active', TRUE)
RETURNING id::text`).Scan(&otherUserID); err != nil {
		t.Fatalf("insert second QA user: %v", err)
	}

	// Ensure idempotently initializes inactive browser session.
	s1, err := svc.EnsureBrowserSession(ctx, job.ID, execution.BrowserSessionInput{
		BrowserName:    "chromium",
		BrowserVersion: "131.0",
		Viewport:       "1280x720",
	})
	if err != nil || s1.StreamStatus != execution.BrowserStreamInactive || s1.FramesEmitted != 0 {
		t.Fatalf("EnsureBrowserSession #1 = (%+v, %v)", s1, err)
	}
	s2, err := svc.EnsureBrowserSession(ctx, job.ID, execution.BrowserSessionInput{BrowserName: "chromium", Viewport: "1280x720"})
	if err != nil || s2.ID != s1.ID {
		t.Fatalf("EnsureBrowserSession #2 idempotency failed: s1=%s s2=%s err=%v", s1.ID, s2.ID, err)
	}

	// Ownership checks: owner succeeds, other user gets ErrForbidden, missing job gets ErrNotFound.
	if _, err := svc.GetBrowserSessionForOwner(ctx, bundle.UserID, job.ID); err != nil {
		t.Fatalf("GetBrowserSessionForOwner owner: %v", err)
	}
	if _, err := svc.GetBrowserSessionForOwner(ctx, otherUserID, job.ID); !errors.Is(err, execution.ErrForbidden) {
		t.Fatalf("cross-owner err = %v, want ErrForbidden", err)
	}
	if _, err := svc.GetBrowserSessionForOwner(ctx, bundle.UserID, "99999999-9999-4999-8999-999999999999"); !errors.Is(err, execution.ErrNotFound) {
		t.Fatalf("missing job err = %v, want ErrNotFound", err)
	}

	// Concurrent frame increments across 20 goroutines -> exact frames_emitted=20 & streaming status.
	const workers = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			ts := h.clock.Now().Add(time.Duration(idx+1) * 10 * time.Millisecond)
			if _, fErr := svc.RecordBrowserFrameEmitted(ctx, job.ID, ts); fErr != nil {
				t.Errorf("concurrent RecordBrowserFrameEmitted(%d): %v", idx, fErr)
			}
		}(i)
	}
	wg.Wait()

	cur, err := svc.GetBrowserSessionForOwner(ctx, bundle.UserID, job.ID)
	if err != nil || cur.StreamStatus != execution.BrowserStreamStreaming || cur.FramesEmitted != workers || cur.LastFrameAt == nil {
		t.Fatalf("unexpected concurrent session state: %+v err=%v", cur, err)
	}

	// Idempotent CloseBrowserSession preserves first closed_at & blocks post-close frame increments.
	closed1, ok, err := svc.CloseBrowserSession(ctx, job.ID)
	if err != nil || !ok || closed1.StreamStatus != execution.BrowserStreamClosed || closed1.ClosedAt == nil {
		t.Fatalf("CloseBrowserSession #1 = (%+v, ok=%v, err=%v)", closed1, ok, err)
	}
	h.clock.Advance(5 * time.Second)
	closed2, ok, err := svc.CloseBrowserSession(ctx, job.ID)
	if err != nil || !ok || closed2.ClosedAt == nil || !closed2.ClosedAt.Equal(*closed1.ClosedAt) {
		t.Fatalf("CloseBrowserSession #2 modified closed_at: c1=%v c2=%v err=%v", closed1.ClosedAt, closed2.ClosedAt, err)
	}
	if _, err := svc.SetBrowserSessionStreaming(ctx, job.ID); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("reopening closed session = %v, want ErrJobTerminal", err)
	}
	if _, err := svc.RecordBrowserFrameEmitted(ctx, job.ID, h.clock.Now()); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("frame after close = %v, want ErrJobTerminal", err)
	}
}

func TestLiveFrameValidationSecurityAndAtomicReplacement(t *testing.T) {
	// 1. JPEG signature & size validation vectors.
	validJPEG := mustMakeSyntheticJPEG(t, 32, 24, 90)
	if w, h, err := execution.ValidateJPEGFrame(validJPEG); err != nil || w != 32 || h != 24 {
		t.Fatalf("ValidateJPEGFrame(valid) = (%d,%d,%v)", w, h, err)
	}
	oversized := make([]byte, execution.MaxLiveFrameBytes+1)
	copy(oversized, validJPEG)
	if _, _, err := execution.ValidateJPEGFrame(oversized); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("oversized JPEG err = %v, want ErrValidation", err)
	}
	if _, _, err := execution.ValidateJPEGFrame([]byte("\x89PNG\r\n\x1a\nfake")); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("PNG disguised as JPEG err = %v, want ErrValidation", err)
	}
	if _, _, err := execution.ValidateJPEGFrame([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x00, 0xFF, 0xD9}); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("corrupt spoofed JPEG err = %v, want ErrValidation", err)
	}
	if _, _, err := execution.ValidateJPEGFrame(validJPEG[:len(validJPEG)-2]); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("truncated JPEG without EOI err = %v, want ErrValidation", err)
	}

	// 2. Symlink & FIFO rejection in /work/out/live/.
	outDir := t.TempDir()
	liveDir := filepath.Join(outDir, "live")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	secretTarget := filepath.Join(t.TempDir(), "host-secret.txt")
	_ = os.WriteFile(secretTarget, []byte("TOP_SECRET"), 0o600)
	symPath := filepath.Join(liveDir, "frame.jpg")
	if err := os.Symlink(secretTarget, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, _, err := execution.ReadLiveJPEGFrame(outDir); !errors.Is(err, execution.ErrWorkspaceSecurity) {
		t.Fatalf("symlink frame.jpg err = %v, want ErrWorkspaceSecurity", err)
	}
	_ = os.Remove(symPath)

	// Symlink directory attack on /work/out/live itself.
	outSymLive := t.TempDir()
	if err := os.Symlink(filepath.Dir(secretTarget), filepath.Join(outSymLive, "live")); err != nil {
		t.Fatalf("Symlink live dir: %v", err)
	}
	if _, _, err := execution.ReadLiveJPEGFrame(outSymLive); !errors.Is(err, execution.ErrWorkspaceSecurity) {
		t.Fatalf("symlink live dir err = %v, want ErrWorkspaceSecurity", err)
	}

	// FIFO non-blocking rejection.
	if err := syscall.Mkfifo(symPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, _, err := execution.ReadLiveJPEGFrame(outDir); !errors.Is(err, execution.ErrWorkspaceSecurity) {
		t.Fatalf("FIFO frame.jpg err = %v, want ErrWorkspaceSecurity", err)
	}
	_ = os.Remove(symPath)

	// 3. Atomic replacement under concurrent reader/writer stress -> zero partial/corrupt frames.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			frame := mustMakeSyntheticJPEG(t, 16, 16, uint8(i*5))
			tmp := filepath.Join(liveDir, fmt.Sprintf(".frame-%d.tmp", i))
			if err := os.WriteFile(tmp, frame, 0o600); err != nil {
				t.Errorf("write tmp frame: %v", err)
				return
			}
			if err := os.Rename(tmp, symPath); err != nil {
				t.Errorf("rename tmp frame: %v", err)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			snap, found, rErr := execution.ReadLiveJPEGFrame(outDir)
			if rErr != nil {
				t.Errorf("atomic replacement produced invalid frame read: %v", rErr)
				return
			}
			if found && (snap.Width != 16 || snap.Height != 16) {
				t.Errorf("unexpected dimensions: %dx%d", snap.Width, snap.Height)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(150 * time.Millisecond)
	cancel()
	wg.Wait()
}

func TestEventBrokerLiveFrameFPSCapCoalescingAndTerminalCleanup(t *testing.T) {
	now := time.Date(2026, 12, 16, 7, 10, 0, 0, time.UTC)
	var mu sync.Mutex
	b := execution.NewEventBroker(execution.BrokerConfig{
		MinFrameInterval: 250 * time.Millisecond, // strict 4 FPS
		NowFunc: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})
	defer b.Close()

	execID := "22222222-2222-4222-8222-222222222222"
	lsub, err := b.SubscribeLive(context.Background(), execID)
	if err != nil {
		t.Fatalf("SubscribeLive: %v", err)
	}
	defer lsub.Close()

	sseSub, err := b.Subscribe(context.Background(), execID, "")
	if err != nil {
		t.Fatalf("Subscribe SSE: %v", err)
	}
	defer sseSub.Close()

	// 1. FPS cap: frame emitted at T0, another at T0+100ms MUST be dropped.
	f1 := mustMakeSyntheticJPEG(t, 16, 16, 10)
	if _, ok := b.PublishLiveFrame(execID, f1, now); !ok {
		t.Fatal("expected initial frame to publish")
	}
	mu.Lock()
	now = now.Add(100 * time.Millisecond)
	mu.Unlock()
	if _, ok := b.PublishLiveFrame(execID, f1, now); ok {
		t.Fatal("expected frame within 250ms window (>4 FPS) to be dropped")
	}

	// 2. Slow subscriber frame coalescing across 4 more frames spaced by 250ms each -> latest wins!
	for i := 2; i <= 5; i++ {
		mu.Lock()
		now = now.Add(250 * time.Millisecond)
		mu.Unlock()
		fi := mustMakeSyntheticJPEG(t, 16, 16, uint8(i*40))
		if _, ok := b.PublishLiveFrame(execID, fi, now); !ok {
			t.Fatalf("expected frame %d after 250ms to publish", i)
		}
	}

	if lsub.DroppedFrames() != 4 {
		t.Fatalf("expected 4 coalesced frames on 1-slot buffer, got %d", lsub.DroppedFrames())
	}
	latest := <-lsub.Frames()
	if latest.FrameSequence != 5 {
		t.Fatalf("expected coalesced latest FrameSequence=5, got %d", latest.FrameSequence)
	}

	// Verify SSE historical ring buffer did NOT receive any binary frames!
	select {
	case unexpectedSSE := <-sseSub.Events():
		t.Fatalf("SSE ring buffer unexpectedly received frame event: %+v", unexpectedSSE)
	default:
	}

	// Terminal state closes both msgCh & frameCh and rejects further frames.
	b.PublishStatus(execution.Job{
		ID:        execID,
		ProjectID: "11111111-1111-4111-8111-111111111111",
		Status:    execution.StatusCompleted,
	}, nil, "completed")

	if _, ok := b.PublishLiveFrame(execID, f1, now.Add(time.Second)); ok {
		t.Fatal("expected post-terminal frame publish to be ignored")
	}
	if _, open := <-lsub.Frames(); open {
		t.Fatal("expected LiveSubscription.Frames() closed on terminal status")
	}
}

func TestLiveStepTelemetryValidationAndCrossExecutionIsolation(t *testing.T) {
	outDir := t.TempDir()
	liveDir := filepath.Join(outDir, "live")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	stepPath := filepath.Join(liveDir, "step.json")

	execA := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
	execB := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"
	tcA := "cccccccc-cccc-4ccc-8ccc-ccccccccccc1"
	tcOther := "dddddddd-dddd-4ddd-8ddd-ddddddddddd2"
	allowed := map[string]struct{}{tcA: {}}

	// 1. Valid step telemetry + secret redaction.
	validRaw, _ := json.Marshal(execution.WorkerStepTelemetryPayload{
		ExecutionID:   execA,
		WorkerID:      "pw-1",
		AttemptNumber: 1,
		Sequence:      1,
		TestCaseID:    tcA,
		StepIndex:     2,
		Action:        "fill",
		TargetLocator: "https://qa:" + "secret@app.example.com/login#token=sk-" + "secret12345678",
		Status:        "PASS",
		ActualOutput:  "Bearer jwt-secret-123456 typed into /work/secrets/auth.json",
		DurationMs:    42,
		Timestamp:     "2026-12-16T07:15:00Z",
	})
	if err := os.WriteFile(stepPath, validRaw, 0o600); err != nil {
		t.Fatalf("write step.json: %v", err)
	}
	step, seq, found, err := execution.ReadLiveStepTelemetry(outDir, execA, "pw-1", 1, allowed)
	if err != nil || !found || seq != 1 {
		t.Fatalf("ReadLiveStepTelemetry(valid) = (%+v, seq=%d, found=%v, err=%v)", step, seq, found, err)
	}
	for _, leak := range []string{"secret@", "sk-secret12345678", "jwt-secret-123456", "/work/secrets"} {
		if strings.Contains(step.TargetLocator+step.ActualOutput, leak) {
			t.Fatalf("step telemetry leaked %q: loc=%q out=%q", leak, step.TargetLocator, step.ActualOutput)
		}
	}

	// 2. Cross-execution, cross-worker, cross-test-case rejection.
	if _, _, _, err := execution.ReadLiveStepTelemetry(outDir, execB, "pw-1", 1, allowed); !errors.Is(err, execution.ErrScopeViolation) {
		t.Fatalf("cross-execution step err = %v, want ErrScopeViolation", err)
	}
	if _, _, _, err := execution.ReadLiveStepTelemetry(outDir, execA, "other-worker", 1, allowed); !errors.Is(err, execution.ErrWorkerMismatch) {
		t.Fatalf("cross-worker step err = %v, want ErrWorkerMismatch", err)
	}

	foreignTC, _ := json.Marshal(execution.WorkerStepTelemetryPayload{
		ExecutionID: execA, WorkerID: "pw-1", AttemptNumber: 1, Sequence: 2,
		TestCaseID: tcOther, StepIndex: 1, Action: "goto", Status: "PASS", DurationMs: 1, Timestamp: "2026-12-16T07:15:00Z",
	})
	_ = os.WriteFile(stepPath, foreignTC, 0o600)
	if _, _, _, err := execution.ReadLiveStepTelemetry(outDir, execA, "pw-1", 1, allowed); !errors.Is(err, execution.ErrScopeViolation) {
		t.Fatalf("foreign test_case_id err = %v, want ErrScopeViolation", err)
	}

	// 3. Unknown field, malformed JSON, and oversized step payload rejection.
	_ = os.WriteFile(stepPath, []byte(`{"execution_id":"`+execA+`","worker_id":"pw-1","progress_pct":99}`), 0o600)
	if _, _, _, err := execution.ReadLiveStepTelemetry(outDir, execA, "pw-1", 1, allowed); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("unknown field step err = %v, want ErrValidation", err)
	}
	_ = os.WriteFile(stepPath, bytes.Repeat([]byte("{"), int(execution.MaxStepTelemetryBytes)+5), 0o600)
	if _, _, _, err := execution.ReadLiveStepTelemetry(outDir, execA, "pw-1", 1, allowed); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("oversized step err = %v, want ErrValidation", err)
	}
}

func TestLiveIPCAndLogsE2ERealDockerDummyWorker(t *testing.T) {
	h := setupExecutionHarness(t)
	dockerRT := requireOrchestratorDockerSetupForDB(t, h.db)
	svc, _, _, _ := setupIngestionService(t, h)
	defer svc.Close()

	const labIP = "172.29.0.59"
	startDummyLabHTTPContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Seed real approved playwright job so browser_sessions + live frame IPC + log streaming all run end-to-end.
	bundle, job := seedApprovedJobForManager(t, ctx, h, "e5t03c-e2e", plan.ModuleAutomation, "playwright", 60, labIP)

	synthJPEG := mustMakeSyntheticJPEG(t, 24, 24, 150)
	b64JPEG := base64.StdEncoding.EncodeToString(synthJPEG)

	sseSub, err := svc.EventBroker().Subscribe(ctx, job.ID, "")
	if err != nil {
		t.Fatalf("Subscribe SSE: %v", err)
	}
	defer sseSub.Close()

	liveSub, err := svc.EventBroker().SubscribeLive(ctx, job.ID)
	if err != nil {
		t.Fatalf("SubscribeLive: %v", err)
	}
	defer liveSub.Close()

	var sseEvents []execution.BrokerEvent
	var liveMsgs []execution.BrokerEvent
	var liveFrames []execution.LiveFrame
	var collectWG sync.WaitGroup
	collectWG.Add(3)
	go func() {
		defer collectWG.Done()
		for ev := range sseSub.Events() {
			sseEvents = append(sseEvents, ev)
		}
	}()
	go func() {
		defer collectWG.Done()
		for ev := range liveSub.Messages() {
			liveMsgs = append(liveMsgs, ev)
		}
	}()
	go func() {
		defer collectWG.Done()
		for fr := range liveSub.Frames() {
			liveFrames = append(liveFrames, fr)
		}
	}()

	secretsDir := t.TempDir()
	workDir, err := os.MkdirTemp("", "sqc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })

	mat, err := execution.NewFileSecretMaterializer(secretsDir, mustTestVault(t), h.execRepo, execution.WithAllowNonTmpfsForTest(true))
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}
	orch, err := execution.NewDispatchOrchestrator(
		h.db, h.execRepo, h.auditSvc, mat,
		execution.WithDispatchClock(h.clock.Now),
		execution.WithDispatchEventBroker(svc.EventBroker()),
	)
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator: %v", err)
	}

	mgr, err := execution.NewManager(
		svc, h.execRepo, orch, dockerRT,
		execution.ManagerConfig{
			WorkDir:               workDir,
			WorkerUser:            testWorkerUserFromProcess(),
			EgressProxyImage:      e2eEgressProxyImage,
			PollInterval:          200 * time.Millisecond,
			HeartbeatPollInterval: 100 * time.Millisecond,
			LivePollInterval:      80 * time.Millisecond,
			HeavyConcurrency:      1,
			LightConcurrency:      2,
			StopTimeout:           2 * time.Second,
			WorkerImages: map[string]string{
				execution.WorkerPlaywright: e2eWorkerBaseImage,
			},
			CommandBuilder: func(spec execution.JobSpec) []string {
				tcID := spec.Scenarios[0].TestCaseID
				script := fmt.Sprintf(`
set -eu
mkdir -p /work/out/live
echo "LOG_OUT_OK Authorization: Bearer secret_worker_token_xyz"
echo "LOG_ERR_OK api_key=sk-supersecretkey123456" >&2

# Emit atomic pre-masked JPEG frame and atomic step telemetry JSON.
echo %q | base64 -d > /work/out/live/.frame.tmp
mv /work/out/live/.frame.tmp /work/out/live/frame.jpg

cat > /work/out/live/.step.tmp <<'STEPEOF'
{
  "execution_id": %q,
  "worker_id": %q,
  "attempt_number": 1,
  "sequence": 1,
  "test_case_id": %q,
  "step_index": 1,
  "action": "goto",
  "target_locator": "/ok",
  "status": "PASS",
  "actual_output": "dummy worker step",
  "duration_ms": 15,
  "timestamp": "2026-12-16T07:20:00Z"
}
STEPEOF
mv /work/out/live/.step.tmp /work/out/live/step.json

# Keep alive briefly so host live IPC watcher observes frame + step before exit.
sleep 1

cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 400,
  "metrics": {"passed": 1, "failed": 0},
  "items": [{
    "test_case_id": %q,
    "scenario_code": "TC-E5T03C",
    "status": "PASS",
    "actual_result": "Dummy worker completed live IPC test",
    "expected_result": "OK",
    "assertion_summary": {"passed": 1},
    "steps": [{"step_index":1,"action":"goto","target_locator":"/ok","status":"PASS","actual_output":"OK","duration_ms":15}]
  }],
  "artifacts": []
}
EOF
`, b64JPEG, spec.ExecutionID, spec.WorkerID, tcID, spec.ExecutionID, tcID)
				return []string{"/bin/sh", "-eu", "-c", script}
			},
		},
		nil,
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()
	collectWG.Wait()

	if doneJob.Status != execution.StatusCompleted {
		t.Fatalf("expected StatusCompleted, got %+v", doneJob)
	}

	// Verify demuxed & redacted log events in SSE stream.
	var sawOutLog, sawErrLog, sawCompleted bool
	for _, ev := range sseEvents {
		if ev.Type == execution.BrokerEventLog && ev.Log != nil {
			if strings.Contains(ev.Log.Message, "secret_worker_token_xyz") || strings.Contains(ev.Log.Message, "sk-supersecretkey123456") {
				t.Fatalf("SSE log leaked raw credential: %s", ev.Log.Message)
			}
			if ev.Log.Stream == "stdout" && strings.Contains(ev.Log.Message, "LOG_OUT_OK") {
				sawOutLog = true
			}
			if ev.Log.Stream == "stderr" && strings.Contains(ev.Log.Message, "LOG_ERR_OK") {
				sawErrLog = true
			}
		}
		if ev.Type == execution.BrokerEventCompleted {
			sawCompleted = true
		}
	}
	if !sawOutLog || !sawErrLog || !sawCompleted {
		t.Fatalf("missing expected SSE events: outLog=%v errLog=%v completed=%v", sawOutLog, sawErrLog, sawCompleted)
	}

	// Verify live step telemetry & JPEG frames delivered on LiveSubscription.
	var sawStep, sawSessionClosed bool
	for _, ev := range liveMsgs {
		if ev.Type == execution.BrokerEventStep && ev.Step != nil && ev.Step.Action == "goto" {
			sawStep = true
		}
		if ev.Type == execution.BrokerEventSession && ev.Session != nil && ev.Session.StreamStatus == execution.BrowserStreamClosed {
			sawSessionClosed = true
		}
	}
	if !sawStep || !sawSessionClosed || len(liveFrames) == 0 {
		t.Fatalf("missing live stream items: step=%v sessionClosed=%v frames=%d", sawStep, sawSessionClosed, len(liveFrames))
	}
	if !bytes.Equal(liveFrames[0].Data, synthJPEG) {
		t.Fatalf("relayed JPEG frame bytes mismatch: got=%d want=%d", len(liveFrames[0].Data), len(synthJPEG))
	}

	// Verify browser_sessions persisted cleanly in PostgreSQL.
	sess, err := svc.GetBrowserSessionForOwner(ctx, bundle.UserID, job.ID)
	if err != nil || sess.StreamStatus != execution.BrowserStreamClosed || sess.FramesEmitted < 1 || sess.ClosedAt == nil {
		t.Fatalf("unexpected persisted browser_session: %+v err=%v", sess, err)
	}

	// Verify zero leftover containers/networks/workdirs.
	if cList, _ := dockerRT.ListManagedContainers(ctx); len(cList) != 0 {
		t.Fatalf("expected 0 managed containers left, got %+v", cList)
	}
	if nList, _ := dockerRT.ListExecNetworks(ctx); len(nList) != 0 {
		t.Fatalf("expected 0 exec networks left, got %+v", nList)
	}
	if entries, _ := os.ReadDir(workDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover work dirs, got %d", len(entries))
	}
}

func TestLiveIPCNoGoroutineLeakOnStreamAbort(t *testing.T) {
	runtime.Gosched()
	baseG := runtime.NumGoroutine()

	b := execution.NewEventBroker(execution.BrokerConfig{})
	execID := "77777777-7777-4777-8777-777777777777"
	lsub, err := b.SubscribeLive(context.Background(), execID)
	if err != nil {
		t.Fatalf("SubscribeLive: %v", err)
	}
	lsub.Close()
	b.Close()

	runtime.Gosched()
	time.Sleep(30 * time.Millisecond)
	if afterG := runtime.NumGoroutine(); afterG > baseG+2 {
		t.Fatalf("goroutine leak after LiveSubscription close: base=%d after=%d", baseG, afterG)
	}
}

func mustTestVault(t *testing.T) *crypto.Vault {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	v, err := crypto.NewVault(key)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	return v
}
