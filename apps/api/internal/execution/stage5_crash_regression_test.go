package execution_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

func TestStage5LogStreamNoEOFAndCollectorCancellation(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	var collectorExited atomic.Bool
	rt := newStage4FakeRuntime()
	rt.waitFn = func(_ context.Context, cid string) (runtime.WaitResult, error) {
		return runtime.WaitResult{ContainerID: cid, ExitCode: 7}, nil
	}
	rt.streamLogsFn = func(lCtx context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
		defer collectorExited.Store(true)
		onLine(runtime.ContainerLogLine{Stream: "stderr", Line: "before-hang Authorization: Bearer SYN_STAGE5_NOEOF_111", Timestamp: time.Now().UTC()})
		// Simulate Docker log stream that NEVER sends EOF until context is cancelled.
		<-lCtx.Done()
		return nil
	}

	_, job := seedPDFCrashJob(t, ctx, h, "s5-noeof", 60)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	start := time.Now()
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	done := waitJobTerminal(t, h.execSvc, job.ID)
	mgr.Wait()
	elapsed := time.Since(start)

	if done.Status != execution.StatusFailed {
		t.Fatalf("expected Failed, got %+v", done)
	}
	if !collectorExited.Load() {
		t.Fatal("log collector goroutine did not terminate after drain grace cancellation")
	}
	if elapsed > 10*time.Second {
		t.Fatalf("unexpected hang waiting on no-EOF log stream: %v", elapsed)
	}
	_, _, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	logText := string(blobs["container-stdio.log"].Data)
	if !strings.Contains(logText, "before-hang") {
		t.Fatalf("expected pre-hang line preserved, got %q", logText)
	}
	if strings.Contains(logText, "SYN_STAGE5_NOEOF_111") {
		t.Fatal("no-EOF log leaked synthetic secret")
	}
}

func TestStage5RestartAfterContainerStoppedBeforeEvidenceSaved(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	workRoot := shortStage4WorkDir(t)
	pngBytes := makeStage4PNG(t)
	const preStopSecret = "SYN_STAGE5_PRESTOP_222" // #nosec G101 -- synthetic test marker

	// Job was Running with an active worker container when Control Plane died; container exited on its own
	// before evidence was persisted, and heartbeat lease expired so ReapStaleJobs marks it Failed and calls TerminateExecution.
	_, job := seedPDFCrashJob(t, ctx, h, "s5-prestop", 60)
	claimed, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "old-mgr-w1", WorkerTypes: []string{"playwright"}})
	if err != nil || !ok || claimed.ID != job.ID {
		t.Fatalf("ClaimNextJob = (%+v, %v, %v)", claimed, ok, err)
	}
	cid := "exited-ctr-" + job.ID[:8]
	if _, err := h.execSvc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &cid, Reason: "started"}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	// Backdate started_at and heartbeat to make it stale.
	if _, err := h.db.ExecContext(ctx, `UPDATE execution_jobs SET started_at = $1, last_heartbeat_at = $1 WHERE id = $2`, h.clock.Now().Add(-10*time.Minute), job.ID); err != nil {
		t.Fatalf("backdate job: %v", err)
	}

	orphanOut := filepath.Join(workRoot, fmt.Sprintf("%s-a%d", job.ID, claimed.AttemptNumber), "out")
	_ = os.MkdirAll(filepath.Join(orphanOut, "screenshots"), 0o700)
	_ = os.WriteFile(filepath.Join(orphanOut, "screenshots", "last-screen.png"), pngBytes, 0o600)

	rt := newStage4FakeRuntime()
	rt.managed = append(rt.managed, runtime.ManagedContainerInfo{
		ID: cid, Name: "sentriq-exited-before-save", ExecutionID: job.ID, Component: "worker", Running: false,
	})
	rt.infoMap[cid] = runtime.ContainerInfo{ID: cid, ExitCode: 42, OOMKilled: false, Running: false}
	rt.logsMap[cid] = []runtime.ContainerLogLine{
		{Stream: "stderr", Line: "stopped-before-save api_key=" + preStopSecret, Timestamp: time.Now().UTC()},
	}

	// New Manager registers itself as RuntimeTerminator on h.execSvc.
	_ = newStage4Manager(t, h, rt, workRoot, nil)

	rep, err := h.execSvc.ReapStaleJobs(ctx, execution.ReapConfig{HeartbeatTimeout: 1 * time.Minute, StartupGrace: 1 * time.Minute})
	if err != nil || len(rep.ReapedJobs) != 1 {
		t.Fatalf("ReapStaleJobs = (%+v, %v)", rep, err)
	}

	_, outcome, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	if outcome != "Error" {
		t.Fatalf("outcome = %s, want Error", outcome)
	}
	if _, ok := blobs["last-screen.png"]; !ok {
		t.Fatalf("expected partial screenshot harvested by TerminateExecution fallback, got %v", blobs)
	}
	logText := string(blobs["container-stdio.log"].Data)
	if !strings.Contains(logText, "stopped-before-save") {
		t.Fatalf("expected container log harvested before removal, got %q", logText)
	}
	if strings.Contains(logText, preStopSecret) {
		t.Fatal("harvested log leaked synthetic secret")
	}
	if remaining, _ := rt.ListManagedContainers(ctx); len(remaining) != 0 {
		t.Fatalf("expected exited orphan container removed, got %+v", remaining)
	}
}

func TestStage5RepeatedRecoveryWhenPartialEvidenceAlreadyStored(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, evRepo := setupIngestionService(t, h)
	ctx := context.Background()

	workRoot := shortStage4WorkDir(t)
	png1 := makeStage4PNG(t)

	_, job := seedPDFCrashJob(t, ctx, h, "s5-partial-dedup", 60)
	claimed, _, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "old-mgr-w2", WorkerTypes: []string{"playwright"}})
	if err != nil {
		t.Fatalf("ClaimNextJob: %v", err)
	}
	cid := "partial-ctr-" + job.ID[:8]
	_, _ = h.execSvc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &cid, Reason: "started"})
	fc := execution.FailureWorkerCrash
	msg := "partial crash"
	_, _ = h.execSvc.Transition(ctx, job.ID, execution.StatusFailed, execution.TransitionOptions{FailureClassification: &fc, ErrorMessage: &msg, Reason: "crash"})

	// Pre-seed execution_results + container-stdio.log + existing valid PNG.
	stagedLog, err := store.Stage(ctx, job.ProjectID, job.ID, "host-logs/container-stdio.log", evidence.TypeExecutionLog, "text/plain", "", 1<<20, strings.NewReader("pre-existing redacted log\n"))
	if err != nil {
		t.Fatalf("Stage pre-existing log: %v", err)
	}
	storedLog, err := store.Promote(ctx, job.ProjectID, job.ID, "host-logs/container-stdio.log", stagedLog.SHA256Digest)
	if err != nil {
		t.Fatalf("Promote pre-existing log: %v", err)
	}
	stagedPNG1, err := store.Stage(ctx, job.ProjectID, job.ID, "screenshots/first.png", evidence.TypeScreenshot, "image/png", "", 1<<20, strings.NewReader(string(png1)))
	if err != nil {
		t.Fatalf("Stage pre-existing png1: %v", err)
	}
	storedPNG1, err := store.Promote(ctx, job.ProjectID, job.ID, "screenshots/first.png", stagedPNG1.SHA256Digest)
	if err != nil {
		t.Fatalf("Promote pre-existing png1: %v", err)
	}

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	var resID string
	if err := tx.QueryRowContext(ctx, `INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, ai_summary, duration_ms) VALUES ($1::uuid, $2::uuid, 'Error', '{}'::jsonb, '', 10) RETURNING id::text`, job.ProjectID, job.ID).Scan(&resID); err != nil {
		t.Fatalf("insert execution_results: %v", err)
	}
	if _, err := evRepo.InsertTx(ctx, tx, evidence.InsertInput{ProjectID: job.ProjectID, ExecutionResultID: resID, EvidenceType: evidence.TypeExecutionLog, FileName: stagedLog.FileName, StoragePath: storedLog.StoragePath, MimeType: stagedLog.MimeType, SizeBytes: storedLog.SizeBytes, SHA256Digest: storedLog.SHA256Digest}); err != nil {
		t.Fatalf("InsertTx log: %v", err)
	}
	if _, err := evRepo.InsertTx(ctx, tx, evidence.InsertInput{ProjectID: job.ProjectID, ExecutionResultID: resID, EvidenceType: evidence.TypeScreenshot, FileName: stagedPNG1.FileName, StoragePath: storedPNG1.StoragePath, MimeType: stagedPNG1.MimeType, SizeBytes: storedPNG1.SizeBytes, SHA256Digest: storedPNG1.SHA256Digest}); err != nil {
		t.Fatalf("InsertTx png1: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Put same first.png + container still emitting log into orphan workDir & runtime.
	orphanOut := filepath.Join(workRoot, fmt.Sprintf("%s-a%d", job.ID, claimed.AttemptNumber), "out")
	_ = os.MkdirAll(filepath.Join(orphanOut, "screenshots"), 0o700)
	_ = os.WriteFile(filepath.Join(orphanOut, "screenshots", "first.png"), png1, 0o600)
	_ = os.WriteFile(filepath.Join(orphanOut, "extra-note.txt"), []byte("recovered on pass 2\n"), 0o600)

	rt := newStage4FakeRuntime()
	rt.managed = append(rt.managed, runtime.ManagedContainerInfo{
		ID: cid, Name: "sentriq-partial", ExecutionID: job.ID, Component: "worker", Running: false,
	})
	rt.infoMap[cid] = runtime.ContainerInfo{ID: cid, ExitCode: 137, OOMKilled: true, Running: false}
	rt.logsMap[cid] = []runtime.ContainerLogLine{
		{Stream: "stderr", Line: "later-line-should-not-dup-host-log", Timestamp: time.Now().UTC()},
	}

	mgr := newStage4Manager(t, h, rt, workRoot, nil)
	ctxRun, cancelRun := context.WithCancel(ctx)
	if err := mgr.Start(ctxRun); err != nil {
		t.Fatalf("mgr.Start: %v", err)
	}
	cancelRun()
	mgr.Wait()

	// Expect: 1 execution_results, 4 evidence rows total (container-stdio.log, first.png, extra-note.txt, diagnostic-summary.json).
	resCnt, evCnt := countEvidenceRows(t, ctx, h, job.ID)
	if resCnt != 1 || evCnt != 4 {
		t.Fatalf("after recovery with pre-existing partial evidence: resCnt=%d evCnt=%d (want 1, 4)", resCnt, evCnt)
	}
	_, _, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	if string(blobs["container-stdio.log"].Data) != "pre-existing redacted log\n" {
		t.Fatalf("pre-existing container-stdio.log must not be overwritten/duplicated")
	}
	if !strings.Contains(string(blobs["extra-note.txt"].Data), "recovered on pass 2") {
		t.Fatalf("expected extra-note.txt recovered cleanly")
	}
	var sum map[string]any
	if err := json.Unmarshal(blobs["diagnostic-summary.json"].Data, &sum); err != nil {
		t.Fatalf("unmarshal diagnostic-summary.json: %v", err)
	}
	if !sum["oom_killed"].(bool) {
		t.Fatalf("expected oom_killed=true in diagnostic summary: %+v", sum)
	}
}

func TestStage5RealDockerOOMKillEvidenceRecovery(t *testing.T) {
	rt := requireOrchestratorDockerSetup(t)
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	workRoot := shortStage4WorkDir(t)
	_, job := seedPDFCrashJob(t, ctx, h, "s5-real-oom", 60)
	claimed, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "oom-mgr-w1", WorkerTypes: []string{"playwright"}})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob = (%v, %v)", ok, err)
	}

	netObj, err := rt.CreateIsolatedExecNetwork(ctx, job.ID, claimed.AttemptNumber)
	if err != nil {
		t.Fatalf("CreateIsolatedExecNetwork: %v", err)
	}
	t.Cleanup(func() { _ = rt.RemoveIsolatedExecNetwork(context.Background(), netObj.Name) })

	// Launch a hardened memory-capped container (32 MiB) that intentionally allocates >48 MiB in memory.
	sec := runtime.DefaultSecurityConfig(netObj.Name)
	sec.User = testWorkerUserFromProcess()
	res := runtime.DefaultResourcePolicy()
	res.MemoryMB = 64
	spec := runtime.ContainerSpec{
		Name:       "sentriq-real-oom-test",
		Image:      e2eWorkerBaseImage,
		Command:    []string{"/bin/sh", "-c", "echo 'oom-boot api_key=SYN_STAGE5_REAL_OOM_999'; x=$(head -c 104857600 /dev/zero | tr '\\0' 'A'); echo ${#x}"},
		WorkingDir: "/work",
		Labels: runtime.LabelSpec{
			ExecutionID:   job.ID,
			WorkerID:      "oom-mgr-w1",
			AttemptNumber: claimed.AttemptNumber,
			WorkerType:    "playwright",
		},
		Security:  sec,
		Resources: res,
		Tmpfs:     []runtime.TmpfsMount{{Target: "/tmp", SizeMB: 16}},
	}
	ctr, err := rt.CreateContainer(ctx, spec)
	if err != nil {
		t.Fatalf("CreateContainer OOM: %v", err)
	}
	t.Cleanup(func() {
		_ = rt.RemoveContainer(context.Background(), ctr.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: 2 * time.Second})
	})
	if err := rt.StartContainer(ctx, ctr.ID); err != nil {
		t.Fatalf("StartContainer OOM: %v", err)
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, 20*time.Second)
	waitRes, err := rt.WaitContainer(waitCtx, ctr.ID)
	cancelWait()
	if err != nil {
		t.Fatalf("WaitContainer OOM: %v", err)
	}
	info, err := rt.InspectContainer(ctx, ctr.ID)
	if err != nil {
		t.Fatalf("InspectContainer OOM: %v", err)
	}
	t.Logf("Real Docker OOM test container result: waitExit=%d waitOOM=%v inspectExit=%d inspectOOM=%v", waitRes.ExitCode, waitRes.OOMKilled, info.ExitCode, info.OOMKilled)
	if info.ExitCode == 0 {
		t.Skip("container completed with exit 0; host cgroup may ignore memory limit for pipeline command")
	}

	cid := ctr.ID
	_, _ = h.execSvc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &cid, Reason: "oom-test"})
	fc := execution.FailureWorkerCrash
	msg := "real docker oom test"
	_, _ = h.execSvc.Transition(ctx, job.ID, execution.StatusFailed, execution.TransitionOptions{FailureClassification: &fc, ErrorMessage: &msg, Reason: "oom-test"})

	mgr := newStage4Manager(t, h, rt, workRoot, nil)
	ctxRun, cancelRun := context.WithCancel(ctx)
	if err := mgr.Start(ctxRun); err != nil {
		t.Fatalf("mgr.Start: %v", err)
	}
	cancelRun()
	mgr.Wait()

	_, outcome, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	if outcome != "Error" {
		t.Fatalf("outcome = %s, want Error", outcome)
	}
	if _, ok := blobs["diagnostic-summary.json"]; !ok {
		t.Fatalf("expected diagnostic-summary.json from real Docker OOM container")
	}
	var sum map[string]any
	if err := json.Unmarshal(blobs["diagnostic-summary.json"].Data, &sum); err != nil {
		t.Fatalf("unmarshal diagnostic-summary.json: %v", err)
	}
	if logBlob, hasLog := blobs["container-stdio.log"]; hasLog {
		if strings.Contains(string(logBlob.Data), "SYN_STAGE5_REAL_OOM_999") {
			t.Fatal("real Docker OOM container log leaked synthetic secret")
		}
	}
	if info.OOMKilled && !sum["oom_killed"].(bool) {
		t.Fatalf("expected oom_killed=true in diagnostic-summary.json when Docker reported OOMKilled=true: %+v", sum)
	}
}
