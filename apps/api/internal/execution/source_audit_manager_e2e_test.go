package execution_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

type spyExecRuntime struct {
	runtime.ExecIsolationRuntime
	mu              sync.Mutex
	proxyLaunches   atomic.Int32
	execNetCreates  atomic.Int32
	lastWorkerSpec  runtime.ContainerSpec
	sawCreate       bool
}

func (s *spyExecRuntime) OwnerDBScope() string {
	if scoped, ok := s.ExecIsolationRuntime.(interface{ OwnerDBScope() string }); ok {
		return scoped.OwnerDBScope()
	}
	return ""
}

func (s *spyExecRuntime) OwnerInstanceID() string {
	if scoped, ok := s.ExecIsolationRuntime.(interface{ OwnerInstanceID() string }); ok {
		return scoped.OwnerInstanceID()
	}
	return ""
}

func (s *spyExecRuntime) CreateIsolatedExecNetwork(ctx context.Context, execID string, attempt int) (runtime.ExecNetwork, error) {
	s.execNetCreates.Add(1)
	return s.ExecIsolationRuntime.CreateIsolatedExecNetwork(ctx, execID, attempt)
}

func (s *spyExecRuntime) LaunchExecProxyContainer(ctx context.Context, spec runtime.ProxyContainerSpec) (runtime.ContainerHandle, error) {
	s.proxyLaunches.Add(1)
	return s.ExecIsolationRuntime.LaunchExecProxyContainer(ctx, spec)
}

func (s *spyExecRuntime) CreateContainer(ctx context.Context, spec runtime.ContainerSpec) (runtime.ContainerHandle, error) {
	s.mu.Lock()
	s.lastWorkerSpec = spec
	s.sawCreate = true
	s.mu.Unlock()
	return s.ExecIsolationRuntime.CreateContainer(ctx, spec)
}

func seedApprovedSourceAuditJob(t *testing.T, ctx context.Context, h *execHarness, suffix, commitSHA string, timeoutSec int) (seededPlanBundle, execution.Job) {
	t.Helper()
	bundle := seedApprovedExplorationPlan(t, ctx, h, suffix)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE project_targets
		    SET target_type = 'github_repo',
		        web_url = NULL,
		        repo_url = 'https://github.com/sentriq-lab/dummy-audit-repo',
		        is_private_lab = FALSE,
		        private_lab_endpoints = '[]'::jsonb
		  WHERE id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update project_targets github_repo: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_scopes
		    SET allowed_hosts = '["github.com"]'::jsonb,
		        repo_max_size_mb = 20,
		        repo_max_extracted_mb = 40,
		        repo_max_file_count = 500,
		        repo_max_single_file_kb = 512,
		        repo_exclude_globs = '[]'::jsonb
		  WHERE target_id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes repo_limits: %v", err)
	}

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tgtState, err := tgtRepo.GetWithOwner(ctx, bundle.TargetID)
	if err != nil {
		t.Fatalf("targetRepo.GetWithOwner: %v", err)
	}
	sc, err := scRepo.GetByTargetID(ctx, bundle.TargetID)
	if err != nil {
		t.Fatalf("scopeRepo.GetByTargetID: %v", err)
	}
	tools := []string{"gitleaks", "semgrep"}
	params := map[string]any{
		"scan_mode":       plan.ScanModeStaticAI,
		"commit_sha":      commitSHA,
		"analyzers":       tools,
		"timeout_seconds": float64(timeoutSec),
	}
	snapRes, _, err := plan.BuildCanonicalSnapshot(bundle.ProjectID, bundle.PlanID, 1, plan.ModuleSourceAudit, plan.ScanModeStaticAI, tools, params, tgtState.Target, sc, nil)
	if err != nil {
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	toolsJSON, _ := json.Marshal(tools)
	paramsJSON, _ := json.Marshal(params)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE test_plans SET module = 'source_audit', scan_mode = 'static_ai', tools = $1::jsonb, parameters = $2::jsonb, plan_hash = $3, status = 'ready' WHERE id = $4`,
		string(toolsJSON), string(paramsJSON), snapRes.PlanHash, bundle.PlanID,
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update test_plans: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("invalidate old approval: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit source_audit plan: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "E7-T06-2 source_audit Manager E2E approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	return bundle, job
}

func newSourceAuditDockerManager(
	t *testing.T,
	rt runtime.ExecIsolationRuntime,
	h *execHarness,
	workerImage string,
	repoAcq func(context.Context, execution.GitHubAcquireRequest, *execution.JobSpecRepoLimits) (execution.GitHubAcquireResult, error),
	cmdBuilder func(execution.JobSpec) []string,
) (*execution.Manager, string) {
	t.Helper()
	if cmdBuilder == nil {
		cmdBuilder = execution.DefaultCommandBuilder
	}
	workDir := t.TempDir()
	secretsDir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x61 + i)
	}
	vault, err := crypto.NewVault(key)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mat, err := execution.NewFileSecretMaterializer(secretsDir, vault, h.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	orch, err := execution.NewDispatchOrchestrator(
		h.db, h.execRepo, h.auditSvc, mat,
		execution.WithDispatchClock(h.clock.Now),
		execution.WithDispatchEventBroker(h.execSvc.EventBroker()),
	)
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator: %v", err)
	}
	mgr, err := execution.NewManager(h.execSvc, h.execRepo, orch, rt, execution.ManagerConfig{
		WorkDir:               workDir,
		WorkerUser:            testWorkerUserFromProcess(),
		EgressProxyImage:      e2eEgressProxyImage,
		ImagesLockPath:        filepath.Join("..", "..", "..", "..", "deploy", "images.lock"),
		RepoAcquirer:          repoAcq,
		CommandBuilder:        cmdBuilder,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 250 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      1,
		LightConcurrency:      2,
		StopTimeout:           5 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerSourceAudit: workerImage,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr, workDir
}

func TestSourceAuditWorkerThroughManagerDockerE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	realRT := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, _, _ = setupIngestionService(t, h)

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	commitSHA := strings.Repeat("b", 40)
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"

	populateSampleRepo := func(_ context.Context, req execution.GitHubAcquireRequest, lim *execution.JobSpecRepoLimits) (execution.GitHubAcquireResult, error) {
		if req.RepoURL != "https://github.com/sentriq-lab/dummy-audit-repo" {
			t.Errorf("unexpected RepoURL %q", req.RepoURL)
		}
		if req.CommitSHA != commitSHA {
			t.Errorf("unexpected CommitSHA %q", req.CommitSHA)
		}
		if lim == nil || lim.MaxFileCount != 500 || lim.MaxArchiveMB != 20 {
			t.Errorf("expected approved repo limits propagated, got %+v", lim)
		}
		if err := os.MkdirAll(req.DestDir, 0o750); err != nil {
			return execution.GitHubAcquireResult{}, err
		}
		if err := os.WriteFile(filepath.Join(req.DestDir, "config.py"), []byte("AWS_ACCESS_KEY_ID = \""+fakeAWSKey+"\"\n"), 0o640); err != nil {
			return execution.GitHubAcquireResult{}, err
		}
		if err := os.WriteFile(filepath.Join(req.DestDir, "app.py"), []byte("def run(x):\n    return eval(x)\n"), 0o640); err != nil {
			return execution.GitHubAcquireResult{}, err
		}
		return execution.GitHubAcquireResult{
			Owner:          "sentriq-lab",
			Repo:           "dummy-audit-repo",
			CommitOrRef:    commitSHA,
			ArchiveSHA256:  strings.Repeat("f", 64),
			ArchiveBytes:   128,
			ExtractedFiles: 2,
			ExtractedBytes: 72,
			RepoDir:        req.DestDir,
		}, nil
	}

	// 1. Full Manager-driven Docker E2E: NetworkNone, /work/repo:ro, NO proxy, NO secrets, real findings, cleanup.
	bundle, job := seedApprovedSourceAuditJob(t, ctx, h, "e7t06-sa-mgr", commitSHA, 120)
	spy := &spyExecRuntime{ExecIsolationRuntime: realRT}
	mgr, workDir := newSourceAuditDockerManager(t, spy, h, e2eSourceAuditImage, populateSampleRepo, nil)

	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v), want (1, nil)", n, err)
	}
	doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed, execution.StatusTimedOut)
	mgr.Wait()

	if doneJob.Status != execution.StatusCompleted {
		errMsg := "<nil>"
		if doneJob.ErrorMessage != nil {
			errMsg = *doneJob.ErrorMessage
		}
		t.Fatalf("expected source_audit job Completed via Manager, got %s (%s)", doneJob.Status, errMsg)
	}
	if spy.proxyLaunches.Load() != 0 || spy.execNetCreates.Load() != 0 {
		t.Fatalf("source_audit must NEVER launch egress-proxy or exec bridge (proxy=%d net=%d)", spy.proxyLaunches.Load(), spy.execNetCreates.Load())
	}
	if !spy.sawCreate {
		t.Fatal("expected CreateContainer called")
	}
	if spy.lastWorkerSpec.Security.NetworkMode != runtime.NetworkNone {
		t.Fatalf("expected NetworkMode=none, got %q", spy.lastWorkerSpec.Security.NetworkMode)
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if _, exists := spy.lastWorkerSpec.Env[k]; exists {
			t.Fatalf("source_audit worker must not receive %s env var", k)
		}
	}
	sawRepoRO := false
	for _, m := range spy.lastWorkerSpec.Mounts {
		if m.Target == execution.ContainerSecretsDir {
			t.Fatalf("source_audit worker must NEVER mount /work/secrets")
		}
		if m.Target == execution.WorkerRepoDir {
			if !m.ReadOnly {
				t.Fatalf("/work/repo mount MUST be read-only")
			}
			sawRepoRO = true
		}
	}
	if !sawRepoRO {
		t.Fatal("expected /work/repo read-only bind mount")
	}

	var findingCount, rawLeakCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM source_audit_findings WHERE project_id = $1::uuid`, bundle.ProjectID,
	).Scan(&findingCount); err != nil {
		t.Fatalf("count source_audit_findings: %v", err)
	}
	if findingCount < 2 {
		t.Fatalf("expected >= 2 real Gitleaks+Semgrep findings ingested via Manager, got %d", findingCount)
	}
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM source_audit_findings WHERE project_id = $1::uuid AND (code_snippet_redacted LIKE $2 OR rationale LIKE $2)`,
		bundle.ProjectID, "%"+fakeAWSKey+"%",
	).Scan(&rawLeakCount); err != nil {
		t.Fatalf("check raw leak: %v", err)
	}
	if rawLeakCount != 0 {
		t.Fatalf("raw fake secret leaked into source_audit_findings (%d rows)", rawLeakCount)
	}

	// Verify temporary workspace cleaned up after completion.
	execWorkDir := filepath.Join(workDir, job.ID+"-a1")
	if _, err := os.Stat(execWorkDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected execution workspace %s cleaned up, stat err=%v", execWorkDir, err)
	}

	// 2. Digest mismatch against deploy/images.lock MUST reject before container launch.
	_, badJob := seedApprovedSourceAuditJob(t, ctx, h, "e7t06-sa-bad-digest", commitSHA, 60)
	spyBad := &spyExecRuntime{ExecIsolationRuntime: realRT}
	mgrBad, _ := newSourceAuditDockerManager(t, spyBad, h, "sentriq/source-audit:0.1.0@sha256:"+strings.Repeat("0", 64), populateSampleRepo, nil)
	if _, err := mgrBad.StepOnce(ctx); err != nil {
		t.Fatalf("StepOnce bad digest: %v", err)
	}
	doneBad := waitForJobStatus(t, h.execSvc, badJob.ID, execution.StatusFailed, execution.StatusCompleted)
	mgrBad.Wait()
	if doneBad.Status != execution.StatusFailed || spyBad.sawCreate {
		t.Fatalf("expected digest mismatch rejected before CreateContainer, got status=%s sawCreate=%v", doneBad.Status, spyBad.sawCreate)
	}

	// Controlled workload wrapper: runs the real unmodified source-audit-worker binary inside the
	// real container, then holds the container alive past cancel / MinTimeoutSeconds (30s) so
	// Manager's real timeout & cancellation paths are exercised deterministically without altering
	// production code, worker contracts, or MinTimeoutSeconds.
	controlledLongWorkload := func(spec execution.JobSpec) []string {
		base := execution.DefaultCommandBuilder(spec)
		return append([]string{"/bin/sh", "-c", `"$@" >/dev/null 2>&1; sleep 60`, "--"}, base...)
	}

	// 3. Cancellation via Execution Service cleanly terminates & removes container + workspace.
	cancelBundle, cancelJob := seedApprovedSourceAuditJob(t, ctx, h, "e7t06-sa-cancel", commitSHA, 120)
	spyCancel := &spyExecRuntime{ExecIsolationRuntime: realRT}
	mgrCancel, cancelWorkDir := newSourceAuditDockerManager(t, spyCancel, h, e2eSourceAuditImage, populateSampleRepo, controlledLongWorkload)
	if _, err := mgrCancel.StepOnce(ctx); err != nil {
		t.Fatalf("StepOnce cancel: %v", err)
	}
	_ = waitForJobStatus(t, h.execSvc, cancelJob.ID, execution.StatusRunning, execution.StatusFailed)
	_, _ = h.execSvc.Cancel(ctx, execution.ActorContext{UserID: cancelBundle.UserID}, cancelJob.ID, execution.CancelInput{Reason: "e7t06-2-r1 cancel verification"})
	doneCancel := waitForJobStatus(t, h.execSvc, cancelJob.ID, execution.StatusCancelled, execution.StatusCompleted, execution.StatusFailed)
	mgrCancel.Wait()
	if doneCancel.Status != execution.StatusCancelled {
		t.Fatalf("expected Cancelled, got %s", doneCancel.Status)
	}
	if _, err := os.Stat(filepath.Join(cancelWorkDir, cancelJob.ID+"-a1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected cancelled workspace cleaned up")
	}

	// 4. Real timeout test using execution.MinTimeoutSeconds (30s).
	// NOTE: values below MinTimeoutSeconds silently fall back to DefaultTimeoutSeconds (600s) in extractTimeoutSeconds.
	_, toJob := seedApprovedSourceAuditJob(t, ctx, h, "e7t06-sa-timeout", commitSHA, execution.MinTimeoutSeconds)
	if toJob.TimeoutSeconds != execution.MinTimeoutSeconds {
		t.Fatalf("expected job TimeoutSeconds=%d, got %d", execution.MinTimeoutSeconds, toJob.TimeoutSeconds)
	}
	spyTO := &spyExecRuntime{ExecIsolationRuntime: realRT}
	mgrTO, toWorkDir := newSourceAuditDockerManager(t, spyTO, h, e2eSourceAuditImage, populateSampleRepo, controlledLongWorkload)
	toStart := time.Now()
	if _, err := mgrTO.StepOnce(ctx); err != nil {
		t.Fatalf("StepOnce timeout: %v", err)
	}
	doneTO := waitForJobStatus(t, h.execSvc, toJob.ID, execution.StatusTimedOut, execution.StatusCompleted, execution.StatusFailed)
	toElapsed := time.Since(toStart)
	mgrTO.Wait()
	if doneTO.Status != execution.StatusTimedOut {
		t.Fatalf("expected REAL timeout status TimedOut, got %s (elapsed=%s)", doneTO.Status, toElapsed.Round(time.Millisecond))
	}
	if doneTO.FailureClassification == nil || *doneTO.FailureClassification != execution.FailureTimeout {
		t.Fatalf("expected failure_classification=%s, got %v", execution.FailureTimeout, doneTO.FailureClassification)
	}
	if toElapsed < time.Duration(execution.MinTimeoutSeconds-2)*time.Second {
		t.Fatalf("timeout fired unrealistically early: %s", toElapsed)
	}
	if spyTO.proxyLaunches.Load() != 0 || spyTO.execNetCreates.Load() != 0 {
		t.Fatalf("timed-out source_audit must never launch proxy/bridge")
	}
	if containers, lErr := realRT.ListManagedContainers(ctx); lErr == nil {
		for _, c := range containers {
			if c.ExecutionID == toJob.ID || c.ExecutionID == cancelJob.ID {
				t.Fatalf("orphaned worker container leaked after cancel/timeout: %+v", c)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(toWorkDir, toJob.ID+"-a1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected timed-out workspace cleaned up")
	}

	t.Logf("SOURCE_AUDIT_MANAGER_E2E_OK findings=2 zero_proxy=true zero_secrets=true repo_ro=true network_none=true cleanup=true bad_digest_rejected=true cancel_status=%s timeout_status=%s timeout_elapsed=%s failure_class=%s",
		doneCancel.Status, doneTO.Status, toElapsed.Round(time.Millisecond), *doneTO.FailureClassification)
}
