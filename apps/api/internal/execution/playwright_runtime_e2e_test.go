package execution_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

const e2eAutomationPlaywrightImage = "sentriq/automation-playwright:0.1.0@sha256:eb7dd740504c003e4cc9d4a21329447a6746f9347bc6200c5b4439f52277550d"

func TestBuildWorkerCommandFailClosed(t *testing.T) {
	t.Parallel()

	expCmd, err := execution.BuildWorkerCommand(execution.JobSpec{
		WorkerType: execution.WorkerPlaywright,
		Module:     execution.ModuleExploration,
		Parameters: map[string]any{"scan_mode": plan.ScanModeExploration},
	})
	if err != nil || len(expCmd) != 4 || expCmd[0] != "node" || expCmd[1] != "/app/dist/index.js" {
		t.Fatalf("unexpected exploration command: cmd=%v err=%v", expCmd, err)
	}

	funcCmd, err := execution.BuildWorkerCommand(execution.JobSpec{
		WorkerType: execution.WorkerPlaywright,
		Module:     execution.ModuleAutomation,
		Parameters: map[string]any{"scan_mode": plan.ScanModeFunctional},
	})
	if err != nil || len(funcCmd) != 4 {
		t.Fatalf("unexpected automation functional command: cmd=%v err=%v", funcCmd, err)
	}

	autoRegCmd, err := execution.BuildWorkerCommand(execution.JobSpec{
		WorkerType: execution.WorkerPlaywright,
		Module:     execution.ModuleAutomation,
		Parameters: map[string]any{"scan_mode": plan.ScanModeAutoRegistration, "allow_auto_register": true},
	})
	if err != nil || len(autoRegCmd) != 4 {
		t.Fatalf("unexpected automation auto_registration command: cmd=%v err=%v", autoRegCmd, err)
	}

	unsupportedCases := []struct {
		name string
		spec execution.JobSpec
	}{
		{
			name: "unknown_worker_type",
			spec: execution.JobSpec{WorkerType: "bogus", Module: execution.ModuleAutomation, Parameters: map[string]any{"scan_mode": "functional"}},
		},
		{
			name: "auto_registration_missing_allow_auto_register",
			spec: execution.JobSpec{WorkerType: execution.WorkerPlaywright, Module: execution.ModuleAutomation, Parameters: map[string]any{"scan_mode": plan.ScanModeAutoRegistration}},
		},
		{
			name: "missing_scan_mode",
			spec: execution.JobSpec{WorkerType: execution.WorkerPlaywright, Module: execution.ModuleExploration, Parameters: map[string]any{}},
		},
		{
			name: "unknown_module",
			spec: execution.JobSpec{WorkerType: execution.WorkerPlaywright, Module: execution.ModuleSecurity, Parameters: map[string]any{"scan_mode": plan.ScanModeActive}},
		},
	}
	for _, tc := range unsupportedCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if cmd := execution.DefaultCommandBuilder(tc.spec); cmd != nil {
				t.Fatalf("expected nil fail-closed command for %s, got %v", tc.name, cmd)
			}
			if _, err := execution.BuildWorkerCommand(tc.spec); err == nil {
				t.Fatalf("expected error from BuildWorkerCommand for %s", tc.name)
			}
		})
	}
}

func TestPlaywrightWorkerRuntimeSmokeAndIsolationE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const labIP = "172.29.0.62"
	startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	bundle := seedApprovedExplorationPlan(t, ctx, h, "pw-b2-smoke")
	endpointsJSON, _ := json.Marshal([]map[string]any{
		{"host": "dummy-shop.lab", "ip": labIP, "port": 3000},
	})
	if _, err := h.db.ExecContext(ctx,
		`UPDATE project_targets
		 SET web_url = 'http://dummy-shop.lab:3000/', is_private_lab = TRUE, private_lab_endpoints = $1::jsonb
		 WHERE id = $2`,
		string(endpointsJSON), bundle.TargetID,
	); err != nil {
		t.Fatalf("update project_targets: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_scopes
		 SET allowed_hosts = '["dummy-shop.lab:3000"]'::jsonb,
		     include_paths = '["/*"]'::jsonb,
		     exclude_paths = '[]'::jsonb,
		     allowed_methods = '["GET","POST"]'::jsonb,
		     max_requests_per_sec = 20
		 WHERE target_id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}

	// Rebuild canonical plan snapshot & re-approve so DualGate matches private lab URL/endpoints.
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		t.Fatalf("invalidate initial approval: %v", err)
	}
	bundle = reapproveExplorationPlanForPrivateLab(t, ctx, h, bundle)

	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(exploration): %v", err)
	}

	// Subscribe BEFORE dispatch to prove real live JPEG frame + heartbeat events arrive and NO step events emit.
	sseSub, err := h.execSvc.EventBroker().Subscribe(ctx, job.ID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sseSub.Close()

	liveSub, err := h.execSvc.EventBroker().SubscribeLive(ctx, job.ID)
	if err != nil {
		t.Fatalf("SubscribeLive: %v", err)
	}
	defer liveSub.Close()

	var (
		collectWG  sync.WaitGroup
		sseEvents  []execution.BrokerEvent
		liveFrames []execution.LiveFrame
	)
	collectWG.Add(2)
	go func() {
		defer collectWG.Done()
		for ev := range sseSub.Events() {
			sseEvents = append(sseEvents, ev)
		}
	}()
	go func() {
		defer collectWG.Done()
		for fr := range liveSub.Frames() {
			liveFrames = append(liveFrames, fr)
		}
	}()

	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	vault, err := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}
	secretsDir := t.TempDir()
	workDir, err := os.MkdirTemp("", "sqe-pw-*")
	if err != nil {
		t.Fatalf("MkdirTemp workDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })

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
		CommandBuilder:        execution.DefaultCommandBuilder,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 200 * time.Millisecond,
		LivePollInterval:      100 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      1,
		LightConcurrency:      2,
		StopTimeout:           3 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerPlaywright: e2eAutomationPlaywrightImage,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v), want (1, nil)", n, err)
	}

	doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()
	collectWG.Wait()

	if doneJob.Status != execution.StatusCompleted {
		errMsg := "<nil>"
		if doneJob.ErrorMessage != nil {
			errMsg = *doneJob.ErrorMessage
		}
		t.Fatalf("expected StatusCompleted, got %s (%s)", doneJob.Status, errMsg)
	}
	if !doneJob.TargetContacted {
		t.Fatal("expected execution_jobs.target_contacted = true after Chromium proxy navigation")
	}
	if doneJob.LastHeartbeatAt == nil {
		t.Fatal("expected last_heartbeat_at to be updated by Playwright worker heartbeat.json")
	}

	// Verify live JPEG frame streamed from Chromium and ZERO live/step.json emitted.
	gotFrame := false
	for _, fr := range liveFrames {
		if len(fr.Data) > 6 && fr.Data[0] == 0xFF && fr.Data[1] == 0xD8 {
			gotFrame = true
			break
		}
	}
	if !gotFrame {
		t.Fatal("expected at least 1 valid JPEG live frame from Playwright Chromium")
	}

	var framesEmitted int
	if err := h.db.QueryRowContext(ctx, `SELECT frames_emitted FROM browser_sessions WHERE execution_job_id = $1::uuid`, job.ID).Scan(&framesEmitted); err != nil {
		t.Fatalf("query browser_sessions: %v", err)
	}
	if framesEmitted < 1 {
		t.Fatalf("expected browser_sessions.frames_emitted >= 1, got %d", framesEmitted)
	}

	sawStepEvent := false
	sawHeartbeatEvent := false
	for _, ev := range sseEvents {
		if ev.Type == execution.BrokerEventStep {
			sawStepEvent = true
		}
		if ev.Type == execution.BrokerEventHeartbeat {
			sawHeartbeatEvent = true
		}
	}
	if sawStepEvent {
		t.Fatal("exploration runtime MUST NOT emit live step events")
	}
	if !sawHeartbeatEvent {
		t.Fatal("expected at least 1 heartbeat SSE event during Playwright execution")
	}

	// Verify Control Plane persisted exploration & route observation via workspace readback.
	expRepo, err := exploration.NewRepository(h.db)
	if err != nil {
		t.Fatalf("exploration.NewRepository: %v", err)
	}
	expList, err := expRepo.ListByProject(ctx, bundle.ProjectID, exploration.ListFilter{ExecutionJobID: &job.ID})
	if err != nil || len(expList.Items) != 1 {
		t.Fatalf("expected 1 exploration row, got len=%d err=%v", len(expList.Items), err)
	}
	exp := expList.Items[0]
	if exp.Status != exploration.StatusCompleted || exp.PagesVisited < 1 {
		t.Fatalf("unexpected persisted exploration: %+v", exp)
	}
	obsRes, err := expRepo.ListObservationsByExploration(ctx, bundle.ProjectID, exp.ID, exploration.ObservationFilter{Page: 1, Limit: 100})
	if err != nil || len(obsRes.Items) < 1 {
		t.Fatalf("expected >= 1 exploration observation, got len=%d err=%v", len(obsRes.Items), err)
	}
	foundHome := false
	for _, obs := range obsRes.Items {
		if strings.Contains(obs.ObservedURL, "http://dummy-shop.lab:3000/") {
			foundHome = true
			break
		}
	}
	if !foundHome {
		t.Fatalf("expected at least one observation for http://dummy-shop.lab:3000/, got %+v", obsRes.Items)
	}

	// Verify container, egress proxy, network, and staging directories all cleaned up.
	if cList, err := rt.ListManagedContainers(ctx); err != nil || len(cList) != 0 {
		t.Fatalf("expected 0 managed containers after completion, got %+v err=%v", cList, err)
	}
	if nList, err := rt.ListExecNetworks(ctx); err != nil || len(nList) != 0 {
		t.Fatalf("expected 0 isolated exec networks after completion, got %+v err=%v", nList, err)
	}
	if entries, _ := os.ReadDir(secretsDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover secret dirs, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover work dirs, got %d", len(entries))
	}

	// Negative Network Isolation Test using the REAL Playwright image directly on sentriq-exec-* bridge!
	t.Run("direct_target_control_plane_and_internet_blocked_from_playwright_container", func(t *testing.T) {
		netExecID := "99999999-9999-4999-8999-999999999991"
		execNet, err := rt.CreateIsolatedExecNetwork(ctx, netExecID, 1)
		if err != nil {
			t.Fatalf("CreateIsolatedExecNetwork: %v", err)
		}
		defer func() { _ = rt.RemoveIsolatedExecNetwork(context.Background(), execNet.Name) }()

		negSpec := runtime.ContainerSpec{
			Name:       fmt.Sprintf("sentriq-pw-iso-neg-%d", time.Now().UnixNano()%1000000),
			Image:      e2eAutomationPlaywrightImage,
			WorkingDir: "/work",
			Command: []string{
				"node", "-e",
				fmt.Sprintf(`
const net = require('node:net');
function checkBlocked(host, port) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port, timeout: 1500 }, () => {
      sock.destroy();
      reject(new Error('UNEXPECTED_CONNECT_' + host + ':' + port));
    });
    sock.on('error', () => resolve());
    sock.on('timeout', () => { sock.destroy(); resolve(); });
  });
}
Promise.all([
  checkBlocked(%q, 3000),
  checkBlocked('127.0.0.1', 8090),
  checkBlocked('1.1.1.1', 80),
  checkBlocked('172.28.0.1', 5433)
]).then(() => process.exit(0)).catch((e) => { console.error(e.message); process.exit(42); });
`, labIP),
			},
			Labels: runtime.LabelSpec{
				ExecutionID:   netExecID,
				WorkerID:      "pw-neg-test",
				AttemptNumber: 1,
				WorkerType:    execution.WorkerPlaywright,
				DBScope:       rt.OwnerDBScope(),
				InstanceID:    rt.OwnerInstanceID(),
			},
			Security: runtime.DefaultSecurityConfig(execNet.Name),
			Resources: runtime.ResourcePolicy{
				CPUCores:         1,
				MemoryMB:         512,
				PidsLimit:        64,
				TmpfsSizeMB:      64,
				ShmSizeMB:        128,
				ExecutionTimeout: 30 * time.Second,
			},
		}
		// DefaultSecurityConfig defaults User="10001:10001" — this ALSO proves Playwright container boots under UID 10001:10001 + read-only rootfs!
		hNeg, err := rt.CreateContainer(ctx, negSpec)
		if err != nil {
			t.Fatalf("CreateContainer negative isolation test: %v", err)
		}
		defer func() {
			_ = rt.RemoveContainer(context.Background(), hNeg.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true})
		}()
		if err := rt.StartContainer(ctx, hNeg.ID); err != nil {
			t.Fatalf("StartContainer negative isolation test: %v", err)
		}
		waitNeg, wErr := rt.WaitContainer(ctx, hNeg.ID)
		if wErr != nil || waitNeg.ExitCode != 0 {
			t.Fatalf("Playwright container isolation probe failed: waitErr=%v exit=%d msg=%q", wErr, waitNeg.ExitCode, waitNeg.ErrorMessage)
		}
	})

	// Also prove container default USER in image metadata is 10001:10001 and Cmd is node /app/dist/index.js.
	inspectOut, iErr := exec.Command("docker", "inspect", e2eAutomationPlaywrightImage, "--format", "{{.Config.User}}|{{json .Config.Cmd}}").CombinedOutput()
	if iErr != nil {
		t.Fatalf("docker inspect playwright image: %v\n%s", iErr, string(inspectOut))
	}
	if !strings.HasPrefix(strings.TrimSpace(string(inspectOut)), "10001:10001|") {
		t.Fatalf("expected Playwright worker image default User=10001:10001, got %q", string(inspectOut))
	}
}

func reapproveExplorationPlanForPrivateLab(t *testing.T, ctx context.Context, h *execHarness, bundle seededPlanBundle) seededPlanBundle {
	t.Helper()

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin reapprove tx: %v", err)
	}
	tgtState, err := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, bundle.TargetID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load target: %v", err)
	}
	sc, err := scRepo.GetForUpdateTx(ctx, tx, bundle.TargetID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load scope: %v", err)
	}
	snapRes, _, err := plan.BuildCanonicalSnapshot(
		bundle.ProjectID, bundle.PlanID, 1, plan.ModuleExploration, plan.ScanModeExploration,
		[]string{"playwright"}, map[string]any{"timeout_seconds": float64(600)},
		tgtState.Target, sc, nil,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $1 WHERE id = $2`, snapRes.PlanHash, bundle.PlanID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update test_plans plan_hash: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit plan_hash update: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "B2 Playwright smoke approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	bundle.Approval = app
	return bundle
}
