package execution_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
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

func seedApprovedSingleToolSecurityApproval(t *testing.T, ctx context.Context, h *execHarness, suffix, labIP, tool string) (seededPlanBundle, approval.Approval) {
	t.Helper()
	bundle := seedApprovedExplorationPlan(t, ctx, h, suffix)
	endpointsJSON, _ := json.Marshal([]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}})
	if _, err := h.db.ExecContext(ctx,
		`UPDATE project_targets SET web_url = 'http://dummy-shop.lab:3000/', is_private_lab = TRUE, private_lab_endpoints = $1::jsonb WHERE id = $2`,
		string(endpointsJSON), bundle.TargetID,
	); err != nil {
		t.Fatalf("update project_targets: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_scopes
		    SET allowed_hosts = '["dummy-shop.lab:3000"]'::jsonb,
		        include_paths = '["/*"]'::jsonb,
		        exclude_paths = '["/admin/*"]'::jsonb,
		        allowed_methods = '["GET","HEAD"]'::jsonb,
		        allow_active_scan = FALSE,
		        max_crawl_depth = 2,
		        max_requests_per_sec = 5
		  WHERE target_id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}
	_, app := rebuildAndApproveSecurityPlan(t, ctx, h, bundle, []string{tool})
	return bundle, app
}

func rebuildAndApproveSecurityPlan(t *testing.T, ctx context.Context, h *execHarness, bundle seededPlanBundle, tools []string) (string, approval.Approval) {
	t.Helper()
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
	seedURLs := execution.BuildZAPSeedURLsFromInventory([]exploration.DiscoveredPage{
		{CanonicalURL: "http://dummy-shop.lab:3000/", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/login", ScopeStatus: "IN_SCOPE"},
	}, 10)
	params := map[string]any{
		"timeout_seconds": float64(120),
		"scan_mode":       plan.ScanModePassive,
		"seed_urls":       seedURLs,
	}
	snapRes, _, err := plan.BuildCanonicalSnapshot(bundle.ProjectID, bundle.PlanID, 1, plan.ModuleSecurity, plan.ScanModePassive, tools, params, tgtState.Target, sc, nil)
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
		`UPDATE test_plans SET module = 'security', scan_mode = 'passive', tools = $1::jsonb, parameters = $2::jsonb, plan_hash = $3, status = 'ready' WHERE id = $4`,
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
		t.Fatalf("commit security plan: %v", err)
	}
	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "E7-T06-3 multi-tool approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	return bundle.PlanID, app
}

func newMultiToolDockerManager(t *testing.T, rt runtime.ExecIsolationRuntime, h *execHarness) *execution.Manager {
	t.Helper()
	workDir, err := os.MkdirTemp("/tmp", "mt-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })
	secretsDir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x71 + i)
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
		CommandBuilder:        execution.DefaultCommandBuilder,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 250 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      1,
		LightConcurrency:      2,
		StopTimeout:           5 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerZAP:    e2eSecurityZAPImage,
			execution.WorkerNuclei: e2eSecurityNucleiImage,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func TestMultiToolSecurityOrchestratorRealDockerE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, _, _ = setupIngestionService(t, h)

	const labIP = "172.29.0.91"
	_ = startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()

	// Seed BOTH single-tool approved plans (zap + nuclei) inside the EXACT SAME project & target.
	zapBundle, zapApp := seedApprovedSingleToolSecurityApproval(t, ctx, h, "e7t06-3-zap", labIP, "zap")
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tgtState, err := tgtRepo.GetWithOwner(ctx, zapBundle.TargetID)
	if err != nil {
		t.Fatalf("GetWithOwner: %v", err)
	}
	sc, err := scRepo.GetByTargetID(ctx, zapBundle.TargetID)
	if err != nil {
		t.Fatalf("GetByTargetID: %v", err)
	}
	seedURLs := execution.BuildZAPSeedURLsFromInventory([]exploration.DiscoveredPage{
		{CanonicalURL: "http://dummy-shop.lab:3000/", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/login", ScopeStatus: "IN_SCOPE"},
	}, 10)
	nucParams := map[string]any{"timeout_seconds": float64(120), "scan_mode": plan.ScanModePassive, "seed_urls": seedURLs}
	var nucPlanID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, version, status, created_by)
		VALUES ($1::uuid, $2::uuid, 'E7-T06-3 Nuclei Plan', 'security', 'passive', '["nuclei"]'::jsonb, '{}'::jsonb, $3, 1, 'draft', $4::uuid)
		RETURNING id::text`,
		zapBundle.ProjectID, zapBundle.TargetID, "0000000000000000000000000000000000000000000000000000000000000000", zapBundle.UserID,
	).Scan(&nucPlanID); err != nil {
		t.Fatalf("insert nuclei plan: %v", err)
	}
	nucSnap, _, err := plan.BuildCanonicalSnapshot(zapBundle.ProjectID, nucPlanID, 1, plan.ModuleSecurity, plan.ScanModePassive, []string{"nuclei"}, nucParams, tgtState.Target, sc, nil)
	if err != nil {
		t.Fatalf("BuildCanonicalSnapshot nuclei: %v", err)
	}
	nucParamsJSON, _ := json.Marshal(nucParams)
	if _, err := h.db.ExecContext(ctx, `
		UPDATE test_plans SET parameters = $1::jsonb, plan_hash = $2, status = 'ready' WHERE id = $3::uuid`,
		string(nucParamsJSON), nucSnap.PlanHash, nucPlanID,
	); err != nil {
		t.Fatalf("finalize nuclei plan: %v", err)
	}
	reqNuc, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: zapBundle.UserID}, nucPlanID)
	if err != nil {
		t.Fatalf("RequestForPlan nuclei: %v", err)
	}
	nucApp, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: zapBundle.UserID}, reqNuc.ID, reqNuc.PlanHash, "E7-T06-3 nuclei approved")
	if err != nil {
		t.Fatalf("Approve nuclei: %v", err)
	}

	mgrCtx, stopMgr := context.WithCancel(ctx)
	mgr := newMultiToolDockerManager(t, rt, h)
	if err := mgr.Start(mgrCtx); err != nil {
		t.Fatalf("mgr.Start: %v", err)
	}
	defer func() {
		stopMgr()
		mgr.Wait()
	}()

	locked, err := execution.LoadLockedImageDigests(filepath.Join("..", "..", "..", "..", "deploy", "images.lock"))
	if err != nil {
		t.Fatalf("LoadLockedImageDigests: %v", err)
	}

	orch := &execution.MultiToolSecurityOrchestrator{
		Launcher: &execution.ServiceMultiToolLauncher{
			ServiceJobLauncher: execution.ServiceJobLauncher{Svc: h.execSvc, PollInterval: 200 * time.Millisecond},
		},
		LockedDigests: locked,
		WorkerImages: map[string]string{
			execution.WorkerZAP:    e2eSecurityZAPImage,
			execution.WorkerNuclei: e2eSecurityNucleiImage,
		},
		VerifyTool: func(_ context.Context, approvalID, tool string) (string, error) {
			if approvalID == zapApp.ID && tool == "zap" {
				return zapBundle.ProjectID, nil
			}
			if approvalID == nucApp.ID && tool == "nuclei" {
				return zapBundle.ProjectID, nil
			}
			return "", execution.ErrScopeViolation
		},
	}

	// Pass intentionally reversed order [nuclei, zap] -> must execute deterministically zap -> nuclei.
	res, err := orch.Run(ctx, zapBundle.UserID, []execution.MultiToolTarget{
		{Tool: "nuclei", ApprovalID: nucApp.ID},
		{Tool: "zap", ApprovalID: zapApp.ID},
	})
	if err != nil {
		t.Fatalf("MultiToolSecurityOrchestrator.Run: %v", err)
	}
	if res.OverallStatus != execution.StatusCompleted {
		t.Fatalf("expected OverallStatus=Completed, got %s (tools=%+v)", res.OverallStatus, res.Tools)
	}
	if len(res.Tools) != 2 || res.Tools[0].Tool != "zap" || res.Tools[1].Tool != "nuclei" {
		t.Fatalf("expected deterministic order [zap, nuclei], got %+v", res.Tools)
	}
	if res.Tools[0].ExecutionJobID == "" || res.Tools[1].ExecutionJobID == "" || res.Tools[0].ExecutionJobID == res.Tools[1].ExecutionJobID {
		t.Fatalf("expected distinct execution job IDs per tool, got %+v", res.Tools)
	}

	var zapFindings, nucFindings int
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid AND tool_source = 'zap'`, zapBundle.ProjectID).Scan(&zapFindings)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid AND tool_source = 'nuclei'`, zapBundle.ProjectID).Scan(&nucFindings)
	if zapFindings < 1 || nucFindings < 1 {
		t.Fatalf("expected real findings persisted atomically for both tools, got zap=%d nuclei=%d", zapFindings, nucFindings)
	}
	t.Logf("MULTITOOL_DOCKER_E2E_OK overall=%s zap_job=%s zap_findings=%d nuclei_job=%s nuclei_findings=%d",
		res.OverallStatus, res.Tools[0].ExecutionJobID, zapFindings, res.Tools[1].ExecutionJobID, nucFindings)
}
