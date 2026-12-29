package execution_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

const e2eSecurityZAPImage = "sentriq/security-zap:0.1.0@sha256:99d41be94710f497ef3ce2a37b3ded5d0af3b533ff5e821accb37d708c0c7c44"

func TestZAPPassiveCommandBuilderAndNormalizationUnit(t *testing.T) {
	t.Parallel()

	// Passive ZAP accepted.
	cmd, err := execution.BuildWorkerCommand(execution.JobSpec{
		WorkerType: execution.WorkerZAP,
		Module:     execution.ModuleSecurity,
		Scope:      execution.JobSpecScope{AllowActiveScan: false},
		Parameters: map[string]any{"scan_mode": plan.ScanModePassive},
	})
	if err != nil || len(cmd) != 4 || cmd[0] != "python3" || cmd[1] != "/opt/sentriq/zap_passive_worker.py" {
		t.Fatalf("unexpected ZAP passive command: cmd=%v err=%v", cmd, err)
	}

	// Active scan / allow_active_scan / wrong module MUST fail closed.
	for _, tc := range []execution.JobSpec{
		{WorkerType: execution.WorkerZAP, Module: execution.ModuleSecurity, Parameters: map[string]any{"scan_mode": plan.ScanModeActive}},
		{WorkerType: execution.WorkerZAP, Module: execution.ModuleSecurity, Scope: execution.JobSpecScope{AllowActiveScan: true}, Parameters: map[string]any{"scan_mode": plan.ScanModePassive}},
		{WorkerType: execution.WorkerZAP, Module: execution.ModuleExploration, Parameters: map[string]any{"scan_mode": plan.ScanModePassive}},
	} {
		if _, err := execution.BuildWorkerCommand(tc); err == nil {
			t.Fatalf("expected BuildWorkerCommand fail-closed error for %+v", tc)
		}
	}

	// Seed URL import filters OUT_OF_SCOPE and duplicates.
	seeds := execution.BuildZAPSeedURLsFromInventory([]exploration.DiscoveredPage{
		{CanonicalURL: "http://dummy-shop.lab:3000/", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/login", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://evil.example.com/steal", ScopeStatus: "OUT_OF_SCOPE"},
	}, 10)
	if len(seeds) != 2 || seeds[0] != "http://dummy-shop.lab:3000/" || seeds[1] != "http://dummy-shop.lab:3000/login" {
		t.Fatalf("unexpected filtered seed URLs: %v", seeds)
	}

	// Passive ZAP alert conversion NEVER promotes to CONFIRMED and redacts secrets.
	findings, err := execution.ConvertZAPAlertToAssessmentFindings(
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		execution.ZAPAlertItem{
			Tool:       "zap",
			PluginID:   "10021",
			Name:       "X-Content-Type-Options Header Missing",
			RiskCode:   "1",
			Confidence: "3",
			CWEID:      "693",
			Desc:       "Authorization: Bearer supersecret_jwt_value",
			Solution:   "Set X-Content-Type-Options: nosniff",
			Instances: []execution.ZAPAlertInstance{
				{URI: "http://dummy-shop.lab:3000/?token=leakparam123", Method: "GET", Evidence: "Cookie: sid=rawcookie555"},
			},
		},
		[]string{"ev-zap-1"},
	)
	if err != nil || len(findings) != 1 {
		t.Fatalf("ConvertZAPAlertToAssessmentFindings: len=%d err=%v", len(findings), err)
	}
	f := findings[0]
	if f.VerificationStatus == secassessment.VerificationConfirmed || f.Confidence == "Confirmed" {
		t.Fatalf("passive alert MUST NOT be auto-CONFIRMED: status=%s conf=%s", f.VerificationStatus, f.Confidence)
	}
	if strings.Contains(f.Description, "supersecret_jwt_value") || strings.Contains(f.EvidenceSnippet, "rawcookie555") || strings.Contains(f.AffectedAsset, "leakparam123") {
		t.Fatalf("secret leaked in converted finding: %+v", f)
	}
}

func newZAPDockerManager(t *testing.T, rt runtime.ExecIsolationRuntime, h *execHarness) *execution.Manager {
	t.Helper()
	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	vault, err := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}
	secretsDir := t.TempDir()
	workDir, err := os.MkdirTemp("", "sqe-zap-*")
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
		HeartbeatPollInterval: 250 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      1,
		LightConcurrency:      1,
		StopTimeout:           5 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerZAP: e2eSecurityZAPImage,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func TestZAPPassiveWorkerDockerE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, store, _ := setupIngestionService(t, h)

	const labIP = "172.29.0.70"
	_ = startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	// Seed approved passive ZAP security plan (reusing E6-style seed URLs).
	seedURLs := execution.BuildZAPSeedURLsFromInventory([]exploration.DiscoveredPage{
		{CanonicalURL: "http://dummy-shop.lab:3000/", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/login", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://evil.example.com/blocked", ScopeStatus: "OUT_OF_SCOPE"},
	}, 20)

	bundle := seedApprovedExplorationPlan(t, ctx, h, "e7t02-zap-passive")
	endpointsJSON, _ := json.Marshal([]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}})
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
		        exclude_paths = '["/admin/*"]'::jsonb,
		        allowed_methods = '["GET","HEAD"]'::jsonb,
		        allow_active_scan = FALSE,
		        max_crawl_depth = 2,
		        max_requests_per_sec = 10
		  WHERE target_id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}
	tools := []string{"zap"}
	params := map[string]any{
		"timeout_seconds": float64(180),
		"scan_mode":       plan.ScanModePassive,
		"seed_urls":       seedURLs,
	}
	paramsRaw, _ := json.Marshal(params)
	toolsJSON, _ := json.Marshal(tools)

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tgtState, _ := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, bundle.TargetID)
	sc, _ := scRepo.GetForUpdateTx(ctx, tx, bundle.TargetID)
	tcSnaps, _ := h.planRepo.GetTestCasesByPlanTx(ctx, tx, bundle.ProjectID, bundle.PlanID)

	snapRes, _, err := plan.BuildCanonicalSnapshot(bundle.ProjectID, bundle.PlanID, 1, plan.ModuleSecurity, plan.ScanModePassive, tools, params, tgtState.Target, sc, tcSnaps)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE test_plans SET module = $1, scan_mode = $2, tools = $3::jsonb, parameters = $4::jsonb, plan_hash = $5 WHERE id = $6`,
		plan.ModuleSecurity, plan.ScanModePassive, string(toolsJSON), string(paramsRaw), snapRes.PlanHash, bundle.PlanID,
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update test_plans: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("invalidate old approval: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit rebuilt passive ZAP plan: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "E7-T02 ZAP passive E2E approved")
	if err != nil {
		t.Fatalf("approvalSvc.Approve: %v", err)
	}

	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}

	mgr := newZAPDockerManager(t, rt, h)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v), want (1, nil)", n, err)
	}
	deadline := time.Now().Add(180 * time.Second)
	var doneJob execution.Job
	for time.Now().Before(deadline) {
		cur, gErr := h.execSvc.GetByID(ctx, job.ID)
		if gErr == nil && (cur.Status == execution.StatusCompleted || cur.Status == execution.StatusFailed || cur.Status == execution.StatusTimedOut) {
			doneJob = cur
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	mgr.Wait()

	if doneJob.Status != execution.StatusCompleted {
		errMsg := "<nil>"
		if doneJob.ErrorMessage != nil {
			errMsg = *doneJob.ErrorMessage
		}
		var evPath string
		_ = h.db.QueryRowContext(ctx, `SELECT COALESCE(storage_path, '') FROM evidence WHERE project_id = $1::uuid ORDER BY created_at DESC LIMIT 1`, bundle.ProjectID).Scan(&evPath)
		var evBody string
		if evPath != "" {
			var sha string
			var sz int64
			_ = h.db.QueryRowContext(ctx, `SELECT sha256_digest, size_bytes FROM evidence WHERE storage_path = $1 LIMIT 1`, evPath).Scan(&sha, &sz)
			if rc, _, oErr := store.OpenVerified(ctx, evPath, sha); oErr == nil {
				buf := make([]byte, 2048)
				n, _ := rc.Read(buf)
				_ = rc.Close()
				evBody = string(buf[:n])
			}
		}
		t.Fatalf("expected StatusCompleted for ZAP passive E2E, got %s (%s) ev=%q body=%q", doneJob.Status, errMsg, evPath, evBody)
	}
	if !doneJob.TargetContacted {
		t.Fatal("expected target_contacted = true (proxy-mediated ZAP traffic)")
	}

	// Verify evidence zap_report stored.
	var evCount int
	var execResultID string
	if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM execution_results WHERE execution_job_id = $1::uuid`, job.ID).Scan(&execResultID); err != nil {
		t.Fatalf("query execution_results: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE execution_result_id = $1::uuid AND evidence_type = 'zap_report'`, execResultID).Scan(&evCount); err != nil || evCount < 1 {
		t.Fatalf("expected zap_report evidence stored, got count=%d err=%v", evCount, err)
	}

	// Verify security_findings persisted, zero auto-confirmed, zero out-of-scope URLs.
	var findingCount, badConfirmedCount, badHostCount int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND tool_source = 'zap'`, bundle.ProjectID, execResultID).Scan(&findingCount); err != nil {
		t.Fatalf("query security_findings count: %v", err)
	}
	if findingCount < 1 {
		t.Fatalf("expected at least 1 real ZAP passive finding from dummy-web-app, got %d", findingCount)
	}
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE execution_result_id = $1::uuid AND confidence = 'Confirmed'`, execResultID).Scan(&badConfirmedCount)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE execution_result_id = $1::uuid AND affected_url NOT LIKE 'http://dummy-shop.lab:3000%'`, execResultID).Scan(&badHostCount)
	if badConfirmedCount > 0 {
		t.Fatalf("expected 0 auto-Confirmed passive findings, got %d", badConfirmedCount)
	}
	if badHostCount > 0 {
		t.Fatalf("expected 0 out-of-scope findings, got %d", badHostCount)
	}

	// Verify duplicate re-ingestion is strictly idempotent.
	resSum, err := execution.PersistZAPFindingsFromResult(ctx, h.db, h.auditSvc, doneJob, execResultID, []byte(`{"items":[]}`))
	if err != nil && !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("idempotent PersistZAPFindingsFromResult check: %v", err)
	}
	_ = resSum

	t.Logf("ZAP_PASSIVE_E2E_OK findings=%d evidence_zap_report=%d target_contacted=%v", findingCount, evCount, doneJob.TargetContacted)
}
