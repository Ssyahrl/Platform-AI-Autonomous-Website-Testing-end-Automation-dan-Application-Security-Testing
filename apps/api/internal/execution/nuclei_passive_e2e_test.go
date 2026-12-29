package execution_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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

const e2eSecurityNucleiImage = "sentriq/security-nuclei:0.1.0@sha256:3b0f814ddf2fbc25db74866f9d2815e1867a39852f16228f0b2839cd0818a055"

func TestNucleiPassiveCommandBuilderAndNormalizationUnit(t *testing.T) {
	t.Parallel()

	cmd, err := execution.BuildWorkerCommand(execution.JobSpec{
		WorkerType: execution.WorkerNuclei,
		Module:     execution.ModuleSecurity,
		Scope:      execution.JobSpecScope{AllowActiveScan: false},
		Parameters: map[string]any{"scan_mode": plan.ScanModePassive},
	})
	if err != nil || len(cmd) != 3 || cmd[0] != "/opt/sentriq/nuclei-worker" {
		t.Fatalf("unexpected Nuclei passive command: cmd=%v err=%v", cmd, err)
	}

	// Active scan / allow_active_scan / wrong module MUST fail closed.
	for _, tc := range []execution.JobSpec{
		{WorkerType: execution.WorkerNuclei, Module: execution.ModuleSecurity, Parameters: map[string]any{"scan_mode": plan.ScanModeActive}},
		{WorkerType: execution.WorkerNuclei, Module: execution.ModuleSecurity, Scope: execution.JobSpecScope{AllowActiveScan: true}, Parameters: map[string]any{"scan_mode": plan.ScanModePassive}},
		{WorkerType: execution.WorkerNuclei, Module: execution.ModuleExploration, Parameters: map[string]any{"scan_mode": plan.ScanModePassive}},
	} {
		if _, err := execution.BuildWorkerCommand(tc); err == nil {
			t.Fatalf("expected BuildWorkerCommand fail-closed error for %+v", tc)
		}
	}

	// Normalization redacts secrets, maps CWE/CVE/OWASP, and NEVER auto-confirms.
	item := execution.NucleiFindingItem{
		Tool:        "nuclei",
		TemplateID:  "sentriq-missing-csp",
		Name:        "Missing Content-Security-Policy Header",
		Severity:    "low",
		MatchedAt:   "http://dummy-shop.lab:3000/?token=leakparam123",
		Method:      "GET",
		MatcherName: "missing-csp",
		Description: "Authorization: Bearer supersecret_jwt_value",
		Remediation: "Configure CSP header.",
		Extracted:   []string{"Cookie: sid=rawcookie555"},
	}
	item.Classification.CWEID = "CWE-693"
	item.Classification.CVEID = "CVE-2026-0001"
	f, err := execution.ConvertNucleiItemToAssessmentFinding(
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		item,
		[]string{"ev-nuc-1"},
	)
	if err != nil {
		t.Fatalf("ConvertNucleiItemToAssessmentFinding: %v", err)
	}
	if f.VerificationStatus == secassessment.VerificationConfirmed || f.Confidence == "Confirmed" {
		t.Fatalf("Nuclei finding MUST NOT be auto-CONFIRMED: status=%s conf=%s", f.VerificationStatus, f.Confidence)
	}
	if strings.Contains(f.Description, "supersecret_jwt_value") || strings.Contains(f.EvidenceSnippet, "rawcookie555") || strings.Contains(f.AffectedAsset, "leakparam123") {
		t.Fatalf("secret leaked in normalized Nuclei finding: %+v", f)
	}
}

func newNucleiDockerManager(t *testing.T, rt runtime.ExecIsolationRuntime, h *execHarness) *execution.Manager {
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
	workDir, err := os.MkdirTemp("", "sqe-nuc-*")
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
		LightConcurrency:      2,
		StopTimeout:           5 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerNuclei: e2eSecurityNucleiImage,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func seedPassiveNucleiJob(t *testing.T, ctx context.Context, h *execHarness, suffix, labIP string, params map[string]any) (seededPlanBundle, execution.Job) {
	t.Helper()
	bundle := seedApprovedExplorationPlan(t, ctx, h, suffix)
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
		        max_requests_per_sec = 5
		  WHERE target_id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}
	tools := []string{"nuclei"}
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
		t.Fatalf("commit rebuilt Nuclei plan: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "E7-T03 Nuclei passive E2E approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	return bundle, job
}

func TestNucleiPassiveWorkerDockerE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, store, _ := setupIngestionService(t, h)

	const labIP = "172.29.0.71"
	_ = startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	// 1. Real passive Nuclei scan against dummy-web-app with E6-style seed URL import.
	seedURLs := execution.BuildZAPSeedURLsFromInventory([]exploration.DiscoveredPage{
		{CanonicalURL: "http://dummy-shop.lab:3000/", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/login", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://evil.example.com/blocked", ScopeStatus: "OUT_OF_SCOPE"},
	}, 20)

	bundle, job := seedPassiveNucleiJob(t, ctx, h, "e7t03-nuc-ok", labIP, map[string]any{
		"timeout_seconds": float64(120),
		"scan_mode":       plan.ScanModePassive,
		"seed_urls":       seedURLs,
		"concurrency":     float64(2),
	})

	mgr := newNucleiDockerManager(t, rt, h)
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
		var evPath, sha, evBody string
		_ = h.db.QueryRowContext(ctx, `SELECT COALESCE(storage_path, ''), COALESCE(sha256_digest, '') FROM evidence WHERE project_id = $1::uuid ORDER BY created_at DESC LIMIT 1`, bundle.ProjectID).Scan(&evPath, &sha)
		if evPath != "" {
			if rc, _, oErr := store.OpenVerified(ctx, evPath, sha); oErr == nil {
				buf := make([]byte, 2048)
				n, _ := rc.Read(buf)
				_ = rc.Close()
				evBody = string(buf[:n])
			}
		}
		t.Fatalf("expected StatusCompleted for Nuclei passive E2E, got %s (%s) body=%q", doneJob.Status, errMsg, evBody)
	}
	if !doneJob.TargetContacted {
		t.Fatal("expected target_contacted = true (proxy-mediated Nuclei traffic)")
	}

	var execResultID string
	var evCount, findingCount, badConfirmed, badHost int
	if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM execution_results WHERE execution_job_id = $1::uuid`, job.ID).Scan(&execResultID); err != nil {
		t.Fatalf("query execution_results: %v", err)
	}
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE execution_result_id = $1::uuid AND evidence_type = 'nuclei_jsonl'`, execResultID).Scan(&evCount)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND tool_source = 'nuclei'`, bundle.ProjectID, execResultID).Scan(&findingCount)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE execution_result_id = $1::uuid AND confidence = 'Confirmed'`, execResultID).Scan(&badConfirmed)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE execution_result_id = $1::uuid AND affected_url NOT LIKE 'http://dummy-shop.lab:3000%'`, execResultID).Scan(&badHost)

	if evCount < 1 {
		t.Fatalf("expected nuclei_jsonl evidence stored, got %d", evCount)
	}
	if findingCount < 1 {
		t.Fatalf("expected at least 1 real Nuclei passive finding from dummy-web-app, got %d", findingCount)
	}
	if badConfirmed > 0 || badHost > 0 {
		t.Fatalf("invariant violation: confirmed=%d out_of_scope=%d", badConfirmed, badHost)
	}

	// 2. Duplicate re-ingestion MUST be strictly idempotent (0 inserted, >=1 duplicate).
	dupPayload := []byte(`{"items":[{"tool":"nuclei","template_id":"sentriq-dup-test","name":"Dup Test","severity":"info","matched_at":"http://dummy-shop.lab:3000/","method":"GET"},{"tool":"nuclei","template_id":"sentriq-dup-test","name":"Dup Test","severity":"info","matched_at":"http://dummy-shop.lab:3000/","method":"GET"}]}`)
	s1, err := execution.PersistNucleiFindingsFromResult(ctx, h.db, h.auditSvc, doneJob, execResultID, dupPayload)
	if err != nil || s1.Inserted != 1 || s1.Duplicates != 1 {
		t.Fatalf("first dedup persist unexpected: sum=%+v err=%v", s1, err)
	}
	s2, err := execution.PersistNucleiFindingsFromResult(ctx, h.db, h.auditSvc, doneJob, execResultID, dupPayload)
	if err != nil || s2.Inserted != 0 || s2.Duplicates != 2 {
		t.Fatalf("second idempotent persist unexpected: sum=%+v err=%v", s2, err)
	}

	// 3. Prohibited / unallowlisted template_ids MUST fail closed before scanning.
	_, badJob := seedPassiveNucleiJob(t, ctx, h, "e7t03-nuc-badtmpl", labIP, map[string]any{
		"timeout_seconds": float64(60),
		"scan_mode":       plan.ScanModePassive,
		"template_ids":    []string{"arbitrary-remote-exploit"},
	})
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce (bad template) = (%d, %v)", n, err)
	}
	badDone := waitForJobStatus(t, h.execSvc, badJob.ID, execution.StatusFailed, execution.StatusCompleted)
	mgr.Wait()
	if badDone.Status != execution.StatusFailed {
		t.Fatalf("expected unallowlisted template job Failed, got %s", badDone.Status)
	}

	t.Logf("NUCLEI_PASSIVE_E2E_OK findings=%d evidence_jsonl=%d target_contacted=%v dedup_verified=true bad_template_rejected=true", findingCount, evCount, doneJob.TargetContacted)
}
