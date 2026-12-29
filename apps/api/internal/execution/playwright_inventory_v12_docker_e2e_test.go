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
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

const e2eAutomationPlaywrightV12Image = "sentriq/automation-playwright:0.1.0@sha256:eb7dd740504c003e4cc9d4a21329447a6746f9347bc6200c5b4439f52277550d"

func newV12DockerManager(t *testing.T, rt runtime.ExecIsolationRuntime, h *execHarness) *execution.Manager {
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
	workDir, err := os.MkdirTemp("", "sqe-v12-*")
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
			execution.WorkerPlaywright: e2eAutomationPlaywrightV12Image,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func TestPlaywrightInventoryV12DockerE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const labIP = "172.29.0.68"
	_ = startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	// Create a second QA user for cross-tenant verification.
	var otherUserID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO users (email, full_name, password_hash, role, is_active)
		VALUES ('other-v12@sentriq.local', 'Other QA', 'not-a-real-hash', 'qa_engineer', TRUE)
		RETURNING id::text`).Scan(&otherUserID); err != nil {
		t.Fatalf("seed other user: %v", err)
	}

	// 1. Seed & approve a contract 1.2 comprehensive_dom_ax read-only exploration plan.
	bundle := seedApprovedExplorationPlan(t, ctx, h, "b4-v12-docker")
	bundle = configureReadOnlyV12Plan(
		t, ctx, h, bundle,
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		2, 25,
		map[string]any{
			"timeout_seconds": float64(120),
			"discovery_mode":  "comprehensive_dom_ax",
			"auth_context":    "public",
			"discovery_budget": map[string]any{
				"max_pages":                  float64(10),
				"max_elements_per_page":      float64(200),
				"max_total_elements":         float64(1000),
				"max_ui_expansions_per_page": float64(5),
			},
		},
	)

	// 2. Governance enqueue.
	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}

	// 3. Real Docker orchestrator executes rebuilt worker image (contract 1.2).
	mgr := newV12DockerManager(t, rt, h)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v), want (1, nil)", n, err)
	}
	doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()

	if doneJob.Status != execution.StatusCompleted {
		errMsg := "<nil>"
		if doneJob.ErrorMessage != nil {
			errMsg = *doneJob.ErrorMessage
		}
		t.Fatalf("expected StatusCompleted for contract 1.2 Docker E2E, got %s (%s)", doneJob.Status, errMsg)
	}
	if !doneJob.TargetContacted {
		var expSummary string
		_ = h.db.QueryRowContext(ctx, `SELECT summary FROM explorations WHERE execution_job_id = $1::uuid`, job.ID).Scan(&expSummary)
		t.Logf("DEBUG target_contacted=false summary=%q job=%+v", expSummary, doneJob)
		t.Fatal("expected target_contacted = true after proxy-mediated discovery")
	}

	// 4. Verify PostgreSQL state: exploration, receipt, reservation, evidence, pages, elements.
	expRepo, err := exploration.NewRepository(h.db)
	if err != nil {
		t.Fatalf("exploration.NewRepository: %v", err)
	}
	expSvc, err := exploration.NewService(expRepo)
	if err != nil {
		t.Fatalf("exploration.NewService: %v", err)
	}
	expList, err := expRepo.ListByProject(ctx, bundle.ProjectID, exploration.ListFilter{ExecutionJobID: &job.ID})
	if err != nil || len(expList.Items) != 1 {
		t.Fatalf("expected 1 exploration, got len=%d err=%v", len(expList.Items), err)
	}
	expID := expList.Items[0].ID

	var resStatus string
	if err := h.db.QueryRowContext(ctx, `SELECT status FROM pending_blob_reservations WHERE execution_job_id = $1::uuid`, job.ID).Scan(&resStatus); err != nil {
		t.Fatalf("query pending_blob_reservations: %v", err)
	}
	if resStatus != "COMMITTED" {
		t.Fatalf("expected reservation COMMITTED, got %s", resStatus)
	}

	// 5. Verify all 5 inventory read endpoints via service + cross-tenant forbidden + zero storage_path leakage.
	ov, err := expSvc.GetInventoryOverview(ctx, bundle.UserID, expID)
	if err != nil {
		t.Fatalf("GetInventoryOverview: %v", err)
	}
	if ov.PagesCount < 3 || ov.ElementsCount < 10 || ov.Receipt == nil {
		t.Fatalf("expected real dummy-web-app pages/elements/receipt, got %+v", ov)
	}
	pages, err := expSvc.ListDiscoveredPages(ctx, bundle.UserID, expID, exploration.DiscoveredPageFilter{Page: 1, Limit: 50})
	if err != nil || len(pages.Items) < 3 {
		t.Fatalf("ListDiscoveredPages: len=%d err=%v", len(pages.Items), err)
	}
	elems, err := expSvc.ListInteractiveElements(ctx, bundle.UserID, expID, exploration.InteractiveElementFilter{Page: 1, Limit: 100})
	if err != nil || len(elems.Items) < 10 {
		t.Fatalf("ListInteractiveElements: len=%d err=%v", len(elems.Items), err)
	}
	links, err := expSvc.ListElementLinks(ctx, bundle.UserID, expID, exploration.ElementLinkFilter{Page: 1, Limit: 20})
	if err != nil {
		t.Fatalf("ListElementLinks: %v", err)
	}
	_ = links
	rcpt, err := expSvc.GetInventoryReceipt(ctx, bundle.UserID, expID)
	if err != nil {
		t.Fatalf("GetInventoryReceipt: %v", err)
	}
	if rcpt.InventoryGeneration < 1 || rcpt.SizeBytes <= 0 || rcpt.FileName != "elements.v1_2.jsonl" {
		t.Fatalf("unexpected receipt: %+v", rcpt)
	}
	// Ensure zero internal storage paths in serialized JSON.
	rawOv, _ := json.Marshal(ov)
	rawRcpt, _ := json.Marshal(rcpt)
	for _, b := range [][]byte{rawOv, rawRcpt} {
		s := string(b)
		if strings.Contains(s, "storage_path") || strings.Contains(s, "blobs/") {
			t.Fatalf("internal storage path leaked in response: %s", s)
		}
	}
	// Cross-tenant access must return ErrForbidden.
	if _, err := expSvc.GetInventoryOverview(ctx, otherUserID, expID); !errors.Is(err, exploration.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for cross-tenant overview, got %v", err)
	}
	if _, err := expSvc.GetInventoryReceipt(ctx, otherUserID, expID); !errors.Is(err, exploration.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for cross-tenant receipt, got %v", err)
	}

	// 6. Real Docker PARTIAL discovery run (max_pages=1, max_elements_per_page=3).
	pBundle := seedApprovedExplorationPlan(t, ctx, h, "b4-v12-partial")
	pBundle = configureReadOnlyV12Plan(
		t, ctx, h, pBundle,
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		2, 25,
		map[string]any{
			"timeout_seconds": float64(120),
			"discovery_mode":  "comprehensive_dom_ax",
			"auth_context":    "public",
			"discovery_budget": map[string]any{
				"max_pages":             float64(1),
				"max_elements_per_page": float64(3),
				"max_total_elements":    float64(10),
			},
		},
	)
	pJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: pBundle.UserID}, pBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("Enqueue partial: %v", err)
	}
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce partial = (%d, %v)", n, err)
	}
	pDone := waitForJobStatus(t, h.execSvc, pJob.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()
	if pDone.Status != execution.StatusCompleted {
		t.Fatalf("expected partial job Completed, got %s (%v)", pDone.Status, pDone.ErrorMessage)
	}
	pExpList, _ := expRepo.ListByProject(ctx, pBundle.ProjectID, exploration.ListFilter{ExecutionJobID: &pJob.ID})
	pOv, err := expSvc.GetInventoryOverview(ctx, pBundle.UserID, pExpList.Items[0].ID)
	if err != nil || !pOv.IsPartial || pOv.PartialReasonCode == nil || pOv.Receipt == nil {
		t.Fatalf("expected partial=true with reason code and receipt, got (%+v, %v)", pOv, err)
	}

	t.Logf("DOCKER_E2E_V12_OK full_pages=%d full_elements=%d full_digest=%s partial_reason=%s",
		ov.PagesCount, ov.ElementsCount, rcpt.ServerStoredRedactedDigest, *pOv.PartialReasonCode)
}

func configureReadOnlyV12Plan(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	bundle seededPlanBundle,
	targetURL string,
	labEndpoints []map[string]any,
	allowedHosts []string,
	crawlDepth, maxRPS int,
	planParams map[string]any,
) seededPlanBundle {
	t.Helper()
	endpointsJSON, _ := json.Marshal(labEndpoints)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE project_targets SET web_url = $1, is_private_lab = TRUE, private_lab_endpoints = $2::jsonb WHERE id = $3`,
		targetURL, string(endpointsJSON), bundle.TargetID); err != nil {
		t.Fatalf("update project_targets: %v", err)
	}
	hostsJSON, _ := json.Marshal(allowedHosts)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_scopes SET allowed_hosts = $1::jsonb, include_paths = '["/*"]'::jsonb, exclude_paths = '["/logout"]'::jsonb, allowed_methods = '["GET","HEAD"]'::jsonb, allow_active_scan = FALSE, max_requests_per_sec = $2, max_crawl_depth = $3 WHERE target_id = $4`,
		string(hostsJSON), maxRPS, max(1, crawlDepth), bundle.TargetID); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		t.Fatalf("invalidate approval: %v", err)
	}
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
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
		[]string{"playwright"}, planParams, tgtState.Target, sc, nil,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	paramsJSON, _ := json.Marshal(planParams)
	if _, err := tx.ExecContext(ctx, `UPDATE test_plans SET parameters = $1::jsonb, plan_hash = $2 WHERE id = $3`, string(paramsJSON), snapRes.PlanHash, bundle.PlanID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update test_plans: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	approved, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "E6-T02b-B4 contract 1.2 Docker E2E approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	bundle.Approval = approved
	return bundle
}
