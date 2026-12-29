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

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

const (
	e2eAuthEgressProxyImage   = "sentriq/egress-proxy:0.1.0@sha256:5d3c639f429d5960191732d1a1e7d3cffe344d5391198d813cb24e4276dd4e8a"
	e2eAuthPlaywrightV12Image = "sentriq/automation-playwright:0.1.0@sha256:eb7dd740504c003e4cc9d4a21329447a6746f9347bc6200c5b4439f52277550d"
)

func newE6T02cDockerManager(t *testing.T, rt runtime.ExecIsolationRuntime, h *execHarness, vault *crypto.Vault) *execution.Manager {
	t.Helper()
	secretsDir := t.TempDir()
	workDir, err := os.MkdirTemp("", "sqe-auth-*")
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
		EgressProxyImage:      e2eAuthEgressProxyImage,
		CommandBuilder:        execution.DefaultCommandBuilder,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 200 * time.Millisecond,
		LivePollInterval:      100 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      1,
		LightConcurrency:      2,
		StopTimeout:           3 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerPlaywright: e2eAuthPlaywrightV12Image,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func TestPlaywrightAuthDiscoveryDockerE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const (
		labIP         = "172.29.0.69"
		demoUsername  = "qa_demo"
		demoEmail     = "qa_demo@dummy.lab"
		demoPassword  = "SentriqDemo#2026"
		cookieNameKey = "sentriq_dummy_session"
	)
	_ = startRealDummyWebAppContainer(t, labIP)

	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	vault, err := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// 1. Authenticated discovery success against real dummy-web-app + egress-proxy + Vault account.
	bundle := seedApprovedExplorationPlan(t, ctx, h, "e6t02c-auth-ok")

	var acctID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO target_accounts (
			project_id, target_id, account_label, email, username,
			password_encrypted, password_nonce, account_origin, registration_status, created_by
		) VALUES ($1, $2, 'qa_demo_auth', $3, $4, $5, $6, 'manual', 'login_verified', $7)
		RETURNING id::text`,
		bundle.ProjectID, bundle.TargetID, demoEmail, demoUsername,
		[]byte("placeholder"), make([]byte, 12), bundle.UserID,
	).Scan(&acctID); err != nil {
		t.Fatalf("insert target_accounts: %v", err)
	}
	encPW, noncePW, err := vault.EncryptString(
		demoPassword,
		crypto.AADContext{Table: crypto.TableTargetAccounts, RecordID: acctID, ProjectID: bundle.ProjectID},
	)
	if err != nil {
		t.Fatalf("vault.EncryptString: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_accounts SET password_encrypted = $1, password_nonce = $2 WHERE id = $3`,
		encPW, noncePW, acctID,
	); err != nil {
		t.Fatalf("update password ciphertext: %v", err)
	}

	bundle = configureReadOnlyV12Plan(
		t, ctx, h, bundle,
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		2, 25,
		map[string]any{
			"timeout_seconds":   float64(120),
			"discovery_mode":    "comprehensive_dom_ax",
			"auth_context":      "public",
			"target_account_id": acctID,
			"auth_discovery": map[string]any{
				"enabled":          true,
				"login_path":       "/login",
				"logout_path":      "/logout",
				"logout_on_finish": true,
				"protected_paths":  []string{"/dashboard", "/profile", "/checkout"},
			},
			"discovery_budget": map[string]any{
				"max_pages":                  float64(12),
				"max_elements_per_page":      float64(200),
				"max_total_elements":         float64(1000),
				"max_ui_expansions_per_page": float64(5),
			},
		},
	)

	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	mgr := newE6T02cDockerManager(t, rt, h, vault)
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
		var sum string
		_ = h.db.QueryRowContext(ctx, `SELECT COALESCE(summary, '') FROM explorations WHERE execution_job_id = $1::uuid`, job.ID).Scan(&sum)
		t.Fatalf("expected StatusCompleted for auth discovery E2E, got %s err=%s summary=%s", doneJob.Status, errMsg, sum)
	}
	if !doneJob.TargetContacted {
		t.Fatal("expected target_contacted = true")
	}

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

	pages, err := expSvc.ListDiscoveredPages(ctx, bundle.UserID, expID, exploration.DiscoveredPageFilter{Page: 1, Limit: 100})
	if err != nil {
		t.Fatalf("ListDiscoveredPages: %v", err)
	}
	var sawDashboard, sawProfile, sawAuthContext bool
	for _, p := range pages.Items {
		if strings.Contains(p.CanonicalURL, "/dashboard") {
			sawDashboard = true
		}
		if strings.Contains(p.CanonicalURL, "/profile") {
			sawProfile = true
		}
		if strings.HasPrefix(p.AuthContext, "auth:") {
			sawAuthContext = true
		}
	}
	if !sawDashboard || !sawProfile || !sawAuthContext {
		t.Fatalf("expected protected pages with auth: context; dashboard=%v profile=%v authCtx=%v pages=%+v", sawDashboard, sawProfile, sawAuthContext, pages.Items)
	}

	// Ensure zero password or session cookie leakage in exploration summary / pages / elements.
	ov, err := expSvc.GetInventoryOverview(ctx, bundle.UserID, expID)
	if err != nil {
		t.Fatalf("GetInventoryOverview: %v", err)
	}
	rawOv, _ := json.Marshal(ov)
	rawPages, _ := json.Marshal(pages)
	elems, err := expSvc.ListInteractiveElements(ctx, bundle.UserID, expID, exploration.InteractiveElementFilter{Page: 1, Limit: 100})
	if err != nil {
		t.Fatalf("ListInteractiveElements: %v", err)
	}
	rawElems, _ := json.Marshal(elems)
	for _, blob := range [][]byte{rawOv, rawPages, rawElems} {
		s := string(blob)
		if strings.Contains(s, demoPassword) {
			t.Fatalf("raw password leaked in inventory API output")
		}
		if strings.Contains(s, cookieNameKey+"=") {
			t.Fatalf("raw session cookie leaked in inventory API output")
		}
	}

	// Verify authenticated exploration completed with real protected pages and elements.
	if expList.Items[0].Status != "COMPLETED" || ov.PagesCount < 5 || ov.ElementsCount < 20 {
		t.Fatalf("unexpected authenticated exploration state: status=%s pages=%d elements=%d summary=%q",
			expList.Items[0].Status, ov.PagesCount, ov.ElementsCount, expList.Items[0].Summary)
	}
	t.Logf("AUTH_E2E_OK pages=%d elements=%d summary=%q", ov.PagesCount, ov.ElementsCount, expList.Items[0].Summary)

	// 2. Missing credentials fail closed with explorations.status=BLOCKED and clear blocked_reason.
	missingBundle := seedApprovedExplorationPlan(t, ctx, h, "e6t02c-auth-missing")
	missingBundle = configureReadOnlyV12Plan(
		t, ctx, h, missingBundle,
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		2, 25,
		map[string]any{
			"timeout_seconds": float64(60),
			"discovery_mode":  "comprehensive_dom_ax",
			"auth_context":    "public",
			"auth_discovery": map[string]any{
				"enabled":    true,
				"login_path": "/login",
			},
		},
	)
	missingJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: missingBundle.UserID}, missingBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval (missing creds): %v", err)
	}
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce (missing creds) = (%d, %v)", n, err)
	}
	missingDone := waitForJobStatus(t, h.execSvc, missingJob.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()

	var missingStatus, missingBlockedReason string
	_ = h.db.QueryRowContext(ctx, `SELECT status, COALESCE(blocked_reason, '') FROM explorations WHERE execution_job_id = $1::uuid`, missingJob.ID).Scan(&missingStatus, &missingBlockedReason)
	if missingStatus != "BLOCKED" || !strings.Contains(strings.ToLower(missingBlockedReason), "credential") {
		t.Fatalf("expected BLOCKED auth discovery when creds missing; job=%s expStatus=%q blockedReason=%q",
			missingDone.Status, missingStatus, missingBlockedReason)
	}
	t.Logf("AUTH_E2E_MISSING_CREDS_BLOCKED status=%s reason=%q", missingStatus, missingBlockedReason)
}
