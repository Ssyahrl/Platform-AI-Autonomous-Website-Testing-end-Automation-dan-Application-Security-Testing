package execution_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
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

func newExplorationTestManager(
	t *testing.T,
	rt runtime.ExecIsolationRuntime,
	h *execHarness,
) (*execution.Manager, *crypto.Vault, string, string) {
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
	workDir, err := os.MkdirTemp("", "sqe-exp-*")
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
	return mgr, vault, secretsDir, workDir
}

func configureAndReapproveExplorationPlan(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	bundle seededPlanBundle,
	targetURL string,
	labEndpoints []map[string]any,
	allowedHosts []string,
	crawlDepth int,
	maxRPS int,
	planParams map[string]any,
) seededPlanBundle {
	t.Helper()

	endpointsJSON, _ := json.Marshal(labEndpoints)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE project_targets
		 SET web_url = $1, is_private_lab = TRUE, private_lab_endpoints = $2::jsonb
		 WHERE id = $3`,
		targetURL, string(endpointsJSON), bundle.TargetID,
	); err != nil {
		t.Fatalf("update project_targets: %v", err)
	}

	rps := 25
	if maxRPS > 0 {
		rps = maxRPS
	}
	hostsJSON, _ := json.Marshal(allowedHosts)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_scopes
		 SET allowed_hosts = $1::jsonb,
		     include_paths = '["/*"]'::jsonb,
		     exclude_paths = '["/logout"]'::jsonb,
		     allowed_methods = '["GET","POST"]'::jsonb,
		     max_requests_per_sec = $2,
		     max_crawl_depth = $3
		 WHERE target_id = $4`,
		string(hostsJSON), rps, max(1, crawlDepth), bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}

	paramsJSON, _ := json.Marshal(planParams)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`,
		bundle.Approval.ID,
	); err != nil {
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
	if _, err := tx.ExecContext(ctx,
		`UPDATE test_plans SET parameters = $1::jsonb, plan_hash = $2 WHERE id = $3`,
		string(paramsJSON), snapRes.PlanHash, bundle.PlanID,
	); err != nil {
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
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "E6-T02-B3 exploration approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	bundle.Approval = app
	return bundle
}

func startCrawlFixtureContainers(t *testing.T, labIP, evilIP string) (string, string) {
	t.Helper()

	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "crawl-fixture")
	src := `package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	mode := os.Getenv("FIXTURE_MODE")
	mux := http.NewServeMux()
	if mode == "evil" {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			fmt.Printf("EVIL_CONTACTED method=%s path=%s\n", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "evil")
		})
		log.Fatal(http.ListenAndServe("0.0.0.0:3000", mux))
		return
	}

	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s\n", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, ` + "`" + `<!DOCTYPE html><html><head><title>Crawl Lab Home</title></head><body>
			<h1>Crawl Lab Entry</h1>
			<nav>
				<a href="/login#top" data-testid="dup-login-1">Login Hash</a>
				<a href="/login?utm_source=nav" data-testid="dup-login-2">Login UTM</a>
				<a href="/login" data-testid="link-login">Login Clean</a>
				<a href="/level1" data-testid="link-level1">Level 1</a>
				<a href="/sensitive" data-testid="link-sensitive">Sensitive Controls</a>
				<a href="/redir-external" data-testid="link-redir">External Redirect</a>
				<a href="http://evil-cross-origin.lab:3000/trap" data-testid="link-evil">Cross Origin Evil</a>
			</nav>
			<button type="button" data-testid="btn-delete">Delete Workspace</button>
		</body></html>` + "`" + `)
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s query=%s\n", r.Method, r.URL.Path, r.URL.RawQuery)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, ` + "`" + `<!DOCTYPE html><html><head><title>Lab Login</title></head><body>
			<h1>Sign In</h1>
			<form method="POST" action="/login" data-testid="lab-login-form">
				<label for="u">Username</label>
				<input id="u" name="username" type="text" required minlength="3" maxlength="40" data-testid="lab-username">
				<label for="p">Password</label>
				<input id="p" name="password" type="password" required data-testid="lab-password">
				<button type="submit" data-testid="lab-submit">Sign In</button>
			</form>
		</body></html>` + "`" + `)
	})

	mux.HandleFunc("/sensitive", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s\n", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, ` + "`" + `<!DOCTYPE html><html><head><title>Controls Page</title></head><body>
			<h1>Extended Controls</h1>
			<div id="secret-banner">Loaded token: tok_secret_e2e_leak_guard</div>
			<form method="POST" action="/sensitive" data-testid="controls-form" novalidate>
				<label for="secret-pw">API Password</label>
				<input id="secret-pw" name="password" type="password" value="UltraSecretPass!99" required>
				<label for="role-sel">Role</label>
				<select id="role-sel" name="role" required><option value="viewer">Viewer</option><option value="admin">Admin</option></select>
				<label for="notes-box">Notes</label>
				<textarea id="notes-box" name="notes" maxlength="200"></textarea>
				<label><input type="checkbox" name="agree" required> Agree Terms</label>
				<label><input type="radio" name="tier" value="pro" checked> Pro</label>
				<button type="submit" data-testid="controls-submit">Save Controls</button>
			</form>
		</body></html>` + "`" + `)
	})

	mux.HandleFunc("/level1", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s\n", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, ` + "`" + `<!DOCTYPE html><html><head><title>Level 1</title></head><body>
			<h1>Depth 1</h1><a href="/level2">Go Depth 2</a>
		</body></html>` + "`" + `)
	})

	mux.HandleFunc("/level2", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s\n", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, ` + "`" + `<!DOCTYPE html><html><head><title>Level 2</title></head><body>
			<h1>Depth 2</h1><a href="/level3">Go Depth 3</a>
		</body></html>` + "`" + `)
	})

	mux.HandleFunc("/level3", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s\n", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, ` + "`" + `<!DOCTYPE html><html><head><title>Level 3</title></head><body><h1>Depth 3</h1></body></html>` + "`" + `)
	})

	mux.HandleFunc("/redir-external", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s\n", r.Method, r.URL.Path)
		http.Redirect(w, r, "http://evil-cross-origin.lab:3000/redirected", http.StatusFound)
	})

	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("ACCESS method=%s path=%s\n", r.Method, r.URL.Path)
		time.Sleep(4 * time.Second)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, ` + "`" + `<!DOCTYPE html><html><head><title>Slow Page</title></head><body><h1>Slow</h1></body></html>` + "`" + `)
	})

	log.Fatal(http.ListenAndServe("0.0.0.0:3000", mux))
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write crawl fixture source: %v", err)
	}
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, srcPath) //nolint:gosec // test build
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build crawl fixture: %v\n%s", err, string(out))
	}
	_ = os.Chmod(binPath, 0o755) //nolint:gosec // container binary

	startOne := func(suffix, ip, mode string) string {
		name := fmt.Sprintf("sentriq-exp-fix-%s-%d", suffix, time.Now().UnixNano()%1000000)
		runCmd := exec.Command("docker", //nolint:gosec // test fixture container
			"run", "-d", "--name", name,
			"--network", runtime.DefaultLabTargetsNetwork, "--ip", ip,
			"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
			"--user", "10001:10001", "--pids-limit=64", "--memory=64m",
			"-e", "FIXTURE_MODE="+mode,
			"-v", binPath+":/usr/local/bin/crawl-fixture:ro",
			e2eAlpineImage, "/usr/local/bin/crawl-fixture",
		)
		if out, err := runCmd.CombinedOutput(); err != nil {
			t.Fatalf("start crawl fixture %s: %v\n%s", suffix, err, string(out))
		}
		t.Cleanup(func() {
			_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() //nolint:gosec // cleanup
		})
		for i := 0; i < 30; i++ {
			if _, pErr := exec.Command("docker", "exec", name, "nc", "-z", "127.0.0.1", "3000").CombinedOutput(); pErr == nil { //nolint:gosec // readiness
				return name
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("fixture %s failed to listen on :3000", name)
		return name
	}

	return startOne("target", labIP, "target"), startOne("evil", evilIP, "evil")
}

func TestPlaywrightExplorationDummyWebAppFullE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const labIP = "172.29.0.63"
	dummyContainerName := startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	bundle := seedApprovedExplorationPlan(t, ctx, h, "b3-dummy-full")
	bundle = configureAndReapproveExplorationPlan(
		t, ctx, h, bundle,
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		3, 25,
		map[string]any{
			"timeout_seconds": float64(120),
			"max_pages":       float64(25),
			"max_crawl_depth": float64(3),
		},
	)

	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}

	mgr, _, secretsDir, workDir := newExplorationTestManager(t, rt, h)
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
		t.Fatalf("expected StatusCompleted, got %s (%s)", doneJob.Status, errMsg)
	}
	if !doneJob.TargetContacted {
		t.Fatal("expected target_contacted = true after proxy-mediated exploration")
	}
	if doneJob.LastHeartbeatAt == nil {
		t.Fatal("expected last_heartbeat_at to be populated")
	}

	expRepo, err := exploration.NewRepository(h.db)
	if err != nil {
		t.Fatalf("exploration.NewRepository: %v", err)
	}
	expList, err := expRepo.ListByProject(ctx, bundle.ProjectID, exploration.ListFilter{ExecutionJobID: &job.ID})
	if err != nil || len(expList.Items) != 1 {
		t.Fatalf("expected 1 exploration, got len=%d err=%v", len(expList.Items), err)
	}
	exp := expList.Items[0]
	if exp.Status != exploration.StatusCompleted || exp.PagesVisited < 7 || exp.FormsDetected < 3 {
		t.Fatalf("expected >= 7 visited pages and >= 3 forms detected on dummy-web-app, got %+v", exp)
	}

	expDetail, _, err := expRepo.GetDetailWithOwner(ctx, exp.ID)
	if err != nil {
		t.Fatalf("GetDetailWithOwner: %v", err)
	}
	for _, reqType := range []string{
		exploration.ObsTypeRoute,
		exploration.ObsTypeNav,
		exploration.ObsTypeForm,
		exploration.ObsTypeAuthFlow,
		exploration.ObsTypeRegisterFlow,
		exploration.ObsTypeValidation,
		exploration.ObsTypeInteractiveElement,
		exploration.ObsTypeBarrier,
	} {
		if expDetail.ObservationSummary[reqType] == 0 {
			t.Fatalf("expected observation_summary[%q] > 0, got summary=%+v", reqType, expDetail.ObservationSummary)
		}
	}

	obsPage, err := expRepo.ListObservationsByExploration(ctx, bundle.ProjectID, exp.ID, exploration.ObservationFilter{Page: 1, Limit: 100})
	if err != nil || len(obsPage.Items) == 0 {
		t.Fatalf("ListObservationsByExploration: len=%d err=%v", len(obsPage.Items), err)
	}

	var sawHome, sawLogin, sawRegister, sawFeedback, sawCaptcha, sawTextarea, sawInput, sawButton, sawScreenshot bool
	for _, obs := range obsPage.Items {
		if obs.ScreenshotEvidenceID != nil {
			sawScreenshot = true
		}
		if obs.DOMSnapshotEvidenceID != nil {
			t.Fatalf("expected nil dom_snapshot_evidence_id in safe exploration mode, got %v", *obs.DOMSnapshotEvidenceID)
		}
		if obs.ObservationType == exploration.ObsTypeRoute && strings.HasSuffix(obs.ObservedURL, ":3000/") {
			sawHome = true
		}
		if obs.ObservationType == exploration.ObsTypeAuthFlow && strings.Contains(obs.ObservedURL, "/login") {
			sawLogin = true
		}
		if obs.ObservationType == exploration.ObsTypeRegisterFlow && strings.Contains(obs.ObservedURL, "/register") {
			sawRegister = true
		}
		if obs.ObservationType == exploration.ObsTypeForm && strings.Contains(obs.ObservedURL, "/feedback") {
			sawFeedback = true
			rawFields, _ := json.Marshal(obs.FormFields)
			s := string(rawFields)
			if strings.Contains(s, `"textarea"`) {
				sawTextarea = true
			}
			if strings.Contains(s, `"input"`) {
				sawInput = true
			}
		}
		if obs.ObservationType == exploration.ObsTypeBarrier && strings.Contains(obs.ObservedURL, "/captcha-gate") {
			sawCaptcha = true
		}
		if obs.ObservationType == exploration.ObsTypeInteractiveElement {
			rawSel, _ := json.Marshal(obs.DOMSelectorCandidates)
			if len(obs.DOMSelectorCandidates) > 0 && strings.Contains(string(rawSel), "role=") {
				sawButton = true
			}
		}
	}
	if !sawHome || !sawLogin || !sawRegister || !sawFeedback || !sawCaptcha || !sawTextarea || !sawInput || !sawButton || !sawScreenshot {
		t.Fatalf(
			"missing dummy-web-app discoveries: home=%v login=%v register=%v feedback=%v captcha=%v textarea=%v input=%v button=%v screenshot=%v",
			sawHome, sawLogin, sawRegister, sawFeedback, sawCaptcha, sawTextarea, sawInput, sawButton, sawScreenshot,
		)
	}

	// Verify screenshot evidence rows are promoted & linked in DB.
	var screenshotEvidenceCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM evidence e
		 JOIN execution_results er ON er.id = e.execution_result_id
		 WHERE er.execution_job_id = $1::uuid AND e.evidence_type = 'screenshot'`,
		job.ID,
	).Scan(&screenshotEvidenceCount); err != nil || screenshotEvidenceCount < 5 {
		t.Fatalf("expected >= 5 persisted screenshot evidence rows, got %d err=%v", screenshotEvidenceCount, err)
	}

	// Verify ZERO POST requests, ZERO /logout, ZERO /__test/reset against the real dummy-web-app container!
	logOut, lErr := exec.Command("docker", "logs", dummyContainerName).CombinedOutput() //nolint:gosec // inspect target access logs
	if lErr != nil {
		t.Fatalf("docker logs dummy app: %v", lErr)
	}
	logStr := string(logOut)
	if strings.Contains(logStr, "method=POST") {
		t.Fatalf("safe exploration MUST NEVER send POST requests / submit forms, logs:\n%s", logStr)
	}
	if strings.Contains(logStr, "/logout") || strings.Contains(logStr, "/__test/reset") {
		t.Fatalf("safe exploration MUST NEVER invoke destructive routes (/logout or /__test/reset), logs:\n%s", logStr)
	}

	// Verify container, network, and temp directories owned by THIS execution are cleaned up.
	// Ignore unrelated pre-existing stopped containers belonging to other execution IDs.
	if cList, err := rt.ListManagedContainers(ctx); err != nil {
		t.Fatalf("ListManagedContainers failed: %v", err)
	} else {
		for _, c := range cList {
			if c.ExecutionID == job.ID {
				t.Fatalf("expected 0 leftover managed containers for execution %s, got %+v", job.ID, c)
			}
		}
	}
	if nList, err := rt.ListExecNetworks(ctx); err != nil {
		t.Fatalf("ListExecNetworks failed: %v", err)
	} else {
		netNeedle := strings.ReplaceAll(job.ID, "-", "")
		for _, n := range nList {
			if strings.Contains(n, netNeedle) {
				t.Fatalf("expected 0 leftover exec networks for execution %s, got %q", job.ID, n)
			}
		}
	}
	if entries, _ := os.ReadDir(secretsDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover secret dirs, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover work dirs, got %d", len(entries))
	}
}

func TestPlaywrightExplorationControlsIsolationPartialTimeoutAndCancelE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const targetIP = "172.29.0.64"
	const evilIP = "172.29.0.65"
	targetContainer, evilContainer := startCrawlFixtureContainers(t, targetIP, evilIP)

	t.Run("max_crawl_depth_dedup_controls_masking_and_cross_origin_rejection", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		mgr, vault, _, _ := newExplorationTestManager(t, rt, h)
		bundle := seedApprovedExplorationPlan(t, ctx, h, "b3-depth-iso")
		// Attach a real encrypted target auth secret so SecretRedactor & DOM masking scrub "tok_secret_e2e_leak_guard".
		encAuth, nonceAuth, err := vault.EncryptString(
			`{"type":"bearer","token":"tok_secret_e2e_leak_guard"}`,
			crypto.AADContext{Table: crypto.TableProjectTargets, RecordID: bundle.TargetID, ProjectID: bundle.ProjectID},
		)
		if err != nil {
			t.Fatalf("EncryptString target auth: %v", err)
		}
		if _, err := h.db.ExecContext(ctx,
			`UPDATE project_targets SET auth_config_encrypted = $1, auth_config_nonce = $2 WHERE id = $3`,
			encAuth, nonceAuth, bundle.TargetID,
		); err != nil {
			t.Fatalf("persist auth_config_encrypted: %v", err)
		}

		bundle = configureAndReapproveExplorationPlan(
			t, ctx, h, bundle,
			"http://crawl-lab.test:3000/",
			[]map[string]any{
				{"host": "crawl-lab.test", "ip": targetIP, "port": 3000},
				// Note: evil-cross-origin.lab is intentionally NOT in private_lab_endpoints or allowed_hosts.
			},
			[]string{"crawl-lab.test:3000"},
			1, 25,
			map[string]any{
				"timeout_seconds": float64(90),
				"max_pages":       float64(20),
				"max_crawl_depth": float64(1),
			},
		)

		job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval: %v", err)
		}

		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce = (%d, %v)", n, err)
		}
		doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()

		if doneJob.Status != execution.StatusCompleted {
			t.Fatalf("expected StatusCompleted, got %s", doneJob.Status)
		}

		expRepo, _ := exploration.NewRepository(h.db)
		expList, err := expRepo.ListByProject(ctx, bundle.ProjectID, exploration.ListFilter{ExecutionJobID: &job.ID})
		if err != nil || len(expList.Items) != 1 {
			t.Fatalf("expected 1 exploration, got len=%d err=%v", len(expList.Items), err)
		}
		obsPage, err := expRepo.ListObservationsByExploration(ctx, bundle.ProjectID, expList.Items[0].ID, exploration.ObservationFilter{Page: 1, Limit: exploration.MaxLimit})
		if err != nil {
			t.Fatalf("ListObservationsByExploration: %v", err)
		}

		var sawSelect, sawCheckbox, sawRadio, sawCrossOriginBarrier bool
		loginRouteCount := 0
		for _, obs := range obsPage.Items {
			rawFields, _ := json.Marshal(obs.FormFields)
			rawStr := string(rawFields)
			if strings.Contains(rawStr, "UltraSecretPass!99") ||
				strings.Contains(obs.ObservationNotes, "UltraSecretPass!99") ||
				strings.Contains(obs.ObservationNotes, "tok_secret_e2e_leak_guard") {
				t.Fatalf("plaintext secret leaked into observation: %+v", obs)
			}
			if obs.ObservationType == exploration.ObsTypeForm && strings.Contains(obs.ObservedURL, "/sensitive") {
				if strings.Contains(rawStr, `"select"`) {
					sawSelect = true
				}
				if strings.Contains(rawStr, `"checkbox"`) {
					sawCheckbox = true
				}
				if strings.Contains(rawStr, `"radio"`) {
					sawRadio = true
				}
			}
			if obs.ObservationType == exploration.ObsTypeRoute && strings.HasSuffix(obs.ObservedURL, "/login") {
				loginRouteCount++
			}
			if obs.ObservationType == exploration.ObsTypeBarrier && strings.Contains(obs.ObservedURL, "/redir-external") {
				sawCrossOriginBarrier = true
			}
		}
		if !sawSelect || !sawCheckbox || !sawRadio {
			t.Fatalf("expected select, checkbox, and radio detection on /sensitive: select=%v checkbox=%v radio=%v", sawSelect, sawCheckbox, sawRadio)
		}
		if loginRouteCount != 1 {
			t.Fatalf("expected duplicate login links to collapse to 1 visited route, got %d", loginRouteCount)
		}
		if !sawCrossOriginBarrier {
			t.Fatalf("expected cross-origin redirect barrier recorded for /redir-external")
		}

		// Verify depth limit respected (/level1 visited, /level2 and /level3 NOT visited) & zero POSTs!
		targetLogs, _ := exec.Command("docker", "logs", targetContainer).CombinedOutput() //nolint:gosec // inspect logs
		tLog := string(targetLogs)
		if !strings.Contains(tLog, "path=/level1") {
			t.Fatalf("expected depth=1 /level1 to be crawled, logs:\n%s", tLog)
		}
		if strings.Contains(tLog, "path=/level2") || strings.Contains(tLog, "path=/level3") {
			t.Fatalf("depth limit 1 violated: /level2 or /level3 accessed, logs:\n%s", tLog)
		}
		if strings.Contains(tLog, "method=POST") {
			t.Fatalf("POST request sent during exploration, logs:\n%s", tLog)
		}

		// Verify cross-origin container was NEVER contacted!
		evilLogs, _ := exec.Command("docker", "logs", evilContainer).CombinedOutput() //nolint:gosec // inspect logs
		if bytes.Contains(evilLogs, []byte("EVIL_CONTACTED")) {
			t.Fatalf("cross-origin host was contacted! logs:\n%s", string(evilLogs))
		}
	})

	t.Run("max_pages_limit_stops_crawling_early", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		bundle := seedApprovedExplorationPlan(t, ctx, h, "b3-max-pages")
		bundle = configureAndReapproveExplorationPlan(
			t, ctx, h, bundle,
			"http://crawl-lab.test:3000/",
			[]map[string]any{{"host": "crawl-lab.test", "ip": targetIP, "port": 3000}},
			[]string{"crawl-lab.test:3000"},
			3, 25,
			map[string]any{
				"timeout_seconds": float64(60),
				"max_pages":       float64(3),
				"max_crawl_depth": float64(3),
			},
		)

		job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval: %v", err)
		}

		mgr, _, _, _ := newExplorationTestManager(t, rt, h)
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce = (%d, %v)", n, err)
		}
		doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()

		if doneJob.Status != execution.StatusCompleted {
			t.Fatalf("expected StatusCompleted, got %s", doneJob.Status)
		}
		expRepo, _ := exploration.NewRepository(h.db)
		expList, _ := expRepo.ListByProject(ctx, bundle.ProjectID, exploration.ListFilter{ExecutionJobID: &job.ID})
		if len(expList.Items) != 1 || expList.Items[0].PagesVisited != 3 {
			t.Fatalf("expected exploration stopped cleanly at max_pages=3, got %+v", expList.Items)
		}
	})

	t.Run("root_captcha_barrier_reports_blocked_exploration_without_bypass", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		const dummyIP = "172.29.0.66"
		startRealDummyWebAppContainer(t, dummyIP)

		bundle := seedApprovedExplorationPlan(t, ctx, h, "b3-captcha-root")
		bundle = configureAndReapproveExplorationPlan(
			t, ctx, h, bundle,
			"http://dummy-shop.lab:3000/captcha-gate",
			[]map[string]any{{"host": "dummy-shop.lab", "ip": dummyIP, "port": 3000}},
			[]string{"dummy-shop.lab:3000"},
			1, 25,
			map[string]any{"timeout_seconds": float64(60), "max_pages": float64(5)},
		)

		job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval: %v", err)
		}
		mgr, _, _, _ := newExplorationTestManager(t, rt, h)
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce = (%d, %v)", n, err)
		}
		doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()

		if doneJob.Status != execution.StatusCompleted {
			t.Fatalf("expected job Completed (BLOCKED exploration result), got %s", doneJob.Status)
		}
		expRepo, _ := exploration.NewRepository(h.db)
		expList, _ := expRepo.ListByProject(ctx, bundle.ProjectID, exploration.ListFilter{ExecutionJobID: &job.ID})
		if len(expList.Items) != 1 || expList.Items[0].Status != exploration.StatusBlocked || expList.Items[0].BlockedReason == nil {
			t.Fatalf("expected exploration BLOCKED with blocked_reason, got %+v", expList.Items)
		}
	})

	t.Run("soft_timeout_persists_partial_observations_and_cancel_cleans_up", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		// 1. Soft timeout via exploration_timeout_ms after visiting '/' with max_requests_per_sec=1 ->
		//    must persist partial observations from '/' while marking job TIMED_OUT and exploration FAILED.
		toBundle := seedApprovedExplorationPlan(t, ctx, h, "b3-partial-to")
		toBundle = configureAndReapproveExplorationPlan(
			t, ctx, h, toBundle,
			"http://crawl-lab.test:3000/",
			[]map[string]any{{"host": "crawl-lab.test", "ip": targetIP, "port": 3000}},
			[]string{"crawl-lab.test:3000"},
			2, 1,
			map[string]any{
				"timeout_seconds":        float64(30),
				"exploration_timeout_ms": float64(1800),
				"max_pages":              float64(10),
			},
		)

		toJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: toBundle.UserID}, toBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(timeout): %v", err)
		}
		mgr, _, _, _ := newExplorationTestManager(t, rt, h)
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce timeout = (%d, %v)", n, err)
		}
		doneTO := waitForJobStatus(t, h.execSvc, toJob.ID, execution.StatusTimedOut, execution.StatusFailed)
		mgr.Wait()
		if doneTO.Status != execution.StatusTimedOut {
			t.Fatalf("expected job TimedOut, got %s", doneTO.Status)
		}
		expRepo, _ := exploration.NewRepository(h.db)
		toExpList, _ := expRepo.ListByProject(ctx, toBundle.ProjectID, exploration.ListFilter{ExecutionJobID: &toJob.ID})
		if len(toExpList.Items) != 1 || toExpList.Items[0].Status != exploration.StatusFailed {
			t.Fatalf("expected timed-out exploration status=FAILED, got %+v", toExpList.Items)
		}
		toObs, _ := expRepo.ListObservationsByExploration(ctx, toBundle.ProjectID, toExpList.Items[0].ID, exploration.ObservationFilter{Page: 1, Limit: 50})
		if toExpList.Items[0].PagesVisited < 1 || len(toObs.Items) < 1 {
			t.Fatalf("expected >= 1 partial observation persisted before soft timeout, got pages=%d obs=%d", toExpList.Items[0].PagesVisited, len(toObs.Items))
		}

		// 2. Active cancellation while crawling slow/multi-page route -> CANCELLED + FAILED + zero leftover containers/networks.
		cBundle := seedApprovedExplorationPlan(t, ctx, h, "b3-active-cancel")
		cBundle = configureAndReapproveExplorationPlan(
			t, ctx, h, cBundle,
			"http://crawl-lab.test:3000/slow",
			[]map[string]any{{"host": "crawl-lab.test", "ip": targetIP, "port": 3000}},
			[]string{"crawl-lab.test:3000"},
			2, 25,
			map[string]any{
				"timeout_seconds": float64(60),
				"max_pages":       float64(10),
			},
		)
		cJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: cBundle.UserID}, cBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(cancel): %v", err)
		}
		h.execSvc.SetRuntimeTerminator(mgr)
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce cancel = (%d, %v)", n, err)
		}

		// Wait briefly until job reaches RUNNING, then cancel via Control Plane.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			cur, gErr := h.execSvc.GetByID(ctx, cJob.ID)
			if gErr == nil && cur.Status == execution.StatusRunning {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if _, err := h.execSvc.Cancel(ctx, execution.ActorContext{UserID: cBundle.UserID}, cJob.ID, execution.CancelInput{Reason: "E6-T02-B3 cancel test"}); err != nil {
			t.Fatalf("Cancel active exploration job: %v", err)
		}
		doneCancel := waitForJobStatus(t, h.execSvc, cJob.ID, execution.StatusCancelled, execution.StatusFailed)
		mgr.Wait()
		if doneCancel.Status != execution.StatusCancelled {
			t.Fatalf("expected StatusCancelled, got %s", doneCancel.Status)
		}
		cExpList, _ := expRepo.ListByProject(ctx, cBundle.ProjectID, exploration.ListFilter{ExecutionJobID: &cJob.ID})
		if len(cExpList.Items) != 1 || cExpList.Items[0].Status != exploration.StatusFailed {
			t.Fatalf("expected cancelled exploration status=FAILED, got %+v", cExpList.Items)
		}

		if cList, err := rt.ListManagedContainers(ctx); err != nil || len(cList) != 0 {
			t.Fatalf("expected 0 managed containers after cancel/timeout, got %+v err=%v", cList, err)
		}
		if nList, err := rt.ListExecNetworks(ctx); err != nil || len(nList) != 0 {
			t.Fatalf("expected 0 exec networks after cancel/timeout, got %+v err=%v", nList, err)
		}
	})
}
