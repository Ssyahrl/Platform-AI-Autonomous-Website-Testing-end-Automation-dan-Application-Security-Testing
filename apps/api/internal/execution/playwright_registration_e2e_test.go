package execution_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

func seedAutoRegPlanInExistingTarget(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	userID string,
	projID string,
	tgtID string,
	title string,
	allowAutoReg bool,
	consentPolicy string,
	allowedMethods []string,
	planParams map[string]any,
	approve bool,
) seededPlanBundle {
	t.Helper()

	methodsJSON, _ := json.Marshal(allowedMethods)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_scopes
		 SET allow_auto_register = $1,
		     consent_policy = $2,
		     allowed_methods = $3::jsonb
		 WHERE target_id = $4::uuid`,
		allowAutoReg, consentPolicy, string(methodsJSON), tgtID,
	); err != nil {
		t.Fatalf("update scope for auto_registration: %v", err)
	}

	if planParams == nil {
		planParams = map[string]any{}
	}
	paramsJSON, _ := json.Marshal(planParams)

	var planID string
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1::uuid, $2::uuid, $3, 'automation', 'auto_registration', '["playwright"]'::jsonb, $4::jsonb, $5, 'ready', $6::uuid)
		 RETURNING id::text`,
		projID, tgtID, title, string(paramsJSON), stringsZeroHash(), userID,
	).Scan(&planID); err != nil {
		t.Fatalf("insert auto_registration plan: %v", err)
	}

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin snapshot tx: %v", err)
	}
	tgtState, err := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load target: %v", err)
	}
	sc, err := scRepo.GetForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load scope: %v", err)
	}
	snapRes, _, err := plan.BuildCanonicalSnapshot(
		projID, planID, 1, plan.ModuleAutomation, plan.ScanModeAutoRegistration,
		[]string{"playwright"}, planParams, tgtState.Target, sc, nil,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $2 WHERE id = $1::uuid`, planID, snapRes.PlanHash); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update auto_reg plan_hash: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit snapshot tx: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: userID}, planID)
	if err != nil {
		t.Fatalf("RequestForPlan(auto_registration): %v", err)
	}
	app := reqApp
	if approve {
		app, err = h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: userID}, reqApp.ID, reqApp.PlanHash, "E6-T03 auto_registration approved")
		if err != nil {
			t.Fatalf("Approve(auto_registration): %v", err)
		}
	}

	return seededPlanBundle{
		UserID:    userID,
		ProjectID: projID,
		TargetID:  tgtID,
		PlanID:    planID,
		Approval:  app,
	}
}

func seedCompletedExplorationObservation(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	userID, projID, tgtID, obsURL string,
) string {
	t.Helper()

	var expPlanID string
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1::uuid, $2::uuid, $3, 'exploration', 'exploration', '["playwright"]'::jsonb, '{}'::jsonb, $4, 'ready', $5::uuid)
		 RETURNING id::text`,
		projID, tgtID, "Seed Exp "+obsURL, stringsZeroHash(), userID,
	).Scan(&expPlanID); err != nil {
		t.Fatalf("insert seed exploration plan: %v", err)
	}

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin exp seed tx: %v", err)
	}
	tgtState, err := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load target for exp seed: %v", err)
	}
	sc, err := scRepo.GetForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load scope for exp seed: %v", err)
	}
	snapRes, _, err := plan.BuildCanonicalSnapshot(
		projID, expPlanID, 1, plan.ModuleExploration, plan.ScanModeExploration,
		[]string{"playwright"}, map[string]any{}, tgtState.Target, sc, nil,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot(exp seed): %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $2 WHERE id = $1::uuid`, expPlanID, snapRes.PlanHash); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update exp seed plan_hash: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit exp seed tx: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: userID}, expPlanID)
	if err != nil {
		t.Fatalf("RequestForPlan(exp seed): %v", err)
	}
	expApp, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: userID}, reqApp.ID, reqApp.PlanHash, "seed exploration approval")
	if err != nil {
		t.Fatalf("Approve(exp seed): %v", err)
	}
	expJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, expApp.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(exp seed): %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE execution_jobs SET status = 'Completed', worker_id = 'seed-exp', finished_at = NOW() WHERE id = $1::uuid`,
		expJob.ID,
	); err != nil {
		t.Fatalf("mark seeded exploration job Completed: %v", err)
	}

	var expID string
	if err := h.db.QueryRowContext(ctx,
		`UPDATE explorations SET status = 'COMPLETED', pages_visited = 1, forms_detected = 1, summary = 'Seeded register_flow', finished_at = NOW()
		 WHERE execution_job_id = $1::uuid AND project_id = $2::uuid
		 RETURNING id::text`,
		expJob.ID, projID,
	).Scan(&expID); err != nil {
		t.Fatalf("complete seeded exploration: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`INSERT INTO exploration_observations (project_id, exploration_id, observation_type, observed_url, page_title, dom_selector_candidates, form_fields, observation_notes)
		 VALUES ($1::uuid, $2::uuid, 'register_flow', $3, 'Register', '["form"]'::jsonb, '[]'::jsonb, 'Seeded register_flow')`,
		projID, expID, obsURL,
	); err != nil {
		t.Fatalf("insert register_flow observation: %v", err)
	}
	return expID
}

func startConsentAndSlowLabContainer(t *testing.T, labIP string) string {
	t.Helper()

	srcDir := t.TempDir()
	mainGo := `package main

import (
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"
)

func main() {
	var mu sync.Mutex
	users := map[string]struct{ pass string; newsletter bool }{}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /register", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<!doctype html><html><head><title>Consent Register</title></head><body>" +
			"<form method=\"POST\" action=\"/register\" data-testid=\"register-form\">" +
			"<label for=\"reg-user\">Username</label><input id=\"reg-user\" name=\"username\" type=\"text\" required>" +
			"<label for=\"reg-email\">Email</label><input id=\"reg-email\" name=\"email\" type=\"email\" required>" +
			"<label for=\"reg-pw\">Password</label><input id=\"reg-pw\" name=\"password\" type=\"password\" required>" +
			"<label for=\"accept-terms\">I agree to Terms of Service</label><input id=\"accept-terms\" name=\"accept_terms\" type=\"checkbox\" value=\"yes\" required>" +
			"<label for=\"newsletter\">Subscribe to marketing newsletter</label><input id=\"newsletter\" name=\"newsletter\" type=\"checkbox\" value=\"yes\">" +
			"<button type=\"submit\" data-testid=\"register-submit\">Register</button>" +
			"</form></body></html>")
	})
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		user := strings.TrimSpace(r.PostFormValue("username"))
		email := strings.TrimSpace(r.PostFormValue("email"))
		pw := r.PostFormValue("password")
		terms := r.PostFormValue("accept_terms")
		news := r.PostFormValue("newsletter")
		if terms != "yes" && terms != "on" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, "<div role=\"alert\" class=\"alert-error\">Consent terms required</div>")
			return
		}
		if news != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, "<div role=\"alert\" class=\"alert-error\">Optional newsletter must remain unchecked</div>")
			return
		}
		if user == "" || email == "" || pw == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, "<div role=\"alert\" class=\"alert-error\">Missing fields</div>")
			return
		}
		mu.Lock()
		users[strings.ToLower(user)] = struct{ pass string; newsletter bool }{pass: pw, newsletter: false}
		users[strings.ToLower(email)] = struct{ pass string; newsletter bool }{pass: pw, newsletter: false}
		mu.Unlock()
		http.Redirect(w, r, "/login?registered=1", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<!doctype html><html><head><title>Login</title></head><body>" +
			"<form method=\"POST\" action=\"/login\">" +
			"<input id=\"id\" name=\"identifier\" type=\"text\" required>" +
			"<input id=\"pw\" name=\"password\" type=\"password\" required>" +
			"<button type=\"submit\">Sign In</button></form></body></html>")
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id := strings.ToLower(strings.TrimSpace(r.PostFormValue("identifier")))
		pw := r.PostFormValue("password")
		mu.Lock()
		u, ok := users[id]
		mu.Unlock()
		if !ok || u.pass != pw {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, "<div role=\"alert\" data-testid=\"login-error\" class=\"alert-error\">Invalid login</div>")
			return
		}
		http.Redirect(w, r, "/dashboard?user="+html.EscapeString(id), http.StatusSeeOther)
	})
	mux.HandleFunc("GET /dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<!doctype html><html><head><title>Dashboard</title></head><body><h1 data-testid=\"dashboard-heading\">Dashboard</h1><p>%s</p><form method=\"POST\" action=\"/logout\"><button>Logout</button></form></body></html>", html.EscapeString(r.URL.Query().Get("user")))
	})
	mux.HandleFunc("GET /slow-reg", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(4 * time.Second)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<!doctype html><html><body>slow</body></html>")
	})
	_ = http.ListenAndServe(":3000", mux)
}`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(mainGo), 0o600); err != nil {
		t.Fatalf("write consent lab main.go: %v", err)
	}
	binPath := filepath.Join(srcDir, "consent-lab")
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, filepath.Join(srcDir, "main.go")) //nolint:gosec // test fixture build
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build consent lab binary: %v\n%s", err, string(out))
	}
	_ = os.Chmod(binPath, 0o755) //nolint:gosec // test container binary

	name := fmt.Sprintf("sentriq-e6t03-lab-%d", time.Now().UnixNano()%1000000)
	runCmd := exec.Command("docker", //nolint:gosec // test container lifecycle
		"run", "-d", "--name", name,
		"--network", runtime.DefaultLabTargetsNetwork, "--ip", labIP,
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
		"--user", "10001:10001", "--pids-limit=64", "--memory=64m",
		"-v", binPath+":/usr/local/bin/consent-lab:ro",
		e2eAlpineImage, "/usr/local/bin/consent-lab",
	)
	if out, err := runCmd.CombinedOutput(); err != nil {
		t.Fatalf("start consent lab container: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() //nolint:gosec // test cleanup
	})
	for i := 0; i < 30; i++ {
		if _, pErr := exec.Command("docker", "exec", name, "nc", "-z", "127.0.0.1", "3000").CombinedOutput(); pErr == nil { //nolint:gosec // readiness check
			return name
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("consent lab %s failed to listen on :3000", name)
	return name
}

func TestPlaywrightAutoRegistrationEndToEndAndFunctionalReuseE2E(t *testing.T) {
	rt := requireOrchestratorDockerSetup(t)
	h := setupExecutionHarness(t)
	setupIngestionService(t, h)

	const labIP = "172.29.0.71"
	startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	mgr, vault, secretsDir, workDir := newExplorationTestManager(t, rt, h)

	// Step A: Run real B3 Exploration on dummy-web-app so register_flow and auth_flow observations exist in DB.
	expBundle := seedApprovedExplorationPlan(t, ctx, h, "e6t03-reg-e2e")
	expBundle = configureAndReapproveExplorationPlan(
		t, ctx, h, expBundle,
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		2, 30,
		map[string]any{"timeout_seconds": float64(90), "max_pages": float64(12)},
	)

	expJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: expBundle.UserID}, expBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(exploration): %v", err)
	}
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce(exploration) = (%d, %v)", n, err)
	}
	doneExp := waitForJobStatus(t, h.execSvc, expJob.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()
	if doneExp.Status != execution.StatusCompleted {
		t.Fatalf("exploration failed: status=%s err=%v", doneExp.Status, doneExp.ErrorMessage)
	}

	// Step B: Create + Approve + Execute auto_registration on the explored target!
	regBundle := seedAutoRegPlanInExistingTarget(
		t, ctx, h,
		expBundle.UserID, expBundle.ProjectID, expBundle.TargetID,
		"E6-T03 Auto Registration on Dummy Web App",
		true, "explicit_required_only", []string{"GET", "POST"},
		map[string]any{"timeout_seconds": float64(90), "display_name": "E6T03 Synthetic User"},
		true,
	)

	regJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: regBundle.UserID}, regBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(auto_registration): %v", err)
	}

	sseSub, err := h.execSvc.EventBroker().Subscribe(ctx, regJob.ID, "")
	if err != nil {
		t.Fatalf("Subscribe SSE: %v", err)
	}
	defer sseSub.Close()
	liveSub, err := h.execSvc.EventBroker().SubscribeLive(ctx, regJob.ID)
	if err != nil {
		t.Fatalf("SubscribeLive: %v", err)
	}
	defer liveSub.Close()

	var (
		collectWG  sync.WaitGroup
		sseLogs    []string
		liveFrames []execution.LiveFrame
	)
	collectWG.Add(2)
	go func() {
		defer collectWG.Done()
		for ev := range sseSub.Events() {
			if ev.Type == execution.BrokerEventLog && ev.Log != nil {
				sseLogs = append(sseLogs, ev.Log.Message)
			}
		}
	}()
	go func() {
		defer collectWG.Done()
		for fr := range liveSub.Frames() {
			liveFrames = append(liveFrames, fr)
		}
	}()

	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce(auto_registration) = (%d, %v)", n, err)
	}
	doneReg := waitForJobStatus(t, h.execSvc, regJob.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()
	collectWG.Wait()

	if doneReg.Status != execution.StatusCompleted {
		t.Fatalf("auto_registration expected StatusCompleted, got %s (err=%v)", doneReg.Status, doneReg.ErrorMessage)
	}
	if !doneReg.TargetContacted || doneReg.LastHeartbeatAt == nil {
		t.Fatalf("expected target_contacted=true and heartbeat, got contacted=%v hb=%v", doneReg.TargetContacted, doneReg.LastHeartbeatAt)
	}
	if len(liveFrames) == 0 {
		t.Fatal("expected >= 1 live JPEG frame during auto_registration")
	}

	detail, err := h.execSvc.GetDetail(ctx, regBundle.UserID, regJob.ID)
	if err != nil || detail.Result == nil || detail.Result.Outcome != "Passed" {
		t.Fatalf("expected execution_results.outcome=Passed, got %+v err=%v", detail.Result, err)
	}

	// Verify Vault-backed target_accounts persistence & AAD isolation!
	var (
		acctID       string
		acctLabel    string
		acctUsername string
		acctEmail    string
		acctOrigin   string
		acctStatus   string
		pwEnc        []byte
		pwNonce      []byte
		profEnc      []byte
		profNonce    []byte
		blockedNull  *string
	)
	if err := h.db.QueryRowContext(ctx,
		`SELECT id::text, account_label, username, email, account_origin, registration_status,
		        password_encrypted, password_nonce, profile_data_encrypted, profile_data_nonce, blocked_reason
		 FROM target_accounts
		 WHERE created_by_execution_id = $1::uuid AND project_id = $2::uuid`,
		regJob.ID, regBundle.ProjectID,
	).Scan(&acctID, &acctLabel, &acctUsername, &acctEmail, &acctOrigin, &acctStatus, &pwEnc, &pwNonce, &profEnc, &profNonce, &blockedNull); err != nil {
		t.Fatalf("query persisted auto_registered account: %v", err)
	}
	if acctOrigin != "auto_registered" || acctStatus != "login_verified" || blockedNull != nil {
		t.Fatalf("unexpected auto_registered account state: origin=%s status=%s blocked=%v", acctOrigin, acctStatus, blockedNull)
	}

	decryptedPW, err := vault.DecryptString(pwEnc, pwNonce, crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  acctID,
		ProjectID: regBundle.ProjectID,
	})
	if err != nil || len(decryptedPW) < 16 {
		t.Fatalf("Vault decrypt auto_registered password failed: len=%d err=%v", len(decryptedPW), err)
	}
	// Wrong project AAD must fail!
	if _, badAAD := vault.DecryptString(pwEnc, pwNonce, crypto.AADContext{
		Table:     crypto.TableTargetAccounts,
		RecordID:  acctID,
		ProjectID: "00000000-0000-4000-8000-000000000000",
	}); badAAD == nil {
		t.Fatal("expected Vault AAD mismatch to fail")
	}

	// Verify screenshot evidence persisted & zero plaintext password leaked anywhere!
	var evidenceCount int
	var evidencePaths []string
	evRows, err := h.db.QueryContext(ctx,
		`SELECT e.storage_path FROM evidence e
		 JOIN execution_results er ON er.id = e.execution_result_id
		 WHERE er.execution_job_id = $1::uuid`,
		regJob.ID,
	)
	if err != nil {
		t.Fatalf("query evidence: %v", err)
	}
	for evRows.Next() {
		var sp string
		_ = evRows.Scan(&sp)
		evidencePaths = append(evidencePaths, sp)
		evidenceCount++
	}
	_ = evRows.Close()
	if evidenceCount < 2 {
		t.Fatalf("expected >= 2 evidence artifacts for auto_registration, got %d", evidenceCount)
	}

	for _, logLine := range sseLogs {
		if strings.Contains(logLine, decryptedPW) {
			t.Fatal("plaintext auto_registered password leaked in container SSE logs")
		}
	}
	if strings.Contains(string(detail.Result.SummaryMetrics), decryptedPW) {
		t.Fatal("plaintext auto_registered password leaked in summary_metrics")
	}
	var auditLeakCount int
	_ = h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND metadata::text LIKE '%' || $2 || '%'`,
		regBundle.ProjectID, decryptedPW,
	).Scan(&auditLeakCount)
	if auditLeakCount != 0 {
		t.Fatal("plaintext password leaked in audit_logs metadata")
	}

	// Step C: Prove the Vault-stored auto-registered account works directly in B4 functional testing!
	var funcPlanID string
	funcParams := map[string]any{
		"timeout_seconds":   float64(90),
		"target_account_id": acctID,
	}
	funcParamsJSON, _ := json.Marshal(funcParams)
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1::uuid, $2::uuid, 'E6-T03 Reuse Functional Plan', 'automation', 'functional', '["playwright"]'::jsonb, $3::jsonb, $4, 'ready', $5::uuid)
		 RETURNING id::text`,
		regBundle.ProjectID, regBundle.TargetID, string(funcParamsJSON), stringsZeroHash(), regBundle.UserID,
	).Scan(&funcPlanID); err != nil {
		t.Fatalf("insert functional reuse plan: %v", err)
	}

	funcStepsJSON, _ := json.Marshal([]map[string]any{
		{"step_index": 1, "action": "goto", "target": "/login", "expected": "Login form visible"},
		{"step_index": 2, "action": "fill", "target": `[data-testid="login-identifier"]`, "value_ref": "account.username", "expected": "Username filled"},
		{"step_index": 3, "action": "fill", "target": `[data-testid="login-password"]`, "value_ref": "account.password", "expected": "Password filled"},
		{"step_index": 4, "action": "click", "target": `[data-testid="login-submit"]`, "expected": "Logged in"},
		{"step_index": 5, "action": "assert_text", "target": `[data-testid="dashboard-username"]`, "value": acctUsername, "expected": "Dashboard displays registered username"},
	})
	funcAssertsJSON, _ := json.Marshal([]any{
		map[string]any{"type": "url_contains", "value": "/dashboard"},
		map[string]any{"type": "text_visible", "target": `[data-testid="dashboard-email"]`, "value": acctEmail},
	})
	var funcTCID string
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_cases (
			project_id, target_id, test_plan_id, test_case_code, classification, title,
			source_type, review_status, priority, preconditions, test_data, steps,
			expected_result, assertions, dependencies, is_enabled, order_index, created_by
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, 'TC-AUTOREG-REUSE-01', 'Positive', 'Login using auto-registered Vault account',
			'manual', 'approved', 'High', 'Account registered by E6-T03', '{}'::jsonb, $4::jsonb,
			'Dashboard renders synthetic username & email', $5::jsonb, '[]'::jsonb, TRUE, 1, $6::uuid
		) RETURNING id::text`,
		regBundle.ProjectID, regBundle.TargetID, funcPlanID, string(funcStepsJSON), string(funcAssertsJSON), regBundle.UserID,
	).Scan(&funcTCID); err != nil {
		t.Fatalf("insert functional reuse test case: %v", err)
	}

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, _ := h.db.BeginTx(ctx, nil)
	tgtState, _ := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, regBundle.TargetID)
	sc, _ := scRepo.GetForUpdateTx(ctx, tx, regBundle.TargetID)
	tcs, _ := h.planRepo.GetTestCasesByPlanTx(ctx, tx, regBundle.ProjectID, funcPlanID)
	funcSnap, _, err := plan.BuildCanonicalSnapshot(
		regBundle.ProjectID, funcPlanID, 1, plan.ModuleAutomation, plan.ScanModeFunctional,
		[]string{"playwright"}, funcParams, tgtState.Target, sc, tcs,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot(reuse): %v", err)
	}
	_, _ = tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $2 WHERE id = $1::uuid`, funcPlanID, funcSnap.PlanHash)
	_ = tx.Commit()

	reqFuncApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: regBundle.UserID}, funcPlanID)
	if err != nil {
		t.Fatalf("RequestForPlan(reuse): %v", err)
	}
	funcApp, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: regBundle.UserID}, reqFuncApp.ID, reqFuncApp.PlanHash, "Approve functional reuse")
	if err != nil {
		t.Fatalf("Approve(reuse): %v", err)
	}
	funcJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: regBundle.UserID}, funcApp.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(reuse): %v", err)
	}
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce(reuse) = (%d, %v)", n, err)
	}
	doneFunc := waitForJobStatus(t, h.execSvc, funcJob.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()
	if doneFunc.Status != execution.StatusCompleted {
		t.Fatalf("functional reuse job failed: status=%s err=%v", doneFunc.Status, doneFunc.ErrorMessage)
	}
	funcDetail, err := h.execSvc.GetDetail(ctx, regBundle.UserID, funcJob.ID)
	if err != nil || funcDetail.Result == nil || funcDetail.Result.Outcome != "Passed" {
		t.Fatalf("expected functional reuse Outcome=Passed, got %+v err=%v", funcDetail.Result, err)
	}
	stepsRes, err := h.execRepo.GetStepsForOwner(ctx, regBundle.UserID, funcJob.ID, "")
	if err != nil || len(stepsRes.Items) != 1 || stepsRes.Items[0].Status != "PASS" {
		t.Fatalf("expected functional reuse test case PASS, got %+v err=%v", stepsRes.Items, err)
	}
	for _, st := range stepsRes.Items[0].Steps {
		if strings.Contains(st.ActualOutput, decryptedPW) {
			t.Fatalf("plaintext password leaked in functional step output: %q", st.ActualOutput)
		}
	}

	// Verify staged secret directory and Docker runtime resources are completely cleaned up!
	if leftovers, _ := os.ReadDir(secretsDir); len(leftovers) != 0 {
		t.Fatalf("expected empty secrets staging dir after execution, found %d", len(leftovers))
	}
	_ = workDir
	if cList, err := rt.ListManagedContainers(ctx); err != nil || len(cList) != 0 {
		t.Fatalf("expected 0 managed containers left, got %+v err=%v", cList, err)
	}
	if nList, err := rt.ListExecNetworks(ctx); err != nil || len(nList) != 0 {
		t.Fatalf("expected 0 exec networks left, got %+v err=%v", nList, err)
	}
}

func TestPlaywrightAutoRegistrationGuardsBarriersFailuresAndCleanupE2E(t *testing.T) {
	rt := requireOrchestratorDockerSetup(t)
	h := setupExecutionHarness(t)
	setupIngestionService(t, h)

	mgr, vault, _, _ := newExplorationTestManager(t, rt, h)

	t.Run("precondition_gates_allow_auto_register_approval_exploration_and_duplicates", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		// 1. Seed a target WITHOUT any register_flow exploration observation.
		var userID, projID, tgtID string
		_ = h.db.QueryRowContext(ctx,
			`INSERT INTO users (email, full_name, role, account_status) VALUES ('qa-e6t03-pre@sentriq.local', 'QA Pre', 'qa_engineer', 'active')
			 ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name RETURNING id::text`,
		).Scan(&userID)
		_ = h.db.QueryRowContext(ctx, `INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'Precond Project') RETURNING id::text`, userID).Scan(&projID)
		_ = h.db.QueryRowContext(ctx,
			`INSERT INTO project_targets (project_id, name, target_type, web_url, is_private_lab, private_lab_endpoints, authorization_status)
			 VALUES ($1::uuid, 'Precond Web', 'web_url', 'http://dummy-shop.lab:3000/', TRUE, '[{"host":"dummy-shop.lab","ip":"172.29.0.10","port":3000}]'::jsonb, 'declared_authorized')
			 RETURNING id::text`, projID,
		).Scan(&tgtID)
		_, _ = h.db.ExecContext(ctx,
			`INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, allow_auto_register, consent_policy, updated_by)
			 VALUES ($1::uuid, '["dummy-shop.lab:3000"]'::jsonb, '["/*"]'::jsonb, '[]'::jsonb, '["GET","POST"]'::jsonb, FALSE, 'reject_all', $2::uuid)`,
			tgtID, userID,
		)

		// Unapproved/disabled allow_auto_register=false plan -> RequestForPlan rejects!
		var disPlanID string
		_ = h.db.QueryRowContext(ctx,
			`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
			 VALUES ($1::uuid, $2::uuid, 'Disabled AutoReg', 'automation', 'auto_registration', '["playwright"]'::jsonb, '{}'::jsonb, $3, 'ready', $4::uuid)
			 RETURNING id::text`,
			projID, tgtID, stringsZeroHash(), userID,
		).Scan(&disPlanID)
		if _, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: userID}, disPlanID); err == nil {
			t.Fatal("expected RequestForPlan to fail when allow_auto_register=false")
		}

		// Enable allow_auto_register=true, approve, but WITHOUT exploration register_flow observation -> EnqueueFromApproval MUST fail closed!
		noExpBundle := seedAutoRegPlanInExistingTarget(
			t, ctx, h, userID, projID, tgtID,
			"Missing Exploration Plan", true, "reject_all", []string{"GET", "POST"},
			map[string]any{"account_label": "existing-dup-label", "synthetic_email": "existing@dummy-shop.lab"}, true,
		)
		if _, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, noExpBundle.Approval.ID, execution.EnqueueInput{}); !errors.Is(err, execution.ErrScopeViolation) {
			t.Fatalf("expected ErrScopeViolation without register_flow exploration, got %v", err)
		}

		// Seed register_flow exploration observation, AND create unapproved (Pending Approval) plan -> EnqueueFromApproval rejects!
		seedCompletedExplorationObservation(t, ctx, h, userID, projID, tgtID, "http://dummy-shop.lab:3000/register")

		unapprovedBundle := seedAutoRegPlanInExistingTarget(
			t, ctx, h, userID, projID, tgtID,
			"Unapproved AutoReg", true, "reject_all", []string{"GET", "POST"}, nil, false,
		)
		if _, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, unapprovedBundle.Approval.ID, execution.EnqueueInput{}); err == nil {
			t.Fatal("expected EnqueueFromApproval to reject unapproved (Pending Approval) auto_registration")
		}

		// Duplicate account_label in target_accounts -> EnqueueFromApproval rejects without overwriting existing account!
		pwEnc, pwNonce, _ := vault.EncryptString("ExistingSecret#2026", crypto.AADContext{Table: crypto.TableTargetAccounts, RecordID: "11111111-1111-4111-8111-111111111111", ProjectID: projID})
		_, _ = h.db.ExecContext(ctx,
			`INSERT INTO target_accounts (id, project_id, target_id, account_label, email, password_encrypted, password_nonce, account_origin, registration_status, created_by)
			 VALUES ('11111111-1111-4111-8111-111111111111'::uuid, $1::uuid, $2::uuid, 'existing-dup-label', 'existing@dummy-shop.lab', $3, $4, 'manual', 'login_verified', $5::uuid)`,
			projID, tgtID, pwEnc, pwNonce, userID,
		)
		if _, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, noExpBundle.Approval.ID, execution.EnqueueInput{}); !errors.Is(err, execution.ErrScopeViolation) {
			t.Fatalf("expected ErrScopeViolation on duplicate DB account_label, got %v", err)
		}
		var stillStatus string
		_ = h.db.QueryRowContext(ctx, `SELECT registration_status FROM target_accounts WHERE id = '11111111-1111-4111-8111-111111111111'::uuid`).Scan(&stillStatus)
		if stillStatus != "login_verified" {
			t.Fatalf("existing account overwritten unexpectedly: status=%s", stillStatus)
		}
	})

	t.Run("consent_policy_reject_all_blocks_and_explicit_required_only_succeeds", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()

		const consentIP = "172.29.0.72"
		startConsentAndSlowLabContainer(t, consentIP)

		var userID, projID, tgtID string
		_ = h.db.QueryRowContext(ctx,
			`INSERT INTO users (email, full_name, role, account_status) VALUES ('qa-e6t03-consent@sentriq.local', 'QA Consent', 'qa_engineer', 'active')
			 ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name RETURNING id::text`,
		).Scan(&userID)
		_ = h.db.QueryRowContext(ctx, `INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'Consent Project') RETURNING id::text`, userID).Scan(&projID)
		_ = h.db.QueryRowContext(ctx,
			`INSERT INTO project_targets (project_id, name, target_type, web_url, is_private_lab, private_lab_endpoints, authorization_status)
			 VALUES ($1::uuid, 'Consent Lab', 'web_url', 'http://consent-lab.test:3000/', TRUE, $2::jsonb, 'declared_authorized') RETURNING id::text`,
			projID, fmt.Sprintf(`[{"host":"consent-lab.test","ip":%q,"port":3000}]`, consentIP),
		).Scan(&tgtID)
		_, _ = h.db.ExecContext(ctx,
			`INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, allow_auto_register, consent_policy, updated_by)
			 VALUES ($1::uuid, '["consent-lab.test:3000"]'::jsonb, '["/*"]'::jsonb, '["/logout"]'::jsonb, '["GET","POST"]'::jsonb, TRUE, 'reject_all', $2::uuid)`,
			tgtID, userID,
		)
		seedCompletedExplorationObservation(t, ctx, h, userID, projID, tgtID, "http://consent-lab.test:3000/register")

		// 1. consent_policy='reject_all' -> worker MUST block without mutating consent_policy or checking ToS!
		rejBundle := seedAutoRegPlanInExistingTarget(t, ctx, h, userID, projID, tgtID, "Consent Reject Plan", true, "reject_all", []string{"GET", "POST"}, nil, true)
		rejJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, rejBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(reject_all): %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce(reject_all) = (%d, %v)", n, err)
		}
		doneRej := waitForJobStatus(t, h.execSvc, rejJob.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()
		if doneRej.Status != execution.StatusCompleted {
			t.Fatalf("expected StatusCompleted (BLOCKED consent), got %s", doneRej.Status)
		}
		var acctStat, blockedWhy string
		if err := h.db.QueryRowContext(ctx,
			`SELECT registration_status, COALESCE(blocked_reason, '') FROM target_accounts WHERE created_by_execution_id = $1::uuid`,
			rejJob.ID,
		).Scan(&acctStat, &blockedWhy); err != nil || acctStat != "blocked" || !strings.Contains(strings.ToLower(blockedWhy), "reject_all") {
			t.Fatalf("expected blocked consent account with reject_all reason, got status=%q reason=%q err=%v", acctStat, blockedWhy, err)
		}
		var unchangedPolicy string
		_ = h.db.QueryRowContext(ctx, `SELECT consent_policy FROM target_scopes WHERE target_id = $1::uuid`, tgtID).Scan(&unchangedPolicy)
		if unchangedPolicy != "reject_all" {
			t.Fatalf("consent_policy mutated unexpectedly: %s", unchangedPolicy)
		}

		// 2. consent_policy='explicit_required_only' -> checks required ToS box ONLY (not marketing!) & verifies login!
		okBundle := seedAutoRegPlanInExistingTarget(t, ctx, h, userID, projID, tgtID, "Consent Explicit Plan", true, "explicit_required_only", []string{"GET", "POST"}, nil, true)
		okJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, okBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(explicit_required_only): %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce(explicit_required_only) = (%d, %v)", n, err)
		}
		doneOK := waitForJobStatus(t, h.execSvc, okJob.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()
		if doneOK.Status != execution.StatusCompleted {
			t.Fatalf("expected StatusCompleted, got %s", doneOK.Status)
		}
		okDetail, _ := h.execSvc.GetDetail(ctx, userID, okJob.ID)
		if okDetail.Result == nil || okDetail.Result.Outcome != "Passed" {
			t.Fatalf("expected Outcome=Passed with explicit_required_only consent, got %+v", okDetail.Result)
		}
		var okStat string
		_ = h.db.QueryRowContext(ctx, `SELECT registration_status FROM target_accounts WHERE created_by_execution_id = $1::uuid`, okJob.ID).Scan(&okStat)
		if okStat != "login_verified" {
			t.Fatalf("expected login_verified after consent registration, got %q", okStat)
		}
	})

	t.Run("captcha_blocked_invalid_form_and_duplicate_on_dummy_web_app", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()

		const dummyIP = "172.29.0.73"
		startRealDummyWebAppContainer(t, dummyIP)

		var userID, projID, tgtID string
		_ = h.db.QueryRowContext(ctx, `INSERT INTO users (email, full_name, role, account_status) VALUES ('qa-e6t03-neg@sentriq.local', 'QA Neg', 'qa_engineer', 'active') ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name RETURNING id::text`).Scan(&userID)
		_ = h.db.QueryRowContext(ctx, `INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'Neg AutoReg Project') RETURNING id::text`, userID).Scan(&projID)
		_ = h.db.QueryRowContext(ctx, `INSERT INTO project_targets (project_id, name, target_type, web_url, is_private_lab, private_lab_endpoints, authorization_status) VALUES ($1::uuid, 'Dummy Neg Target', 'web_url', 'http://dummy-shop.lab:3000/', TRUE, $2::jsonb, 'declared_authorized') RETURNING id::text`, projID, fmt.Sprintf(`[{"host":"dummy-shop.lab","ip":%q,"port":3000}]`, dummyIP)).Scan(&tgtID)
		_, _ = h.db.ExecContext(ctx, `INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, allow_auto_register, consent_policy, updated_by) VALUES ($1::uuid, '["dummy-shop.lab:3000"]'::jsonb, '["/*"]'::jsonb, '["/logout"]'::jsonb, '["GET","POST"]'::jsonb, TRUE, 'reject_all', $2::uuid)`, tgtID, userID)

		seedExpWithObs := func(obsURL string) string {
			return seedCompletedExplorationObservation(t, ctx, h, userID, projID, tgtID, obsURL)
		}

		// 1. CAPTCHA page -> BLOCKED
		captchaExpID := seedExpWithObs("http://dummy-shop.lab:3000/captcha-gate")
		capBundle := seedAutoRegPlanInExistingTarget(t, ctx, h, userID, projID, tgtID, "Captcha Plan", true, "reject_all", []string{"GET", "POST"}, map[string]any{"exploration_id": captchaExpID}, true)
		capJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, capBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(captcha): %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce(captcha) = (%d, %v)", n, err)
		}
		doneCap := waitForJobStatus(t, h.execSvc, capJob.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()
		if doneCap.Status != execution.StatusCompleted {
			t.Fatalf("captcha expected StatusCompleted (BLOCKED), got %s", doneCap.Status)
		}
		var capStat, capWhy string
		_ = h.db.QueryRowContext(ctx, `SELECT registration_status, COALESCE(blocked_reason,'') FROM target_accounts WHERE created_by_execution_id = $1::uuid`, capJob.ID).Scan(&capStat, &capWhy)
		if capStat != "blocked" || !strings.Contains(strings.ToUpper(capWhy), "CAPTCHA") {
			t.Fatalf("expected CAPTCHA account blocked, got status=%q reason=%q", capStat, capWhy)
		}

		// 2. Invalid form input (username "x" < 3 chars on dummy-web-app /register -> HTTP 400) -> FAILED -> account blocked!
		regExpID := seedExpWithObs("http://dummy-shop.lab:3000/register")
		invBundle := seedAutoRegPlanInExistingTarget(t, ctx, h, userID, projID, tgtID, "Invalid Form Plan", true, "reject_all", []string{"GET", "POST"}, map[string]any{
			"exploration_id":     regExpID,
			"synthetic_username": "x",
		}, true)
		invJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, invBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(invalid): %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce(invalid) = (%d, %v)", n, err)
		}
		doneInv := waitForJobStatus(t, h.execSvc, invJob.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()
		invDet, _ := h.execSvc.GetDetail(ctx, userID, invJob.ID)
		if doneInv.Status != execution.StatusCompleted || invDet.Result == nil || invDet.Result.Outcome != "Failed" {
			t.Fatalf("expected invalid form Outcome=Failed, got status=%s res=%+v", doneInv.Status, invDet.Result)
		}
		var invStat string
		_ = h.db.QueryRowContext(ctx, `SELECT registration_status FROM target_accounts WHERE created_by_execution_id = $1::uuid`, invJob.ID).Scan(&invStat)
		if invStat != "blocked" {
			t.Fatalf("invalid form account must be blocked, got %q", invStat)
		}

		// 3. Duplicate registration on dummy-web-app (existing seeded qa_demo / qa_demo@dummy.lab -> HTTP 409) -> FAILED!
		dupBundle := seedAutoRegPlanInExistingTarget(t, ctx, h, userID, projID, tgtID, "Dup User Plan", true, "reject_all", []string{"GET", "POST"}, map[string]any{
			"exploration_id":     regExpID,
			"synthetic_username": "qa_demo",
			"synthetic_email":    "qa_demo@dummy.lab",
		}, true)
		dupJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, dupBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(dup): %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce(dup) = (%d, %v)", n, err)
		}
		doneDup := waitForJobStatus(t, h.execSvc, dupJob.ID, execution.StatusCompleted, execution.StatusFailed)
		mgr.Wait()
		dupDet, _ := h.execSvc.GetDetail(ctx, userID, dupJob.ID)
		if doneDup.Status != execution.StatusCompleted || dupDet.Result == nil || dupDet.Result.Outcome != "Failed" {
			t.Fatalf("expected duplicate target account Outcome=Failed, got %+v", dupDet.Result)
		}
		var dupStat string
		_ = h.db.QueryRowContext(ctx, `SELECT registration_status FROM target_accounts WHERE created_by_execution_id = $1::uuid`, dupJob.ID).Scan(&dupStat)
		if dupStat != "blocked" {
			t.Fatalf("duplicate rejected account must be marked blocked, got %q", dupStat)
		}
	})

	t.Run("soft_timeout_cancellation_and_cleanup", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		const slowIP = "172.29.0.72"
		startConsentAndSlowLabContainer(t, slowIP)

		var userID, projID, tgtID string
		_ = h.db.QueryRowContext(ctx, `INSERT INTO users (email, full_name, role, account_status) VALUES ('qa-e6t03-to@sentriq.local', 'QA Timeout', 'qa_engineer', 'active') ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name RETURNING id::text`).Scan(&userID)
		_ = h.db.QueryRowContext(ctx, `INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'AutoReg Timeout Project') RETURNING id::text`, userID).Scan(&projID)
		_ = h.db.QueryRowContext(ctx, `INSERT INTO project_targets (project_id, name, target_type, web_url, is_private_lab, private_lab_endpoints, authorization_status) VALUES ($1::uuid, 'Slow Reg Lab', 'web_url', 'http://consent-lab.test:3000/', TRUE, $2::jsonb, 'declared_authorized') RETURNING id::text`, projID, fmt.Sprintf(`[{"host":"consent-lab.test","ip":%q,"port":3000}]`, slowIP)).Scan(&tgtID)
		_, _ = h.db.ExecContext(ctx, `INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, allow_auto_register, consent_policy, updated_by) VALUES ($1::uuid, '["consent-lab.test:3000"]'::jsonb, '["/*"]'::jsonb, '["/logout"]'::jsonb, '["GET","POST"]'::jsonb, TRUE, 'reject_all', $2::uuid)`, tgtID, userID)

		seedCompletedExplorationObservation(t, ctx, h, userID, projID, tgtID, "http://consent-lab.test:3000/slow-reg")

		// Soft timeout test
		toBundle := seedAutoRegPlanInExistingTarget(t, ctx, h, userID, projID, tgtID, "Soft Timeout Reg", true, "reject_all", []string{"GET", "POST"}, map[string]any{
			"timeout_seconds":              float64(30),
			"auto_registration_timeout_ms": float64(1400),
		}, true)
		toJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, toBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(timeout): %v", err)
		}
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce(timeout) = (%d, %v)", n, err)
		}
		doneTO := waitForJobStatus(t, h.execSvc, toJob.ID, execution.StatusTimedOut, execution.StatusFailed)
		mgr.Wait()
		if doneTO.Status != execution.StatusTimedOut {
			t.Fatalf("expected StatusTimedOut, got %s", doneTO.Status)
		}
		var toAcctStat string
		_ = h.db.QueryRowContext(ctx, `SELECT registration_status FROM target_accounts WHERE created_by_execution_id = $1::uuid`, toJob.ID).Scan(&toAcctStat)
		if toAcctStat != "blocked" {
			t.Fatalf("timed out auto_registration account must be blocked, got %q", toAcctStat)
		}

		// Active cancellation test
		cBundle := seedAutoRegPlanInExistingTarget(t, ctx, h, userID, projID, tgtID, "Cancel Reg", true, "reject_all", []string{"GET", "POST"}, map[string]any{
			"timeout_seconds": float64(60),
		}, true)
		cJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: userID}, cBundle.Approval.ID, execution.EnqueueInput{})
		if err != nil {
			t.Fatalf("EnqueueFromApproval(cancel): %v", err)
		}
		h.execSvc.SetRuntimeTerminator(mgr)
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce(cancel) = (%d, %v)", n, err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			cur, gErr := h.execSvc.GetByID(ctx, cJob.ID)
			if gErr == nil && cur.Status == execution.StatusRunning {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if _, err := h.execSvc.Cancel(ctx, execution.ActorContext{UserID: userID}, cJob.ID, execution.CancelInput{Reason: "E6-T03 cancel test"}); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		doneCancel := waitForJobStatus(t, h.execSvc, cJob.ID, execution.StatusCancelled, execution.StatusFailed)
		mgr.Wait()
		if doneCancel.Status != execution.StatusCancelled {
			t.Fatalf("expected StatusCancelled, got %s", doneCancel.Status)
		}
		var canAcctStat string
		_ = h.db.QueryRowContext(ctx, `SELECT registration_status FROM target_accounts WHERE created_by_execution_id = $1::uuid`, cJob.ID).Scan(&canAcctStat)
		if canAcctStat != "blocked" {
			t.Fatalf("cancelled auto_registration account must be blocked, got %q", canAcctStat)
		}

		if cList, err := rt.ListManagedContainers(ctx); err != nil || len(cList) != 0 {
			t.Fatalf("expected 0 managed containers left, got %+v err=%v", cList, err)
		}
		if nList, err := rt.ListExecNetworks(ctx); err != nil || len(nList) != 0 {
			t.Fatalf("expected 0 exec networks left, got %+v err=%v", nList, err)
		}
	})
}
