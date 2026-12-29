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
	"path/filepath"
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

func startVulnerableLabContainer(t *testing.T, labIP string) {
	t.Helper()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "vuln-lab")
	src := `package main

import (
	"fmt"
	"log"
	"net/http"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<html><body><h1>SENTRIQ Lab</h1><a href=\"/search?q=hello\">Search</a><form action=\"/search\" method=\"GET\"><input name=\"q\"><button type=\"submit\">Go</button></form></body></html>")
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			w.WriteHeader(http.StatusOK)
			return
		}
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Intentionally vulnerable reflected marker for authorized disposable lab testing ONLY.
		_, _ = fmt.Fprintf(w, "<html><body><p>Results for: %s</p></body></html>", q)
	})
	log.Fatal(http.ListenAndServe("0.0.0.0:3000", mux))
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write vuln lab src: %v", err)
	}
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, srcPath) //nolint:gosec // local test binary
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build vuln lab: %v\n%s", err, string(out))
	}
	_ = os.Chmod(binPath, 0o755) //nolint:gosec // container mount exec

	name := fmt.Sprintf("sentriq-vuln-lab-%d", time.Now().UnixNano()%1000000)
	runCmd := exec.Command("docker", //nolint:gosec // isolated test container
		"run", "-d", "--name", name,
		"--network", runtime.DefaultLabTargetsNetwork, "--ip", labIP,
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
		"--user", "10001:10001",
		"-v", binPath+":/usr/local/bin/vuln-lab:ro",
		e2eAlpineImage, "/usr/local/bin/vuln-lab",
	)
	if out, err := runCmd.CombinedOutput(); err != nil {
		t.Fatalf("start vuln lab: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() //nolint:gosec // cleanup
	})
	for i := 0; i < 30; i++ {
		if _, err := exec.Command("docker", "exec", name, "nc", "-z", "127.0.0.1", "3000").CombinedOutput(); err == nil { //nolint:gosec // probe
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("vuln lab %s failed to listen on :3000", name)
}

func newSafeActiveDockerManager(t *testing.T, rt runtime.ExecIsolationRuntime, h *execHarness) (*execution.Manager, string, string) {
	t.Helper()
	lockPath := filepath.Join("..", "..", "..", "..", "deploy", "images.lock")
	locked, err := execution.LoadLockedImageDigests(lockPath)
	if err != nil {
		t.Fatalf("LoadLockedImageDigests: %v", err)
	}
	masterRaw := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(masterRaw)
	vault, err := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}
	secretsDir := t.TempDir()
	workDir, err := os.MkdirTemp("", "sqe-sa-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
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
		EgressProxyImage:      "sentriq/egress-proxy:0.1.0@" + locked["egress_proxy"],
		CommandBuilder:        execution.DefaultCommandBuilder,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 250 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      1,
		LightConcurrency:      2,
		StopTimeout:           5 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerZAP:             "sentriq/security-zap:0.1.0@" + locked["security_zap"],
			execution.WorkerZAPActiveImageKey: "sentriq/security-zap-active:0.1.0@" + locked["security_zap_active"],
			execution.WorkerNuclei:          "sentriq/security-nuclei:0.1.0@" + locked["security_nuclei"],
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr, secretsDir, workDir
}

func seedSafeActiveJob(t *testing.T, ctx context.Context, h *execHarness, suffix, labIP, tool string, timeoutSec int, extraParams map[string]any) (seededPlanBundle, execution.Job) {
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
		        allowed_methods = '["GET","HEAD","OPTIONS"]'::jsonb,
		        allow_active_scan = TRUE,
		        max_crawl_depth = 2,
		        max_requests_per_sec = 5
		  WHERE target_id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}
	params := map[string]any{
		"timeout_seconds":   float64(timeoutSec),
		"scan_mode":         plan.ScanModeActive,
		"active_profile":    "safe_active",
		"allow_destructive": false,
		"seed_urls":         []string{"http://dummy-shop.lab:3000/", "http://dummy-shop.lab:3000/search?q=test"},
	}
	for k, v := range extraParams {
		params[k] = v
	}
	tools := []string{tool}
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

	snapRes, _, err := plan.BuildCanonicalSnapshot(bundle.ProjectID, bundle.PlanID, 1, plan.ModuleSecurity, plan.ScanModeActive, tools, params, tgtState.Target, sc, tcSnaps)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE test_plans SET module = $1, scan_mode = $2, tools = $3::jsonb, parameters = $4::jsonb, plan_hash = $5 WHERE id = $6`,
		plan.ModuleSecurity, plan.ScanModeActive, string(toolsJSON), string(paramsRaw), snapRes.PlanHash, bundle.PlanID,
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update test_plans: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("invalidate old approval: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit plan: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "Wave 3C SAFE_ACTIVE Manager E2E")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	return bundle, job
}

func waitForJobStatusTimeout(t *testing.T, svc *execution.Service, jobID string, timeout time.Duration, wantStatuses ...string) execution.Job {
	t.Helper()
	deadline := time.Now().Add(timeout)
	wantMap := make(map[string]struct{}, len(wantStatuses))
	for _, st := range wantStatuses {
		wantMap[st] = struct{}{}
	}
	var last execution.Job
	for time.Now().Before(deadline) {
		j, err := svc.GetByID(context.Background(), jobID)
		if err == nil {
			last = j
			if _, ok := wantMap[j.Status]; ok {
				return j
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	fcStr, errStr := "<nil>", "<nil>"
	if last.FailureClassification != nil {
		fcStr = *last.FailureClassification
	}
	if last.ErrorMessage != nil {
		errStr = *last.ErrorMessage
	}
	t.Fatalf("timed out after %s waiting for job %s to reach %v (status=%s failClass=%s err=%s)", timeout, jobID, wantStatuses, last.Status, fcStr, errStr)
	return execution.Job{}
}

func TestSafeActiveManagerE2E_NucleiAndZAPWithCancelAndAudit(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, _, _ = setupIngestionService(t, h)

	const labIP = "172.29.0.81"
	startVulnerableLabContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 360*time.Second)
	defer cancel()

	mgr, secDir, workDir := newSafeActiveDockerManager(t, rt, h)

	// 1. Nuclei SAFE_ACTIVE full Manager lifecycle -> DB findings + evidence + audit + cleanup.
	t.Run("nuclei_safe_active_full_manager", func(t *testing.T) {
		bundle, job := seedSafeActiveJob(t, ctx, h, "w3c-nuc-sa", labIP, "nuclei", 120, map[string]any{
			"concurrency": float64(2),
		})
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce nuclei = (%d, %v)", n, err)
		}
		done := waitForJobStatusTimeout(t, h.execSvc, job.ID, 150*time.Second, execution.StatusCompleted, execution.StatusFailed, execution.StatusTimedOut)
		mgr.Wait()
		if done.Status != execution.StatusCompleted {
			msg := "<nil>"
			if done.ErrorMessage != nil {
				msg = *done.ErrorMessage
			}
			t.Fatalf("nuclei safe_active job status=%s err=%s", done.Status, msg)
		}
		if !done.TargetContacted {
			t.Fatal("expected target_contacted=true for nuclei safe_active")
		}
		var resID string
		var evCnt, findCnt, badConf, auditCnt int
		if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM execution_results WHERE execution_job_id = $1::uuid`, job.ID).Scan(&resID); err != nil {
			t.Fatalf("execution_results query: %v", err)
		}
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE execution_result_id = $1::uuid AND evidence_type = 'nuclei_jsonl'`, resID).Scan(&evCnt)
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND tool_source = 'nuclei'`, bundle.ProjectID, resID).Scan(&findCnt)
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE execution_result_id = $1::uuid AND confidence = 'Confirmed'`, resID).Scan(&badConf)
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid`, bundle.ProjectID).Scan(&auditCnt)
		if evCnt < 1 || findCnt < 1 || badConf > 0 || auditCnt < 1 {
			t.Fatalf("nuclei safe_active invariants failed: ev=%d findings=%d confirmed=%d audit=%d", evCnt, findCnt, badConf, auditCnt)
		}
		if ents, _ := os.ReadDir(secDir); len(ents) != 0 {
			t.Fatalf("leaked secret dirs after nuclei: %d", len(ents))
		}
		if ents, _ := os.ReadDir(workDir); len(ents) != 0 {
			t.Fatalf("leaked work dirs after nuclei: %d", len(ents))
		}
		t.Logf("MANAGER_NUCLEI_SAFE_ACTIVE_OK findings=%d evidence=%d audit=%d target_contacted=%v", findCnt, evCnt, auditCnt, done.TargetContacted)
	})

	// 2. ZAP SAFE_ACTIVE full Manager lifecycle -> DB findings + evidence + audit + cleanup.
	t.Run("zap_safe_active_full_manager", func(t *testing.T) {
		bundle, job := seedSafeActiveJob(t, ctx, h, "w3c-zap-sa", labIP, "zap", 180, map[string]any{
			"max_duration_mins": float64(2),
		})
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce zap = (%d, %v)", n, err)
		}
		done := waitForJobStatusTimeout(t, h.execSvc, job.ID, 150*time.Second, execution.StatusCompleted, execution.StatusFailed, execution.StatusTimedOut)
		mgr.Wait()
		if done.Status != execution.StatusCompleted {
			msg := "<nil>"
			if done.ErrorMessage != nil {
				msg = *done.ErrorMessage
			}
			t.Fatalf("zap safe_active job status=%s err=%s", done.Status, msg)
		}
		if !done.TargetContacted {
			t.Fatal("expected target_contacted=true for zap safe_active")
		}
		var resID string
		var evCnt, findCnt, badConf, auditCnt int
		if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM execution_results WHERE execution_job_id = $1::uuid`, job.ID).Scan(&resID); err != nil {
			t.Fatalf("execution_results query: %v", err)
		}
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE execution_result_id = $1::uuid AND evidence_type = 'zap_report'`, resID).Scan(&evCnt)
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid AND execution_result_id = $2::uuid AND tool_source = 'zap'`, bundle.ProjectID, resID).Scan(&findCnt)
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE execution_result_id = $1::uuid AND confidence = 'Confirmed'`, resID).Scan(&badConf)
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid`, bundle.ProjectID).Scan(&auditCnt)
		if evCnt < 1 || findCnt < 1 || badConf > 0 || auditCnt < 1 {
			t.Fatalf("zap safe_active invariants failed: ev=%d findings=%d confirmed=%d audit=%d", evCnt, findCnt, badConf, auditCnt)
		}
		if ents, _ := os.ReadDir(secDir); len(ents) != 0 {
			t.Fatalf("leaked secret dirs after zap: %d", len(ents))
		}
		if ents, _ := os.ReadDir(workDir); len(ents) != 0 {
			t.Fatalf("leaked work dirs after zap: %d", len(ents))
		}
		t.Logf("MANAGER_ZAP_SAFE_ACTIVE_OK findings=%d evidence=%d audit=%d target_contacted=%v", findCnt, evCnt, auditCnt, done.TargetContacted)
	})

	// 3. ZAP SAFE_ACTIVE cancellation via Manager -> Cancelled + container/network/secret cleanup + audit.
	t.Run("zap_safe_active_cancel_and_cleanup", func(t *testing.T) {
		bundle, job := seedSafeActiveJob(t, ctx, h, "w3c-zap-cancel", labIP, "zap", 180, map[string]any{
			"max_duration_mins": float64(2),
		})
		if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
			t.Fatalf("StepOnce zap cancel = (%d, %v)", n, err)
		}
		waitForJobStatus(t, h.execSvc, job.ID, execution.StatusRunning)
		cancelled, err := h.execSvc.Cancel(ctx, execution.ActorContext{UserID: bundle.UserID}, job.ID, execution.CancelInput{})
		if err != nil || cancelled.Status != execution.StatusCancelled {
			t.Fatalf("Cancel zap safe_active failed: job=%+v err=%v", cancelled, err)
		}
		mgr.Wait()
		if ents, _ := os.ReadDir(secDir); len(ents) != 0 {
			t.Fatalf("leaked secret dirs after cancel: %d", len(ents))
		}
		if ents, _ := os.ReadDir(workDir); len(ents) != 0 {
			t.Fatalf("leaked work dirs after cancel: %d", len(ents))
		}
		var cancelAudit int
		_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND event_type LIKE '%cancel%'`, bundle.ProjectID).Scan(&cancelAudit)
		if cancelAudit < 1 {
			t.Fatalf("expected cancel audit log entry, got %d", cancelAudit)
		}
		t.Logf("MANAGER_ZAP_SAFE_ACTIVE_CANCEL_OK cancel_audit=%d", cancelAudit)
	})
}
