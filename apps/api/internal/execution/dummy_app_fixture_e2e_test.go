package execution_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

func startRealDummyWebAppContainer(t *testing.T, labIP string) string {
	t.Helper()

	fixtureDir, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "dummy-web-app"))
	if err != nil {
		t.Fatalf("resolve dummy-web-app dir: %v", err)
	}
	binPath := filepath.Join(t.TempDir(), "dummy-web-app")
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, "./cmd/dummy-web-app") //nolint:gosec // static test binary compile
	buildCmd.Dir = fixtureDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOWORK=off")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build dummy-web-app: %v\n%s", bErr, string(out))
	}
	_ = os.Chmod(binPath, 0o755) //nolint:gosec // test container binary

	name := fmt.Sprintf("sentriq-e6t01-lab-%d", time.Now().UnixNano()%1000000)
	runCmd := exec.Command("docker", //nolint:gosec // test container lifecycle
		"run", "-d", "--name", name,
		"--network", runtime.DefaultLabTargetsNetwork, "--ip", labIP,
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
		"--user", "10001:10001", "--pids-limit=128", "--memory=128m",
		"-v", binPath+":/usr/local/bin/dummy-web-app:ro",
		e2eAlpineImage, "/usr/local/bin/dummy-web-app",
	)
	if out, rErr := runCmd.CombinedOutput(); rErr != nil {
		t.Fatalf("start real dummy-web-app container: %v\n%s", rErr, string(out))
	}
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() //nolint:gosec // cleanup
	})

	for i := 0; i < 30; i++ {
		if _, pErr := exec.Command("docker", "exec", name, "nc", "-z", "127.0.0.1", "3000").CombinedOutput(); pErr == nil { //nolint:gosec // readiness check
			return name
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("dummy-web-app container %s failed to listen on :3000", name)
	return name
}

func TestE6T01DummyWebAppProxyMediatedFlowAndDirectBlockE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	const labIP = "172.29.0.61"
	startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	bundle := seedApprovedAutomationPlan(t, ctx, h, "e6t01-proxy")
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
		     exclude_paths = '["/logout"]'::jsonb,
		     allowed_methods = '["GET","POST"]'::jsonb,
		     allow_active_scan = TRUE,
		     max_requests_per_sec = 20
		 WHERE target_id = $1`,
		bundle.TargetID,
	); err != nil {
		t.Fatalf("update target_scopes: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE test_cases SET test_data = '{}'::jsonb WHERE id = $1`, bundle.TestCaseID); err != nil {
		t.Fatalf("update test_cases: %v", err)
	}

	tools := []string{"playwright"}
	params := map[string]any{"timeout_seconds": 60}
	paramsRaw, _ := json.Marshal(params)
	toolsJSON, _ := json.Marshal(tools)

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tgtState, _ := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, bundle.TargetID)
	sc, _ := scRepo.GetForUpdateTx(ctx, tx, bundle.TargetID)
	tcSnaps, _ := h.planRepo.GetTestCasesByPlanTx(ctx, tx, bundle.ProjectID, bundle.PlanID)

	snapRes, _, err := plan.BuildCanonicalSnapshot(bundle.ProjectID, bundle.PlanID, 1, plan.ModuleAutomation, plan.ScanModeFunctional, tools, params, tgtState.Target, sc, tcSnaps)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE test_plans SET module = $1, scan_mode = $2, tools = $3::jsonb, parameters = $4::jsonb, plan_hash = $5 WHERE id = $6`,
		plan.ModuleAutomation, plan.ScanModeFunctional, string(toolsJSON), string(paramsRaw), snapRes.PlanHash, bundle.PlanID,
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update test_plans: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("invalidate initial approval: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, reqApp.ID, reqApp.PlanHash, "E6-T01 dummy app approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}

	mgr, secDir, workDir := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		tcID := spec.Scenarios[0].TestCaseID
		script := fmt.Sprintf(`
set -eu
# 1. Direct connections to lab target and external internet MUST fail.
if nc -z -w 1 %s 3000 >/dev/null 2>&1; then exit 21; fi
if nc -z -w 1 1.1.1.1 80 >/dev/null 2>&1; then exit 22; fi

# 2. Proxy-mediated connections to dummy-web-app routes MUST succeed without external internet.
cred=$(cat /work/secrets/proxy.token)
home_html=$(http_proxy="$HTTP_PROXY" wget -qO- -Y on -T 10 --header="Proxy-Authorization: Bearer $cred" http://dummy-shop.lab:3000/)
echo "$home_html" | grep -q 'data-testid="home-page"'

cap_html=$(http_proxy="$HTTP_PROXY" wget -qO- -Y on -T 10 --header="Proxy-Authorization: Bearer $cred" http://dummy-shop.lab:3000/captcha-gate)
echo "$cap_html" | grep -q 'data-testid="mock-captcha"'

sec_html=$(http_proxy="$HTTP_PROXY" wget -qO- -Y on -T 10 --header="Proxy-Authorization: Bearer $cred" "http://dummy-shop.lab:3000/security-lab/reflect?q=SENTRIQ_E6T01_PROBE")
echo "$sec_html" | grep -q 'SENTRIQ_E6T01_PROBE'

cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 180,
  "metrics": {"passed": 1, "failed": 0},
  "items": [{
    "test_case_id": %q,
    "scenario_code": "TC-E6T01-DUMMY",
    "status": "PASS",
    "actual_result": "Reached dummy-web-app through approved egress proxy only",
    "expected_result": "Home, CAPTCHA mock, and security probe reachable via proxy",
    "assertion_summary": {"passed": 1},
    "steps": [{"step_index":1,"action":"goto","target_locator":"/","status":"PASS","actual_output":"ok","duration_ms":40}]
  }],
  "artifacts": []
}
EOF
`, labIP, spec.ExecutionID, tcID)
		return []string{"/bin/sh", "-eu", "-c", script}
	})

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
		t.Fatal("expected execution_jobs.target_contacted = true after proxy-mediated dummy-web-app request")
	}
	if cList, err := rt.ListManagedContainers(ctx); err != nil || len(cList) != 0 {
		t.Fatalf("expected 0 managed containers left, got %+v err=%v", cList, err)
	}
	if nList, err := rt.ListExecNetworks(ctx); err != nil || len(nList) != 0 {
		t.Fatalf("expected 0 exec networks left, got %+v err=%v", nList, err)
	}
	if entries, _ := os.ReadDir(secDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover secret dirs, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover work dirs, got %d", len(entries))
	}
}
