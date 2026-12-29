package execution_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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

const (
	e2eWorkerBaseImage  = "sentriq/worker-base:0.1.0@sha256:e04d72451aaa8ab7e064cb418d6411cf13a38c9104921bd7dc7cee868aa9aae7"
	e2eEgressProxyImage = "sentriq/egress-proxy:0.1.0@sha256:5d3c639f429d5960191732d1a1e7d3cffe344d5391198d813cb24e4276dd4e8a"
	e2eAlpineImage      = "docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
)

var (
	labIPAllocMu  sync.Mutex
	claimedLabIPs = map[string]struct{}{}
)

// allocateUnusedLabIP inspects sentriq-lab-targets and selects a free IPv4 address
// that does not collide with pre-existing containers (e.g., sentriq-orch-lab-219404)
// or concurrent in-process test claims.
func allocateUnusedLabIP(t *testing.T) string {
	t.Helper()
	labIPAllocMu.Lock()
	defer labIPAllocMu.Unlock()

	netOut, err := exec.Command("docker", "network", "inspect", runtime.DefaultLabTargetsNetwork,
		"--format", "{{range .IPAM.Config}}{{.Subnet}} {{.Gateway}}{{end}}").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect %s subnet: %v\n%s", runtime.DefaultLabTargetsNetwork, err, string(netOut))
	}
	fields := strings.Fields(strings.TrimSpace(string(netOut)))
	if len(fields) < 1 {
		t.Fatalf("missing subnet for %s: %q", runtime.DefaultLabTargetsNetwork, string(netOut))
	}
	prefix, err := netip.ParsePrefix(fields[0])
	if err != nil || !prefix.Addr().Is4() {
		t.Fatalf("invalid IPv4 subnet %q for %s: %v", fields[0], runtime.DefaultLabTargetsNetwork, err)
	}
	used := map[string]struct{}{}
	if len(fields) >= 2 {
		used[fields[1]] = struct{}{}
	}
	usedOut, err := exec.Command("docker", "network", "inspect", runtime.DefaultLabTargetsNetwork,
		"--format", "{{range $id,$c := .Containers}}{{$c.IPv4Address}} {{end}}").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect %s containers: %v\n%s", runtime.DefaultLabTargetsNetwork, err, string(usedOut))
	}
	for _, entry := range strings.Fields(strings.TrimSpace(string(usedOut))) {
		ipPart, _, _ := strings.Cut(entry, "/")
		if ipPart != "" {
			used[ipPart] = struct{}{}
		}
	}
	for ip := range claimedLabIPs {
		used[ip] = struct{}{}
	}

	baseOct := prefix.Addr().As4()
	tryOctet := func(last byte) (string, bool) {
		addr := netip.AddrFrom4([4]byte{baseOct[0], baseOct[1], baseOct[2], last})
		if !prefix.Contains(addr) {
			return "", false
		}
		s := addr.String()
		if _, busy := used[s]; busy {
			return "", false
		}
		return s, true
	}
	for last := 60; last <= 250; last++ {
		if ip, ok := tryOctet(byte(last)); ok {
			claimedLabIPs[ip] = struct{}{}
			t.Cleanup(func() {
				labIPAllocMu.Lock()
				delete(claimedLabIPs, ip)
				labIPAllocMu.Unlock()
			})
			return ip
		}
	}
	for last := 2; last < 60; last++ {
		if ip, ok := tryOctet(byte(last)); ok {
			claimedLabIPs[ip] = struct{}{}
			t.Cleanup(func() {
				labIPAllocMu.Lock()
				delete(claimedLabIPs, ip)
				labIPAllocMu.Unlock()
			})
			return ip
		}
	}
	t.Fatalf("no unused IPv4 addresses available in %s (%s)", runtime.DefaultLabTargetsNetwork, prefix.String())
	return ""
}

func requireOrchestratorDockerSetupForDB(t *testing.T, db *sql.DB) *runtime.DockerRuntime {
	t.Helper()
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}
	scopeCtx, scopeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scopeCancel()
	ownerScope, err := runtime.ResolveDBScopeFromSQL(scopeCtx, db, "")
	if err != nil {
		t.Fatalf("ResolveDBScopeFromSQL: %v", err)
	}
	ownerInst, err := runtime.GenerateInstanceID("mgr-e2e")
	if err != nil {
		t.Fatalf("GenerateInstanceID: %v", err)
	}
	rt, err := runtime.NewDockerRuntime(runtime.DockerRuntimeConfig{
		AllowedInternalNetwork: runtime.DefaultWorkerInternalNetwork,
		OwnerDBScope:           ownerScope,
		OwnerInstanceID:        ownerInst,
	})
	if err != nil {
		t.Skipf("NewDockerRuntime unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if pErr := rt.Ping(ctx); pErr != nil {
		_ = rt.Close()
		t.Skipf("Docker daemon ping unavailable: %v", pErr)
	}
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func startDummyLabHTTPContainer(t *testing.T, labIP string) {
	t.Helper()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "dummy-lab")
	src := `package main

import (
	"fmt"
	"log"
	"net/http"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "lab-ok")
	})
	log.Fatal(http.ListenAndServe("0.0.0.0:3000", mux))
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write dummy lab source: %v", err)
	}
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, srcPath) //nolint:gosec // static test binary compile
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build dummy lab binary: %v\n%s", err, string(out))
	}
	_ = os.Chmod(binPath, 0o755) //nolint:gosec // executable mounted into lab container

	name := fmt.Sprintf("sentriq-orch-lab-%d", time.Now().UnixNano()%1000000)
	runCmd := exec.Command("docker", //nolint:gosec // static test container setup
		"run", "-d", "--name", name,
		"--network", runtime.DefaultLabTargetsNetwork, "--ip", labIP,
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
		"--user", "10001:10001",
		"-v", binPath+":/usr/local/bin/dummy-lab:ro",
		e2eAlpineImage, "/usr/local/bin/dummy-lab",
	)
	if out, err := runCmd.CombinedOutput(); err != nil {
		t.Fatalf("start dummy lab container: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() //nolint:gosec // cleanup
	})

	for i := 0; i < 30; i++ {
		if _, err := exec.Command("docker", "exec", name, "nc", "-z", "127.0.0.1", "3000").CombinedOutput(); err == nil { //nolint:gosec // readiness probe
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("dummy lab container %s failed to listen on :3000", name)
}

func seedApprovedJobForManager(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	suffix string,
	module string,
	tool string,
	timeoutSec int,
	labIP string,
) (seededPlanBundle, execution.Job) {
	t.Helper()

	bundle := seedApprovedAutomationPlan(t, ctx, h, suffix)
	if labIP != "" {
		endpointsJSON, _ := json.Marshal([]map[string]any{
			{"host": "dummy-shop.lab", "ip": labIP, "port": 3000},
		})
		if _, err := h.db.ExecContext(ctx,
			`UPDATE project_targets
			 SET web_url = 'http://dummy-shop.lab:3000/ok', is_private_lab = TRUE, private_lab_endpoints = $1::jsonb
			 WHERE id = $2`,
			string(endpointsJSON), bundle.TargetID,
		); err != nil {
			t.Fatalf("update project_targets private lab: %v", err)
		}
		if _, err := h.db.ExecContext(ctx,
			`UPDATE target_scopes
			 SET allowed_hosts = '["dummy-shop.lab:3000"]'::jsonb,
			     include_paths = '["/ok","/"]'::jsonb,
			     exclude_paths = '["/admin"]'::jsonb,
			     allowed_methods = '["GET","POST"]'::jsonb,
			     allow_active_scan = TRUE,
			     max_requests_per_sec = 20
			 WHERE target_id = $1`,
			bundle.TargetID,
		); err != nil {
			t.Fatalf("update target_scopes private lab: %v", err)
		}
	} else {
		if _, err := h.db.ExecContext(ctx,
			`UPDATE project_targets
			 SET web_url = 'http://example.com/', is_private_lab = FALSE, private_lab_endpoints = '[]'::jsonb
			 WHERE id = $1`,
			bundle.TargetID,
		); err != nil {
			t.Fatalf("update project_targets public: %v", err)
		}
		if _, err := h.db.ExecContext(ctx,
			`UPDATE target_scopes
			 SET allowed_hosts = '["example.com"]'::jsonb,
			     include_paths = '["/"]'::jsonb,
			     exclude_paths = '["/admin"]'::jsonb,
			     allowed_methods = '["GET","POST"]'::jsonb,
			     allow_active_scan = TRUE,
			     max_requests_per_sec = 20
			 WHERE target_id = $1`,
			bundle.TargetID,
		); err != nil {
			t.Fatalf("update target_scopes public: %v", err)
		}
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE test_cases SET test_data = '{}'::jsonb WHERE id = $1`,
		bundle.TestCaseID,
	); err != nil {
		t.Fatalf("update test_case test_data: %v", err)
	}

	tools := []string{tool}
	scanMode := plan.ScanModeFunctional
	if module == plan.ModuleSecurity {
		scanMode = plan.ScanModeActive
	}
	params := map[string]any{"timeout_seconds": timeoutSec}
	paramsRaw, _ := json.Marshal(params)
	toolsJSON, _ := json.Marshal(tools)

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin rebuild tx: %v", err)
	}
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tgtState, _ := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, bundle.TargetID)
	sc, _ := scRepo.GetForUpdateTx(ctx, tx, bundle.TargetID)
	tcSnaps, _ := h.planRepo.GetTestCasesByPlanTx(ctx, tx, bundle.ProjectID, bundle.PlanID)

	snapRes, _, err := plan.BuildCanonicalSnapshot(bundle.ProjectID, bundle.PlanID, 1, module, scanMode, tools, params, tgtState.Target, sc, tcSnaps)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE test_plans SET module = $1, scan_mode = $2, tools = $3::jsonb, parameters = $4::jsonb, plan_hash = $5 WHERE id = $6`,
		module, scanMode, string(toolsJSON), string(paramsRaw), snapRes.PlanHash, bundle.PlanID,
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update test_plans: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`, bundle.Approval.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("invalidate initial approval: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit rebuild tx: %v", err)
	}

	req, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, req.ID, req.PlanHash, "E5-T02-B E2E approved")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	bundle.Approval = app
	return bundle, job
}

func testWorkerUserFromProcess() string {
	if uid := os.Getuid(); uid > 0 {
		return fmt.Sprintf("%d:%d", uid, os.Getgid())
	}
	return runtime.DefaultNonRootUser
}

func newTestManagerForE2E(
	t *testing.T,
	h *execHarness,
	rt runtime.ExecIsolationRuntime,
	heavyCap int,
	lightCap int,
	cmdBuilder func(execution.JobSpec) []string,
) (*execution.Manager, string, string) {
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
	workDir, err := os.MkdirTemp("", "sqe-*")
	if err != nil {
		t.Fatalf("MkdirTemp workDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })
	mat, err := execution.NewFileSecretMaterializer(secretsDir, vault, h.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	orch, err := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, mat, execution.WithDispatchClock(h.clock.Now))
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator: %v", err)
	}
	var mgrID, dbScope string
	if scoped, ok := rt.(interface {
		OwnerDBScope() string
		OwnerInstanceID() string
	}); ok {
		dbScope = scoped.OwnerDBScope()
		mgrID = scoped.OwnerInstanceID()
	}
	mgr, err := execution.NewManager(h.execSvc, h.execRepo, orch, rt, execution.ManagerConfig{
		ManagerID:             mgrID,
		DBScope:               dbScope,
		WorkDir:               workDir,
		WorkerUser:            testWorkerUserFromProcess(),
		EgressProxyImage:      e2eEgressProxyImage,
		CommandBuilder:        cmdBuilder,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 100 * time.Millisecond,
		OrphanReapInterval:    30 * time.Second,
		HeavyConcurrency:      heavyCap,
		LightConcurrency:      lightCap,
		StopTimeout:           2 * time.Second,
		WorkerImages: map[string]string{
			execution.WorkerPlaywright:  e2eWorkerBaseImage,
			execution.WorkerZAP:         e2eWorkerBaseImage,
			execution.WorkerNuclei:      e2eWorkerBaseImage,
			execution.WorkerSourceAudit: e2eWorkerBaseImage,
			"pdf_renderer":              e2eWorkerBaseImage,
		},
	}, logger)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr, secretsDir, workDir
}

func waitForJobStatus(t *testing.T, svc *execution.Service, jobID string, wantStatuses ...string) execution.Job {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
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
		time.Sleep(150 * time.Millisecond)
	}
	fcStr, errStr := "<nil>", "<nil>"
	if last.FailureClassification != nil {
		fcStr = *last.FailureClassification
	}
	if last.ErrorMessage != nil {
		errStr = *last.ErrorMessage
	}
	t.Fatalf("timed out waiting for job %s to reach %v (status=%s failClass=%s err=%s)", jobID, wantStatuses, last.Status, fcStr, errStr)
	return execution.Job{}
}

func TestOrchestratorRealDockerE2EFullLifecycleAndIsolation(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	svc, _, blobStore, _ := setupIngestionService(t, h)
	_ = svc

	labIP := allocateUnusedLabIP(t)
	startDummyLabHTTPContainer(t, labIP)

	// Start a real Control Plane HTTP server on localhost to verify workers CANNOT reach :controlPort.
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer cpSrv.Close()
	parsedCP, _ := url.Parse(cpSrv.URL)
	cpPort := parsedCP.Port()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	bundle, job := seedApprovedJobForManager(t, ctx, h, "full", plan.ModuleAutomation, "playwright", 60, labIP)

	mgr, secretsDir, workDir := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		tcID := spec.Scenarios[0].TestCaseID
		script := fmt.Sprintf(`
set -eu
test -r /work/spec.json
test -r /work/secrets/proxy.token
test ! -S /var/run/docker.sock

# Verify proxy.token is 0400 and credential is NOT leaked in env.
mode=$(stat -c %%a /work/secrets/proxy.token)
test "$mode" = "400"
! env | grep -q "proxy.token"
! echo "$HTTP_PROXY" | grep -q "@"

# Verify direct egress, direct lab IP, host Control Plane port, PostgreSQL, and external DNS all FAIL.
if nslookup example.com >/dev/null 2>&1; then exit 21; fi
if nc -z -w 1 1.1.1.1 80 >/dev/null 2>&1; then exit 22; fi
if nc -z -w 1 %s 3000 >/dev/null 2>&1; then exit 23; fi
if nc -z -w 1 127.0.0.1 %s >/dev/null 2>&1; then exit 24; fi
if nc -z -w 1 172.28.0.1 %s >/dev/null 2>&1; then exit 25; fi
if nc -z -w 1 172.28.0.1 5433 >/dev/null 2>&1; then exit 26; fi

# Emit real heartbeat marker and let host pollHeartbeatLoop observe it.
printf '{"timestamp":"%%s","phase":"running"}' "$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)" > /work/out/heartbeat.json
sleep 1

# Access approved private lab strictly through Egress Proxy, and verify out-of-scope public host is denied (403).
cred=$(cat /work/secrets/proxy.token)
lab_resp=$( { printf "GET http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %%s\r\nConnection: close\r\n\r\n" "$cred"; sleep 1; } | nc -w 4 sentriq-egress-proxy 3128 )
echo "$lab_resp" | grep -q "200 OK"
echo "$lab_resp" | grep -q "lab-ok"

denied_resp=$( { printf "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Bearer %%s\r\nConnection: close\r\n\r\n" "$cred"; sleep 1; } | nc -w 4 sentriq-egress-proxy 3128 )
echo "$denied_resp" | grep -q "403 Forbidden"

# Write PNG evidence + worker-result.v1 JSON into /work/out.
mkdir -p /work/out/screenshots
printf '\211PNG\r\n\032\nTESTPINGDATA' > /work/out/screenshots/step-1.png
cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 1200,
  "metrics": {"passed": 1, "failed": 0},
  "items": [{
    "test_case_id": %q,
    "scenario_code": "TC-ORCH-full",
    "status": "PASS",
    "actual_result": "Reached dummy-shop.lab and example.com via egress proxy",
    "expected_result": "lab-ok",
    "assertion_summary": {"passed": 1},
    "steps": [{
      "step_index": 1,
      "action": "goto",
      "target_locator": "/ok",
      "status": "PASS",
      "actual_output": "lab-ok",
      "screenshot_relative_path": "screenshots/step-1.png",
      "duration_ms": 200
    }]
  }],
  "artifacts": [{
    "evidence_type": "screenshot",
    "relative_path": "screenshots/step-1.png",
    "mime_type": "image/png"
  }]
}
EOF
`, labIP, cpPort, cpPort, spec.ExecutionID, tcID)
		return []string{"/bin/sh", "-eu", "-c", script}
	})

	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v), want (1, nil)", n, err)
	}
	doneJob := waitForJobStatus(t, h.execSvc, job.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()

	if doneJob.Status != execution.StatusCompleted {
		fc, msg := "<nil>", "<nil>"
		if doneJob.FailureClassification != nil {
			fc = *doneJob.FailureClassification
		}
		if doneJob.ErrorMessage != nil {
			msg = *doneJob.ErrorMessage
		}
		t.Fatalf("expected StatusCompleted, got status=%s failClass=%s err=%s", doneJob.Status, fc, msg)
	}
	if !doneJob.TargetContacted {
		t.Fatal("expected TargetContacted=true after proxy target access")
	}
	if doneJob.LastHeartbeatAt == nil {
		t.Fatal("expected LastHeartbeatAt persisted from /work/out/heartbeat.json")
	}

	// Verify result and evidence stored in PostgreSQL and BlobStore.
	det, err := h.execSvc.GetDetail(ctx, bundle.UserID, job.ID)
	if err != nil || det.Result == nil || det.Result.Outcome != "Passed" {
		t.Fatalf("expected persisted Passed execution_result, got det=%+v err=%v", det, err)
	}
	var storagePath, shaDigest string
	if err := h.db.QueryRowContext(ctx, `SELECT storage_path, sha256_digest FROM evidence WHERE execution_result_id = $1`, det.Result.ID).Scan(&storagePath, &shaDigest); err != nil {
		t.Fatalf("query persisted evidence row: %v", err)
	}
	rc, _, err := blobStore.OpenVerified(ctx, storagePath, shaDigest)
	if err != nil {
		t.Fatalf("BlobStore.OpenVerified(%s): %v", storagePath, err)
	}
	evBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !strings.HasPrefix(string(evBytes), "\x89PNG") {
		t.Fatalf("unexpected evidence blob bytes: %x", evBytes)
	}

	// Verify 0 leftover containers, networks, secret dirs, and work dirs, and valid audit hash chain.
	if cList, err := rt.ListManagedContainers(ctx); err != nil || len(cList) != 0 {
		t.Fatalf("expected 0 managed containers left, got %+v err=%v", cList, err)
	}
	if nList, err := rt.ListExecNetworks(ctx); err != nil || len(nList) != 0 {
		t.Fatalf("expected 0 exec networks left, got %+v err=%v", nList, err)
	}
	if entries, _ := os.ReadDir(secretsDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover secret dirs, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover work dirs, got %d", len(entries))
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}

	// Verify real public internet target via per-execution Egress Proxy DNS resolution & IP pinning.
	_, pubJob := seedApprovedJobForManager(t, ctx, h, "public", plan.ModuleAutomation, "playwright", 60, "")
	pubMgr, pubSecretsDir, pubWorkDir := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		tcID := spec.Scenarios[0].TestCaseID
		script := fmt.Sprintf(`
set -eu
if getent hosts example.com >/dev/null 2>&1; then exit 21; fi
if nc -z -w 1 1.1.1.1 80 >/dev/null 2>&1; then exit 22; fi
cred=$(cat /work/secrets/proxy.token)
pub_resp=$(http_proxy="$HTTP_PROXY" wget -qO- -Y on -T 15 --header="Proxy-Authorization: Bearer $cred" http://example.com/)
echo "$pub_resp" | grep -q "Example Domain"
cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 500,
  "metrics": {"passed": 1, "failed": 0},
  "items": [{
    "test_case_id": %q,
    "scenario_code": "TC-ORCH-pub",
    "status": "PASS",
    "actual_result": "Reached example.com through per-execution egress proxy",
    "expected_result": "Example Domain",
    "assertion_summary": {"passed": 1},
    "steps": [{"step_index":1,"action":"goto","target_locator":"/","status":"PASS","actual_output":"Example Domain","duration_ms":200}]
  }],
  "artifacts": []
}
EOF
`, spec.ExecutionID, tcID)
		return []string{"/bin/sh", "-eu", "-c", script}
	})
	if n, err := pubMgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("public StepOnce = (%d, %v), want (1, nil)", n, err)
	}
	donePub := waitForJobStatus(t, h.execSvc, pubJob.ID, execution.StatusCompleted, execution.StatusFailed)
	pubMgr.Wait()
	if donePub.Status != execution.StatusCompleted || !donePub.TargetContacted {
		t.Fatalf("expected public job Completed with TargetContacted=true, got %+v", donePub)
	}
	if entries, _ := os.ReadDir(pubSecretsDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover pub secret dirs, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(pubWorkDir); len(entries) != 0 {
		t.Fatalf("expected 0 leftover pub work dirs, got %d", len(entries))
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("VerifyChain after public run: %v", err)
	}
}

func TestOrchestratorConcurrentDualWorkersIsolationAndSemaphores(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	labIP := allocateUnusedLabIP(t)
	startDummyLabHTTPContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Seed 2 light (nuclei) jobs -> must run concurrently (LightConcurrency=2) in isolated networks!
	bundleDualA, jobA := seedApprovedJobForManager(t, ctx, h, "dual-a", plan.ModuleSecurity, "nuclei", 60, labIP)
	bundleDualB, jobB := seedApprovedJobForManager(t, ctx, h, "dual-b", plan.ModuleSecurity, "nuclei", 60, labIP)

	workerAHost := fmt.Sprintf("sentriq-worker-%s-a1", jobA.ID)
	workerBHost := fmt.Sprintf("sentriq-worker-%s-a1", jobB.ID)

	mgr, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		peerHost := workerBHost
		if spec.ExecutionID == jobB.ID {
			peerHost = workerAHost
		}
		tcID := spec.Scenarios[0].TestCaseID
		script := fmt.Sprintf(`
set -eu
# Listen on port 7777 inside our isolated bridge so any lateral connection from sibling would succeed if bridge were shared.
nc -lk -p 7777 >/dev/null 2>&1 &
sleep 1

# Verify sibling discovery via Docker embedded DNS 127.0.0.11 resolves ZERO addresses for sibling hostname.
if getent hosts %s >/dev/null 2>&1; then
  echo "GETENT SIBLING RESOLUTION SUCCEEDED" >&2
  exit 31
fi
if nslookup %s 2>&1 | grep -qE '172\.|^Name:'; then
  echo "NSLOOKUP SIBLING RESOLUTION RETURNED ADDRESS" >&2
  exit 31
fi

# Probe across isolated bridge proxy/sibling subnet candidates (172.31.1..5.3:7777) skipping self.
my_ip=$(hostname -i | awk '{print $1}')
for s in 1 2 3 4 5; do
  target_ip="172.31.${s}.3"
  if [ "$target_ip" != "$my_ip" ]; then
    if nc -z -w 1 "$target_ip" 7777 >/dev/null 2>&1; then
      echo "LATERAL TCP TO SIBLING $target_ip SUCCEEDED" >&2
      exit 32
    fi
  fi
done

# Still reach approved target via our dedicated per-execution Egress Proxy.
cred=$(cat /work/secrets/proxy.token)
resp=$( { printf "GET http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %%s\r\nConnection: close\r\n\r\n" "$cred"; sleep 1; } | nc -w 4 sentriq-egress-proxy 3128 )
echo "$resp" | grep -q "lab-ok"
sleep 1

cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 900,
  "metrics": {"passed": 1},
  "items": [{
    "test_case_id": %q,
    "scenario_code": "TC-ORCH-dual",
    "status": "PASS",
    "actual_result": "Isolated from sibling, accessed lab via proxy",
    "expected_result": "lab-ok",
    "assertion_summary": {"passed": 1},
    "steps": [{"step_index":1,"action":"goto","target_locator":"/ok","status":"PASS","actual_output":"lab-ok","duration_ms":100}]
  }],
  "artifacts": []
}
EOF
`, peerHost, peerHost, spec.ExecutionID, tcID)
		return []string{"/bin/sh", "-eu", "-c", script}
	})

	if n, err := mgr.StepOnce(ctx); err != nil || n != 2 {
		t.Fatalf("StepOnce concurrent light jobs = (%d, %v), want (2, nil)", n, err)
	}
	resA := waitForJobStatus(t, h.execSvc, jobA.ID, execution.StatusCompleted, execution.StatusFailed)
	resB := waitForJobStatus(t, h.execSvc, jobB.ID, execution.StatusCompleted, execution.StatusFailed)
	mgr.Wait()

	detA, _ := h.execSvc.GetDetail(ctx, bundleDualA.UserID, jobA.ID)
	detB, _ := h.execSvc.GetDetail(ctx, bundleDualB.UserID, jobB.ID)
	if resA.Status != execution.StatusCompleted || resB.Status != execution.StatusCompleted ||
		detA.Result == nil || detA.Result.Outcome != "Passed" || detB.Result == nil || detB.Result.Outcome != "Passed" {
		msgA, msgB := "", ""
		if resA.ErrorMessage != nil {
			msgA = *resA.ErrorMessage
		}
		if resB.ErrorMessage != nil {
			msgB = *resB.ErrorMessage
		}
		var actA, actB string
		_ = h.db.QueryRowContext(ctx, `SELECT actual_result FROM test_case_executions WHERE execution_job_id = $1 LIMIT 1`, jobA.ID).Scan(&actA)
		_ = h.db.QueryRowContext(ctx, `SELECT actual_result FROM test_case_executions WHERE execution_job_id = $1 LIMIT 1`, jobB.ID).Scan(&actB)
		t.Fatalf("expected both isolated workers Completed+Passed: A=(status=%s,err=%q,res=%+v,act=%q) B=(status=%s,err=%q,res=%+v,act=%q)", resA.Status, msgA, detA.Result, actA, resB.Status, msgB, detB.Result, actB)
	}

	// Verify HeavyConcurrency=1 strictly limits concurrent playwright workers to 1.
	_, heavy1 := seedApprovedJobForManager(t, ctx, h, "h1", plan.ModuleAutomation, "playwright", 60, labIP)
	_, heavy2 := seedApprovedJobForManager(t, ctx, h, "h2", plan.ModuleAutomation, "playwright", 60, labIP)

	mgrHeavy, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		tcID := spec.Scenarios[0].TestCaseID
		return []string{"/bin/sh", "-eu", "-c", fmt.Sprintf(`
sleep 2
cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 500,
  "metrics": {"passed": 1},
  "items": [{"test_case_id":%q,"scenario_code":"TC-H","status":"PASS","actual_result":"ok","expected_result":"ok","assertion_summary":{"passed":1},"steps":[{"step_index":1,"action":"noop","target_locator":"/","status":"PASS","actual_output":"ok","duration_ms":10}]}],
  "artifacts": []
}
EOF
`, spec.ExecutionID, tcID)}
	})

	if n, err := mgrHeavy.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("Heavy semaphore must claim only 1 job concurrently, got (%d, %v)", n, err)
	}
	secondSnapshot, _ := h.execSvc.GetByID(ctx, heavy2.ID)
	if secondSnapshot.Status != execution.StatusQueued {
		t.Fatalf("2nd heavy job must stay Queued while semaphore full, got %s", secondSnapshot.Status)
	}
	waitForJobStatus(t, h.execSvc, heavy1.ID, execution.StatusCompleted, execution.StatusFailed)
	mgrHeavy.Wait()
	if n, err := mgrHeavy.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("expected 2nd heavy job claimed after 1st released slot, got (%d, %v)", n, err)
	}
	waitForJobStatus(t, h.execSvc, heavy2.ID, execution.StatusCompleted, execution.StatusFailed)
	mgrHeavy.Wait()
}

func TestOrchestratorCancelTimeoutSymlinkAndOrphanRecovery(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	labIP := allocateUnusedLabIP(t)
	startDummyLabHTTPContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// 1. Real Cancel test: worker sleeps, Cancel terminates container/proxy/network & wipes secrets.
	bundleCancel, jobCancel := seedApprovedJobForManager(t, ctx, h, "cancel", plan.ModuleAutomation, "playwright", 60, labIP)
	mgrCancel, secDirCancel, workDirCancel := newTestManagerForE2E(t, h, rt, 1, 2, func(_ execution.JobSpec) []string {
		return []string{"/bin/sh", "-c", "sleep 45"}
	})
	if n, err := mgrCancel.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce cancel job = (%d, %v)", n, err)
	}
	waitForJobStatus(t, h.execSvc, jobCancel.ID, execution.StatusRunning)
	cancelled, err := h.execSvc.Cancel(ctx, execution.ActorContext{UserID: bundleCancel.UserID}, jobCancel.ID, execution.CancelInput{})
	if err != nil || cancelled.Status != execution.StatusCancelled {
		t.Fatalf("Cancel failed: job=%+v err=%v", cancelled, err)
	}
	mgrCancel.Wait()
	if cList, _ := rt.ListManagedContainers(ctx); len(cList) != 0 {
		t.Fatalf("expected 0 managed containers after Cancel, got %+v", cList)
	}
	if nList, _ := rt.ListExecNetworks(ctx); len(nList) != 0 {
		t.Fatalf("expected 0 exec networks after Cancel, got %+v", nList)
	}
	if entries, _ := os.ReadDir(secDirCancel); len(entries) != 0 {
		t.Fatalf("expected 0 secret dirs after Cancel, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDirCancel); len(entries) != 0 {
		t.Fatalf("expected 0 work dirs after Cancel, got %d", len(entries))
	}

	// 2. Real Symlink Rejection test: worker writes /work/out/evil.png -> /etc/passwd and exits 0.
	_, jobSym := seedApprovedJobForManager(t, ctx, h, "symlink", plan.ModuleAutomation, "playwright", 60, labIP)
	mgrSym, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		tcID := spec.Scenarios[0].TestCaseID
		return []string{"/bin/sh", "-eu", "-c", fmt.Sprintf(`
mkdir -p /work/out/screenshots
ln -s /etc/passwd /work/out/screenshots/evil.png
cat > /work/out/result.json <<'EOF'
{
  "schema_version":"1.0","execution_id":%q,"outcome":"Passed","duration_ms":100,"metrics":{"passed":1},
  "items":[{"test_case_id":%q,"scenario_code":"TC-SYM","status":"PASS","actual_result":"ok","expected_result":"ok","assertion_summary":{"passed":1},"steps":[{"step_index":1,"action":"noop","target_locator":"/","status":"PASS","actual_output":"ok","duration_ms":5}]}],
  "artifacts":[{"evidence_type":"screenshot","relative_path":"screenshots/evil.png","mime_type":"image/png"}]
}
EOF
`, spec.ExecutionID, tcID)}
	})
	if n, err := mgrSym.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce symlink job = (%d, %v)", n, err)
	}
	doneSym := waitForJobStatus(t, h.execSvc, jobSym.ID, execution.StatusFailed, execution.StatusCompleted)
	mgrSym.Wait()
	if doneSym.Status != execution.StatusFailed || doneSym.FailureClassification == nil || *doneSym.FailureClassification != execution.FailureScopeViolation {
		t.Fatalf("expected Failed(scope_violation) on /work/out symlink, got %+v", doneSym)
	}

	// 3. Orphan crash recovery test: create stale managed container + sentriq-exec-* network for terminal/unknown ID.
	orphanID := "99999999-9999-4999-8999-999999999999"
	orphanNet, err := rt.CreateIsolatedExecNetwork(ctx, orphanID, 1)
	if err != nil {
		t.Fatalf("create orphan net: %v", err)
	}
	orphanSpec := runtime.ContainerSpec{
		Name:       "sentriq-orphan-test",
		Image:      e2eWorkerBaseImage,
		Command:    []string{"/bin/sh", "-c", "sleep 30"},
		WorkingDir: "/work",
		Labels: runtime.LabelSpec{
			ExecutionID:   orphanID,
			WorkerID:      "orphan-w1",
			AttemptNumber: 1,
			WorkerType:    "nuclei",
		},
		Security:  runtime.DefaultSecurityConfig(orphanNet.Name),
		Resources: runtime.DefaultResourcePolicy(),
		Tmpfs:     []runtime.TmpfsMount{{Target: "/tmp", SizeMB: 32}},
	}
	orphanSpec.Security.User = testWorkerUserFromProcess()
	orphanCtr, err := rt.CreateContainer(ctx, orphanSpec)
	if err != nil {
		t.Fatalf("create orphan container: %v", err)
	}
	if err := rt.StartContainer(ctx, orphanCtr.ID); err != nil {
		t.Fatalf("start orphan container: %v", err)
	}
	mgrRecover, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, nil)
	mgrCtx, stopMgr := context.WithCancel(ctx)
	if err := mgrRecover.Start(mgrCtx); err != nil {
		stopMgr()
		t.Fatalf("mgrRecover.Start: %v", err)
	}
	stopMgr()
	mgrRecover.Wait()
	if cList, _ := rt.ListManagedContainers(ctx); len(cList) != 0 {
		t.Fatalf("expected orphan recovery to remove all managed containers, got %+v", cList)
	}
	if nList, _ := rt.ListExecNetworks(ctx); len(nList) != 0 {
		t.Fatalf("expected orphan recovery to remove all exec networks, got %+v", nList)
	}

	// 4. Hard timeout test (MinTimeoutSeconds = 30s): worker sleeps past 30s deadline -> killed & TimedOut!
	_, jobTO := seedApprovedJobForManager(t, ctx, h, "timeout", plan.ModuleAutomation, "playwright", execution.MinTimeoutSeconds, labIP)
	mgrTO, secDirTO, workDirTO := newTestManagerForE2E(t, h, rt, 1, 2, func(_ execution.JobSpec) []string {
		return []string{"/bin/sh", "-c", "trap '' TERM; sleep 60"}
	})
	if n, err := mgrTO.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce timeout job = (%d, %v)", n, err)
	}
	doneTO := waitForJobStatus(t, h.execSvc, jobTO.ID, execution.StatusTimedOut, execution.StatusFailed)
	mgrTO.Wait()
	if doneTO.Status != execution.StatusTimedOut || doneTO.FailureClassification == nil || *doneTO.FailureClassification != execution.FailureTimeout {
		t.Fatalf("expected StatusTimedOut(timeout), got %+v", doneTO)
	}
	if cList, _ := rt.ListManagedContainers(ctx); len(cList) != 0 {
		t.Fatalf("expected 0 containers after timeout, got %+v", cList)
	}
	if nList, _ := rt.ListExecNetworks(ctx); len(nList) != 0 {
		t.Fatalf("expected 0 networks after timeout, got %+v", nList)
	}
	if entries, _ := os.ReadDir(secDirTO); len(entries) != 0 {
		t.Fatalf("expected 0 secret dirs after timeout, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDirTO); len(entries) != 0 {
		t.Fatalf("expected 0 work dirs after timeout, got %d", len(entries))
	}

	_ = hex.EncodeToString
}

func TestE5T04CStreamingIngestionQuotaAndFailureDiagnosticsE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, blobStore, _ := setupIngestionService(t, h)

	labIP := allocateUnusedLabIP(t)
	startDummyLabHTTPContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// 1. Success run: emits stdout/stderr + HAR + console log all containing dummy secrets.
	bundleOK, jobOK := seedApprovedJobForManager(t, ctx, h, "e5t04c-ok", plan.ModuleAutomation, "playwright", 60, labIP)
	mgrOK, secDirOK, workDirOK := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		tcID := spec.Scenarios[0].TestCaseID
		return []string{"/bin/sh", "-eu", "-c", fmt.Sprintf(`
echo "worker connecting Authorization: Bearer TOP_SECRET_STDOUT_TOKEN"
echo "stderr url=https://alice:STDOUT_URL_SECRET@example.com/login" >&2
mkdir -p /work/out/har /work/out/logs
cat > /work/out/har/traffic.har <<'HAR'
{
  "log": {
    "version": "1.2",
    "entries": [{
      "request": {
        "method": "POST",
        "url": "https://app.example/api?token=HAR_QUERY_SECRET",
        "headers": [{"name": "Authorization", "value": "Bearer HAR_HEADER_SECRET"}],
        "cookies": [{"name": "sid", "value": "HAR_COOKIE_SECRET"}],
        "postData": {"mimeType": "application/json", "text": "{\"password\":\"HAR_BODY_SECRET\"}"}
      },
      "response": {
        "status": 200,
        "headers": [{"name": "Set-Cookie", "value": "sid=HAR_RESP_COOKIE_SECRET"}],
        "content": {"text": "ok"}
      }
    }]
  }
}
HAR
cat > /work/out/logs/console.log <<'LOG'
console api_key=CONSOLE_KEY_SECRET finished
LOG
cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 150,
  "metrics": {"passed": 1, "failed": 0},
  "items": [{
    "test_case_id": %q,
    "scenario_code": "TC-E5T04C-OK",
    "status": "PASS",
    "actual_result": "sanitized evidence check",
    "expected_result": "sanitized evidence check",
    "assertion_summary": {"passed": 1},
    "steps": [{"step_index": 1, "action": "goto", "target_locator": "/", "status": "PASS", "actual_output": "ok", "duration_ms": 20}]
  }],
  "artifacts": [
    {"evidence_type": "network_har", "relative_path": "har/traffic.har", "mime_type": "application/json"},
    {"evidence_type": "console_log", "relative_path": "logs/console.log", "mime_type": "text/plain"}
  ]
}
EOF
`, spec.ExecutionID, tcID)}
	})

	if n, err := mgrOK.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce OK job = (%d, %v)", n, err)
	}
	doneOK := waitForJobStatus(t, h.execSvc, jobOK.ID, execution.StatusCompleted, execution.StatusFailed)
	mgrOK.Wait()
	if doneOK.Status != execution.StatusCompleted {
		fc, msg := "<nil>", "<nil>"
		if doneOK.FailureClassification != nil {
			fc = *doneOK.FailureClassification
		}
		if doneOK.ErrorMessage != nil {
			msg = *doneOK.ErrorMessage
		}
		t.Fatalf("expected jobOK StatusCompleted, got status=%s fc=%s err=%s", doneOK.Status, fc, msg)
	}

	detOK, err := h.execSvc.GetDetail(ctx, bundleOK.UserID, jobOK.ID)
	if err != nil || detOK.Result == nil || detOK.Result.Outcome != "Passed" {
		t.Fatalf("GetDetail OK: det=%+v err=%v", detOK, err)
	}

	rowsOK, err := h.db.QueryContext(ctx, `SELECT evidence_type, file_name, storage_path, sha256_digest FROM evidence WHERE execution_result_id = $1 ORDER BY created_at, file_name`, detOK.Result.ID)
	if err != nil {
		t.Fatalf("query evidence OK: %v", err)
	}
	defer func() { _ = rowsOK.Close() }()

	seenTypes := map[string]bool{}
	forbiddenSecrets := []string{
		"TOP_SECRET_STDOUT_TOKEN",
		"STDOUT_URL_SECRET",
		"HAR_QUERY_SECRET",
		"HAR_HEADER_SECRET",
		"HAR_COOKIE_SECRET",
		"HAR_BODY_SECRET",
		"HAR_RESP_COOKIE_SECRET",
		"CONSOLE_KEY_SECRET",
	}
	for rowsOK.Next() {
		var evType, fileName, storagePath, shaDigest string
		if err := rowsOK.Scan(&evType, &fileName, &storagePath, &shaDigest); err != nil {
			t.Fatalf("scan evidence OK: %v", err)
		}
		seenTypes[evType] = true
		rc, _, err := blobStore.OpenVerified(ctx, storagePath, shaDigest)
		if err != nil {
			t.Fatalf("OpenVerified(%s): %v", storagePath, err)
		}
		blobBytes, _ := io.ReadAll(rc)
		_ = rc.Close()
		blobStr := string(blobBytes)
		for _, sec := range forbiddenSecrets {
			if strings.Contains(blobStr, sec) {
				t.Fatalf("persisted blob %s (%s) leaked secret %q: %s", fileName, evType, sec, blobStr)
			}
		}
	}
	for _, wantType := range []string{"network_har", "console_log", "execution_log"} {
		if !seenTypes[wantType] {
			t.Fatalf("expected persisted evidence type %q, seen=%v", wantType, seenTypes)
		}
	}
	if entries, _ := os.ReadDir(secDirOK); len(entries) != 0 {
		t.Fatalf("expected 0 secret dirs left for jobOK, got %d", len(entries))
	}
	if entries, _ := os.ReadDir(workDirOK); len(entries) != 0 {
		t.Fatalf("expected 0 work dirs left for jobOK, got %d", len(entries))
	}

	// 2. Non-zero worker exit: emits secret stderr, NO result.json -> Failed (Error outcome, NOT Completed) + redacted execution_log.
	bundleFail, jobFail := seedApprovedJobForManager(t, ctx, h, "e5t04c-fail", plan.ModuleAutomation, "playwright", 60, labIP)
	mgrFail, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, func(_ execution.JobSpec) []string {
		return []string{"/bin/sh", "-c", "echo 'crash api_key=CRASH_SECRET_KEY_999' >&2; exit 42"}
	})
	if n, err := mgrFail.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce Fail job = (%d, %v)", n, err)
	}
	doneFail := waitForJobStatus(t, h.execSvc, jobFail.ID, execution.StatusFailed, execution.StatusCompleted)
	mgrFail.Wait()
	if doneFail.Status != execution.StatusFailed {
		t.Fatalf("expected jobFail StatusFailed (never fake Completed), got %+v", doneFail)
	}
	detFail, err := h.execSvc.GetDetail(ctx, bundleFail.UserID, jobFail.ID)
	if err != nil || detFail.Result == nil || detFail.Result.Outcome != "Error" {
		t.Fatalf("expected Error outcome diagnostic result for crashed container, got det=%+v err=%v", detFail, err)
	}
	var failEvType, failStorage, failSHA string
	if err := h.db.QueryRowContext(ctx, `SELECT evidence_type, storage_path, sha256_digest FROM evidence WHERE execution_result_id = $1`, detFail.Result.ID).Scan(&failEvType, &failStorage, &failSHA); err != nil {
		t.Fatalf("expected failure execution_log evidence row, got %v", err)
	}
	if failEvType != "execution_log" {
		t.Fatalf("failEvType = %s, want execution_log", failEvType)
	}
	failRC, _, err := blobStore.OpenVerified(ctx, failStorage, failSHA)
	if err != nil {
		t.Fatalf("OpenVerified failure log: %v", err)
	}
	failLogBytes, _ := io.ReadAll(failRC)
	_ = failRC.Close()
	if strings.Contains(string(failLogBytes), "CRASH_SECRET_KEY_999") {
		t.Fatalf("failure execution_log leaked secret: %s", string(failLogBytes))
	}

	// 3. Execution aggregate evidence quota enforcement (MaxExecutionBytes = 4096): cleanly fails & cleans staged files.
	_, jobQuota := seedApprovedJobForManager(t, ctx, h, "e5t04c-quota", plan.ModuleAutomation, "playwright", 60, labIP)
	workDirQuota, err := os.MkdirTemp("", "sqq-*")
	if err != nil {
		t.Fatalf("MkdirTemp quota: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDirQuota) })
	secDirQuota := t.TempDir()
	masterRaw := make([]byte, crypto.MasterKeySize)
	_, _ = rand.Read(masterRaw)
	vaultQ, _ := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	matQ, err := execution.NewFileSecretMaterializer(secDirQuota, vaultQ, h.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer quota: %v", err)
	}
	orchQ, err := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, matQ, execution.WithDispatchClock(h.clock.Now))
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator quota: %v", err)
	}
	mgrQuota, err := execution.NewManager(h.execSvc, h.execRepo, orchQ, rt, execution.ManagerConfig{
		WorkDir:               workDirQuota,
		WorkerUser:            testWorkerUserFromProcess(),
		EgressProxyImage:      e2eEgressProxyImage,
		PollInterval:          150 * time.Millisecond,
		HeartbeatPollInterval: 100 * time.Millisecond,
		HeavyConcurrency:      1,
		LightConcurrency:      2,
		StopTimeout:           2 * time.Second,
		MaxExecutionBytes:     4096,
		WorkerImages: map[string]string{
			execution.WorkerPlaywright: e2eWorkerBaseImage,
		},
		CommandBuilder: func(spec execution.JobSpec) []string {
			tcID := spec.Scenarios[0].TestCaseID
			return []string{"/bin/sh", "-eu", "-c", fmt.Sprintf(`
mkdir -p /work/out/logs
head -c 3000 /dev/zero | tr '\0' 'A' > /work/out/logs/part1.log
head -c 3000 /dev/zero | tr '\0' 'B' > /work/out/logs/part2.log
cat > /work/out/result.json <<'EOF'
{
  "schema_version": "1.0",
  "execution_id": %q,
  "outcome": "Passed",
  "duration_ms": 100,
  "metrics": {"passed": 1},
  "items": [{"test_case_id": %q, "scenario_code": "TC-QUOTA", "status": "PASS", "actual_result": "ok", "expected_result": "ok", "assertion_summary": {"passed": 1}, "steps": [{"step_index": 1, "action": "noop", "target_locator": "/", "status": "PASS", "actual_output": "ok", "duration_ms": 5}]}],
  "artifacts": [
    {"evidence_type": "execution_log", "relative_path": "logs/part1.log", "mime_type": "text/plain"},
    {"evidence_type": "execution_log", "relative_path": "logs/part2.log", "mime_type": "text/plain"}
  ]
}
EOF
`, spec.ExecutionID, tcID)}
		},
	}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		t.Fatalf("NewManager quota: %v", err)
	}
	if n, err := mgrQuota.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce Quota job = (%d, %v)", n, err)
	}
	doneQuota := waitForJobStatus(t, h.execSvc, jobQuota.ID, execution.StatusFailed, execution.StatusCompleted)
	mgrQuota.Wait()
	if doneQuota.Status != execution.StatusFailed || doneQuota.ContainerID == nil || doneQuota.ErrorMessage == nil || !strings.Contains(*doneQuota.ErrorMessage, "quota") {
		errStr := "<nil>"
		if doneQuota.ErrorMessage != nil {
			errStr = *doneQuota.ErrorMessage
		}
		t.Fatalf("expected jobQuota StatusFailed after running container due to aggregate quota, got status=%s cid=%v err=%s", doneQuota.Status, doneQuota.ContainerID, errStr)
	}
	var quotaEvCount int
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence e JOIN execution_results r ON r.id = e.execution_result_id WHERE r.execution_job_id = $1`, jobQuota.ID).Scan(&quotaEvCount)
	if quotaEvCount != 0 {
		t.Fatalf("expected 0 evidence rows persisted on quota failure, got %d", quotaEvCount)
	}
}
