package httpapi_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

type e2eMockDispatcher struct {
	containerID string
	ownership   execution.SecretOwnership
	err         error
	seenSpec    *execution.JobSpec
	seenSecrets *execution.MaterializedSecrets
}

func (d *e2eMockDispatcher) Dispatch(_ context.Context, in execution.DispatchInput) (execution.DispatchResult, error) {
	specCopy := in.Spec
	d.seenSpec = &specCopy
	d.seenSecrets = in.MaterializedSecrets
	if d.err != nil {
		return execution.DispatchResult{}, d.err
	}
	var wid string
	if in.Job.WorkerID != nil {
		wid = *in.Job.WorkerID
	}
	return execution.DispatchResult{
		WorkerID:        wid,
		ContainerID:     d.containerID,
		DispatchedAt:    time.Now().UTC(),
		SecretOwnership: d.ownership,
	}, nil
}

func TestE2EFullControlPlaneLifecycleDispatchRetryIngestSSEAndAuditChain(t *testing.T) {
	ih := setupIngestHTTPTest(t, 1<<20)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "e2e-owner-a")
	userA, err := ih.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "e2e-a@sentriq.local",
		FullName: "E2E QA A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser(A): %v", err)
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, userA.Email, credA)))
	loginReq.Header.Set("Origin", origin)
	loginRec := httptest.NewRecorder()
	ih.router.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login A status = %d", loginRec.Code)
	}
	cookieA := findCookie(loginRec.Result().Cookies(), "sentriq_access_token")
	_, cookieB := seedAndLoginQAUser(t, ih.authTestHarness, "e2e-b@sentriq.local", "E2E QA B", false, userA.ID)

	// 1. Seed Project + Vault-encrypted Target Auth + Scope + Approved Test Case + Test Plan + Approval via HTTP!
	proj := createTestProject(t, ih.authTestHarness, cookieA, "E2E Full Control Plane")
	vaultSentinel := fmt.Sprintf("vault-leak-sentinel-%d", time.Now().UnixNano())

	tgtRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", fmt.Sprintf(`{
		"target_type": "web_url",
		"name": "E2E Vault Target",
		"web_url": "https://e2e-app.example.com",
		"authorization_status": "declared_authorized",
		"authorization_note": "Signed E2E authorization",
		"is_private_lab": false,
		"private_lab_endpoints": [],
		"auth_config": {"type": "bearer", "token": %q}
	}`, vaultSentinel), cookieA, origin)
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("create target status = %d; body=%s", tgtRec.Code, tgtRec.Body.String())
	}
	var tgtDTO handlers.ProjectTargetDTO
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtDTO)

	tcRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-cases", fmt.Sprintf(`{
		"target_id": %q,
		"classification": "Positive",
		"title": "Authenticated Checkout Flow",
		"objective": "Verify bearer-authenticated checkout completion",
		"source_type": "manual",
		"priority": "High",
		"steps": [{"action": "navigate", "target": "https://e2e-app.example.com/checkout"}],
		"expected_result": "Order receipt confirmed"
	}`, tgtDTO.ID), cookieA, origin)
	if tcRec.Code != http.StatusCreated {
		t.Fatalf("create test case status = %d; body=%s", tcRec.Code, tcRec.Body.String())
	}
	var tcDTO handlers.TestCaseDetailDTO
	_ = json.Unmarshal(tcRec.Body.Bytes(), &tcDTO)

	if rev := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/test-cases/"+tcDTO.ID+"/review", `{"decision":"approved","review_note":"Ready for E2E"}`, cookieA, origin); rev.Code != http.StatusOK {
		t.Fatalf("approve test case status = %d; body=%s", rev.Code, rev.Body.String())
	}

	planRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "E2E Checkout Plan",
		"scan_mode": "functional",
		"parameters": {"timeout_seconds": 300, "auth_ref": "target.auth"},
		"test_case_ids": [%q],
		"status": "ready"
	}`, tgtDTO.ID, tcDTO.ID), cookieA, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create plan status = %d; body=%s", planRec.Code, planRec.Body.String())
	}
	var planDTO handlers.TestPlanDetailDTO
	_ = json.Unmarshal(planRec.Body.Bytes(), &planDTO)

	reqAppRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/test-plans/"+planDTO.ID+"/approvals", "", cookieA, origin)
	if reqAppRec.Code != http.StatusCreated {
		t.Fatalf("request approval status = %d", reqAppRec.Code)
	}
	var pendingApp handlers.ApprovalDTO
	_ = json.Unmarshal(reqAppRec.Body.Bytes(), &pendingApp)

	aprRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+pendingApp.ID+"/approve",
		fmt.Sprintf(`{"expected_plan_hash":%q,"decision_note":"E2E approved"}`, pendingApp.PlanHash), cookieA, origin)
	if aprRec.Code != http.StatusOK {
		t.Fatalf("approve plan status = %d; body=%s", aprRec.Code, aprRec.Body.String())
	}
	var approvedApp handlers.ApprovalDTO
	_ = json.Unmarshal(aprRec.Body.Bytes(), &approvedApp)

	// 2. Setup DispatchOrchestrator backed by tmpfs SecretMaterializer & live Vault.
	secretRoot := t.TempDir()
	mat, err := execution.NewFileSecretMaterializer(secretRoot, ih.vault, ih.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}
	orch, err := execution.NewDispatchOrchestrator(
		ih.db, ih.execRepo, ih.auditSvc, mat,
		execution.WithDispatchClock(ih.now),
		execution.WithJobSpecBuildOptions(execution.JobSpecBuildOptions{
			ProxyURL:       "http://sentriq-egress-proxy:3128",
			ProxyTokenFile: "/work/secrets/proxy.token",
		}),
	)
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator: %v", err)
	}

	// 3. Enqueue Attempt 1 via HTTP POST /approvals/{id}/execute -> Queued.
	exec1Rec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+approvedApp.ID+"/execute",
		`{"idempotency_key":"12121212-1212-4121-8121-121212121212"}`, cookieA, origin)
	if exec1Rec.Code != http.StatusAccepted {
		t.Fatalf("execute attempt 1 status = %d; body=%s", exec1Rec.Code, exec1Rec.Body.String())
	}
	var q1 handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(exec1Rec.Body.Bytes(), &q1)

	// Claim & Attempt 1 Dispatch fails pre-launch -> zero-contact retry eligible & secret dir cleaned.
	if _, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-e2e-1"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob 1: ok=%v err=%v", ok, err)
	}
	preLaunchDisp := &e2eMockDispatcher{err: fmt.Errorf("%w: container runtime daemon socket unavailable", execution.ErrDispatchBeforeLaunch)}
	if _, _, err := orch.PrepareAndDispatch(ctx, q1.ExecutionID, "w-e2e-1", preLaunchDisp); !errors.Is(err, execution.ErrDispatchFailed) {
		t.Fatalf("Attempt 1 pre-launch err = %v, want ErrDispatchFailed", err)
	}
	if _, statErr := os.Stat(filepath.Join(secretRoot, q1.ExecutionID)); !os.IsNotExist(statErr) {
		t.Fatalf("Attempt 1 secret dir must be cleaned immediately after pre-launch failure")
	}

	// 4. Trigger zero-contact retry via HTTP POST /executions/{job1}/retry -> Attempt 2 Queued!
	retryRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/executions/"+q1.ExecutionID+"/retry",
		`{"reason":"Pre-launch container runtime startup failure"}`, cookieA, origin)
	if retryRec.Code != http.StatusAccepted {
		t.Fatalf("HTTP retry status = %d; body=%s", retryRec.Code, retryRec.Body.String())
	}
	var q2 handlers.RetryQueuedResponseDTO
	_ = json.Unmarshal(retryRec.Body.Bytes(), &q2)
	if q2.AttemptNumber != 2 || q2.ParentExecutionID != q1.ExecutionID {
		t.Fatalf("unexpected retry response: %+v", q2)
	}

	// Mutate mutable target web_url AFTER enqueue: Dual Gate #2 MUST still build JobSpec from immutable snapshot!
	if patchTgt := doAuthRequest(t, ih.authTestHarness, http.MethodPatch, "/api/v1/targets/"+tgtDTO.ID,
		`{"web_url":"https://mutated-after-approval.attacker.example"}`, cookieA, origin); patchTgt.Code != http.StatusOK {
		t.Fatalf("patch target post-consume status = %d; body=%s", patchTgt.Code, patchTgt.Body.String())
	}

	// 5. Claim Attempt 2 & dispatch via DispatchOrchestrator (Dual Gate #2 + Vault secrets + JobSpec).
	if _, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-e2e-2"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob 2: ok=%v err=%v", ok, err)
	}
	okDisp := &e2eMockDispatcher{
		containerID: "ctr-e2e-attempt2-abc",
		ownership:   execution.SecretOwnershipTransferred,
	}
	runningJob, dispRes, err := orch.PrepareAndDispatch(ctx, q2.ExecutionID, "w-e2e-2", okDisp)
	if err != nil {
		t.Fatalf("Attempt 2 PrepareAndDispatch: %v", err)
	}
	if runningJob.Status != execution.StatusRunning || runningJob.AttemptNumber != 2 {
		t.Fatalf("unexpected runningJob: %+v", runningJob)
	}
	if okDisp.seenSpec == nil || okDisp.seenSpec.Target.URL != "https://e2e-app.example.com" {
		t.Fatalf("Dual Gate #2 JobSpec used mutated target instead of immutable snapshot! spec=%+v", okDisp.seenSpec)
	}
	specJSON, _ := json.Marshal(okDisp.seenSpec)
	if strings.Contains(string(specJSON), vaultSentinel) {
		t.Fatal("JobSpec leaked plaintext target auth token!")
	}
	if okDisp.seenSecrets == nil || okDisp.seenSecrets.AuthSecretFile == nil {
		t.Fatal("expected materialized 0400 target auth secret file")
	}

	// 6. Start real TCP HTTP server to observe live SSE completion while worker runs Attempt 2!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	httpSrv := &http.Server{
		Handler:           ih.router,
		ReadHeaderTimeout: 5 * time.Second,
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = httpSrv.Serve(ln)
	}()
	defer func() {
		sCtx, sCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer sCancel()
		_ = httpSrv.Shutdown(sCtx)
		<-srvDone
	}()
	baseURL := "http://" + ln.Addr().String()

	sseCtx, sseCancel := context.WithTimeout(ctx, 5*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/api/v1/executions/"+q2.ExecutionID+"/events", nil)
	sseReq.AddCookie(cookieA)
	sseReq.Header.Set("Origin", origin)
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", sseResp.StatusCode)
	}
	sseCompletedCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		var curEvent, curData string
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if curEvent == "completed" {
					sseCompletedCh <- curData
					return
				}
				curEvent, curData = "", ""
			} else if strings.HasPrefix(line, "event:") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				curData = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
	}()

	// 7. Control Plane mints Ed25519 worker token, worker emits heartbeat, egress proxy marks target_contacted=true,
	// worker renews token, uploads verified screenshot + log, and ingests worker-result.v1 over live TCP HTTP!
	wtok, err := ih.execSvc.IssueWorkerTokenForActiveJob(ctx, q2.ExecutionID, "w-e2e-2")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	if _, err := ih.execSvc.RecordHeartbeat(ctx, q2.ExecutionID, "w-e2e-2", ih.now().Add(10*time.Second)); err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}
	if _, err := ih.execSvc.MarkTargetContacted(ctx, q2.ExecutionID); err != nil {
		t.Fatalf("MarkTargetContacted: %v", err)
	}

	renewRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+q2.ExecutionID+"/token/renew", "", wtok.Token)
	if renewRec.Code != http.StatusOK {
		t.Fatalf("renew status = %d; body=%s", renewRec.Code, renewRec.Body.String())
	}
	var renewDTO handlers.WorkerTokenRenewResponseDTO
	_ = json.Unmarshal(renewRec.Body.Bytes(), &renewDTO)

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'E', '2', 'E'}
	pngHash := sha256HexBytes(pngBytes)
	if up1 := doWorkerMultipartUpload(t, ih.router, q2.ExecutionID, renewDTO.Token, evidence.TypeScreenshot, "screenshots/checkout.png", "image/png", pngHash, "checkout.png", pngBytes); up1.Code != http.StatusCreated {
		t.Fatalf("upload screenshot status = %d; body=%s", up1.Code, up1.Body.String())
	}

	resultJSON := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 1850,
		"metrics": {"passed": 1, "failed": 0},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "E2E-TC-1",
			"status": "PASS",
			"actual_result": "Order receipt confirmed",
			"expected_result": "Order receipt confirmed",
			"assertion_summary": {"passed": 1},
			"steps": [{
				"step_index": 1,
				"action": "goto",
				"target_locator": "/checkout",
				"status": "PASS",
				"actual_output": "200 OK",
				"screenshot_relative_path": "screenshots/checkout.png",
				"duration_ms": 300
			}]
		}],
		"artifacts": [{
			"evidence_type": "screenshot",
			"relative_path": "screenshots/checkout.png",
			"mime_type": "image/png"
		}]
	}`, q2.ExecutionID, tcDTO.ID)

	resRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+q2.ExecutionID+"/result", resultJSON, renewDTO.Token)
	if resRec.Code != http.StatusOK {
		t.Fatalf("ingest /result status = %d; body=%s", resRec.Code, resRec.Body.String())
	}
	// Clean up transferred tmpfs secret ownership on container finish.
	if err := dispRes.SecretCleanup(); err != nil {
		t.Fatalf("SecretCleanup: %v", err)
	}

	// Verify SSE delivered completed event cleanly.
	select {
	case compData := <-sseCompletedCh:
		if !strings.Contains(compData, `"status":"Completed"`) {
			t.Fatalf("unexpected SSE completed payload: %s", compData)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE completed event after HTTP result ingestion")
	}

	// 8. Verify Retry is now blocked because target_contacted=true AND attempt_number=2.
	if postRetry := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/executions/"+q2.ExecutionID+"/retry", `{"reason":"blocked retry"}`, cookieA, origin); postRetry.Code != http.StatusConflict {
		t.Fatalf("retry after target_contacted=true status = %d, want 409", postRetry.Code)
	}

	// 9. Verify Execution Detail + Evidence List + Authorized Download + Cross-User Isolation + Sanitization.
	detRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+q2.ExecutionID, "", cookieA, origin)
	if detRec.Code != http.StatusOK {
		t.Fatalf("GET detail status = %d", detRec.Code)
	}
	for _, forbidden := range []string{vaultSentinel, "container_id", "ctr-e2e-attempt2-abc", "dispatching:", "storage_path", "blobs/"} {
		if strings.Contains(detRec.Body.String(), forbidden) {
			t.Fatalf("execution detail leaked sensitive marker %q: %s", forbidden, detRec.Body.String())
		}
	}

	evListRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+q2.ExecutionID+"/evidence", "", cookieA, origin)
	if evListRec.Code != http.StatusOK {
		t.Fatalf("GET evidence list status = %d", evListRec.Code)
	}
	var evList handlers.EvidenceListResponseDTO
	_ = json.Unmarshal(evListRec.Body.Bytes(), &evList)
	if len(evList.Items) != 1 || evList.Items[0].SHA256Digest != pngHash {
		t.Fatalf("unexpected evidence list: %+v", evList)
	}
	if crossDL := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+evList.Items[0].ID+"/download", "", cookieB, origin); crossDL.Code != http.StatusForbidden {
		t.Fatalf("cross-user B download status = %d, want 403", crossDL.Code)
	}

	// 10. Wire LifecycleScheduler with EvidenceOrphanReaper: drop an old unreferenced blob, run tick,
	// prove unreferenced orphan removed while committed screenshot remains downloadable (200 OK)!
	orphanHash := sha256HexBytes([]byte("orphan-e2e-garbage"))
	orphanShard := filepath.Join(ih.evRoot, "blobs", proj.ID, orphanHash[:2])
	_ = os.MkdirAll(orphanShard, 0o700)
	orphanPath := filepath.Join(orphanShard, orphanHash)
	_ = os.WriteFile(orphanPath, []byte("orphan-e2e-garbage"), 0o600)
	past := time.Now().UTC().Add(-2 * time.Hour)
	_ = os.Chtimes(orphanPath, past, past)

	sched, err := execution.NewLifecycleScheduler(
		ih.execSvc, ih.execRepo, mat,
		execution.SchedulerConfig{
			ApprovalSweepInterval: execution.MinPollInterval,
			StaleReapInterval:     execution.MinPollInterval,
			OrphanReapInterval:    execution.MinPollInterval,
			EvidenceOrphanGrace:   30 * time.Minute,
			ReapConfig: execution.ReapConfig{
				HeartbeatTimeout: 45 * time.Second,
				StartupGrace:     60 * time.Second,
			},
		},
		ih.logger,
		execution.WithEvidenceOrphanReaper(ih.blobStore, ih.evRepo),
	)
	if err != nil {
		t.Fatalf("NewLifecycleScheduler: %v", err)
	}
	sCtx, sCancel := context.WithCancel(ctx)
	_ = sched.Start(sCtx)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if sched.Stats().OrphanReapRuns >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	sCancel()
	sched.Wait()

	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced orphan blob removed by LifecycleScheduler, stat err=%v", err)
	}
	okDL := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/evidence/"+evList.Items[0].ID+"/download", "", cookieA, origin)
	if okDL.Code != http.StatusOK || !bytes.Equal(okDL.Body.Bytes(), pngBytes) {
		t.Fatalf("committed evidence damaged by orphan GC! status=%d len=%d", okDL.Code, okDL.Body.Len())
	}

	// 11. Cryptographic SHA-256 hash-chain integrity across ALL cross-module audit events!
	checkedCount, err := ih.auditSvc.VerifyChain(ctx)
	if err != nil || checkedCount == 0 {
		t.Fatalf("auditSvc.VerifyChain failed across E2E lifecycle: count=%d err=%v", checkedCount, err)
	}
	_ = io.Discard
}

func TestE2ECrossModuleSecurityRegressionsApprovalExpiryDualGateAndMidRunDisable(t *testing.T) {
	ih := setupIngestHTTPTest(t, 1<<20)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	cred := randomAuthCredential(t, "e2e-reg")
	userA, err := ih.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "e2e-reg@sentriq.local",
		FullName: "E2E Security Regression",
		Password: cred,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}
	login := func() *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, userA.Email, cred)))
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		ih.router.ServeHTTP(rec, req)
		return findCookie(rec.Result().Cookies(), "sentriq_access_token")
	}
	cookieA := login()

	// Scenario 1 (Defect Regression): Disabling test case while worker is Running MUST return 422 SCOPE_VIOLATION
	// (NOT 500 INTERNAL_ERROR), finalize the job cleanly to Failed(scope_violation) with finished_at set,
	// emit execution.result_rejected + execution.failed atomically, clean staging, lock worker/retry endpoints,
	// and allow ReapOrphans to sweep any unreferenced promoted blobs!
	proj1, _, _, app1 := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookieA, origin, "Reg Disable MidRun")
	exec1Rec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+app1.ID+"/execute", "", cookieA, origin)
	if exec1Rec.Code != http.StatusAccepted {
		t.Fatalf("execute app1 status = %d", exec1Rec.Code)
	}
	var q1 handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(exec1Rec.Body.Bytes(), &q1)

	claimed, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-reg-disable"})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	ctr := "ctr-reg-disable"
	_, _ = ih.execSvc.Transition(ctx, claimed.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr})
	wtok, _ := ih.execSvc.IssueWorkerTokenForActiveJob(ctx, claimed.ID, "w-reg-disable")
	frozen, _ := execution.ValidateFrozenTestCases(claimed.FrozenTestCases)
	tcID := frozen[0].ID

	// Stage evidence while Running before QA disables test_case.
	midPNG := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'M', 'I', 'D', 'R', 'U', 'N'}
	midPNGHash := sha256HexBytes(midPNG)
	if stRec := doWorkerMultipartUpload(
		t, ih.router, claimed.ID, wtok.Token,
		evidence.TypeScreenshot, "screenshots/midrun.png", "image/png", midPNGHash, "midrun.png", midPNG,
	); stRec.Code != http.StatusCreated {
		t.Fatalf("stage midrun evidence status = %d; body=%s", stRec.Code, stRec.Body.String())
	}

	// QA disables the test_case mid-flight!
	if disRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/test-cases/"+tcID+"/disable", "", cookieA, origin); disRec.Code != http.StatusOK {
		t.Fatalf("disable test case status = %d; body=%s", disRec.Code, disRec.Body.String())
	}

	resBody := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 200,
		"metrics": {"passed": 1},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "REG-TC-1",
			"status": "PASS",
			"actual_result": "Passed",
			"expected_result": "Confirmation displayed",
			"assertion_summary": {"passed": 1},
			"steps": []
		}],
		"artifacts": [
			{"evidence_type": "screenshot", "relative_path": "screenshots/midrun.png", "mime_type": "image/png"}
		]
	}`, claimed.ID, tcID)
	regRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/result", resBody, wtok.Token)
	if regRec.Code != http.StatusUnprocessableEntity || !strings.Contains(regRec.Body.String(), "SCOPE_VIOLATION") {
		t.Fatalf("mid-run disabled test_case ingestion status = %d, want 422 SCOPE_VIOLATION; body=%s", regRec.Code, regRec.Body.String())
	}

	// Verify job finalized cleanly to Failed(scope_violation) with finished_at, zero partial results.
	detRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+claimed.ID, "", cookieA, origin)
	var detDTO handlers.ExecutionDetailDTO
	_ = json.Unmarshal(detRec.Body.Bytes(), &detDTO)
	if detDTO.Result != nil || detDTO.Status != execution.StatusFailed ||
		detDTO.FailureClassification == nil || *detDTO.FailureClassification != execution.FailureScopeViolation ||
		detDTO.FinishedAt == nil {
		t.Fatalf("unexpected job state after 422 scope violation finalization: %+v", detDTO)
	}
	rejLogs, err := ih.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &detDTO.ProjectID,
		EventType: strPtrExecutionTest("execution.result_rejected"),
		EntityID:  &claimed.ID,
		Limit:     10,
	})
	if err != nil || len(rejLogs.Items) == 0 {
		t.Fatalf("expected execution.result_rejected audit event, err=%v len=%d", err, len(rejLogs.Items))
	}
	failLogs, err := ih.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &detDTO.ProjectID,
		EventType: strPtrExecutionTest("execution.failed"),
		EntityID:  &claimed.ID,
		Limit:     10,
	})
	if err != nil || len(failLogs.Items) != 1 {
		t.Fatalf("expected 1 execution.failed audit event, err=%v len=%d", err, len(failLogs.Items))
	}

	// Verify staging cleaned and worker/retry endpoints locked out on terminal Failed(scope_violation) job.
	midStagingDir := filepath.Join(ih.evRoot, "staging", proj1, claimed.ID)
	if _, statErr := os.Stat(midStagingDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected staging dir removed after 422 finalization, statErr=%v", statErr)
	}
	if resendRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/result", resBody, wtok.Token); resendRec.Code != http.StatusConflict {
		t.Fatalf("resend /result after 422 finalization status = %d, want 409; body=%s", resendRec.Code, resendRec.Body.String())
	}
	if evAfter := doWorkerMultipartUpload(
		t, ih.router, claimed.ID, wtok.Token,
		evidence.TypeScreenshot, "screenshots/after.png", "image/png", midPNGHash, "after.png", midPNG,
	); evAfter.Code != http.StatusConflict {
		t.Fatalf("POST /evidence on terminal Failed job status = %d, want 409", evAfter.Code)
	}
	if renewAfter := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+claimed.ID+"/token/renew", "{}", wtok.Token); renewAfter.Code != http.StatusConflict {
		t.Fatalf("POST /token/renew on terminal Failed job status = %d, want 409", renewAfter.Code)
	}
	if _, hbErr := ih.execSvc.RecordHeartbeat(ctx, claimed.ID, "w-reg-disable", ih.now()); !errors.Is(hbErr, execution.ErrJobTerminal) {
		t.Fatalf("RecordHeartbeat on terminal Failed job err = %v, want ErrJobTerminal", hbErr)
	}
	if retryAfter := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/executions/"+claimed.ID+"/retry", `{"reason":"retry"}`, cookieA, origin); retryAfter.Code != http.StatusConflict {
		t.Fatalf("POST /retry on scope_violation Failed job status = %d, want 409; body=%s", retryAfter.Code, retryAfter.Body.String())
	}

	// Verify unreferenced promoted blob is cleaned by ReapOrphans after grace period.
	midBlobPath := filepath.Join(ih.evRoot, "blobs", proj1, midPNGHash[:2], midPNGHash)
	if _, statErr := os.Stat(midBlobPath); statErr != nil {
		t.Fatalf("expected unreferenced promoted blob before orphan reap: %v", statErr)
	}
	pastMid := time.Now().UTC().Add(-2 * time.Hour)
	if err := os.Chtimes(midBlobPath, pastMid, pastMid); err != nil {
		t.Fatalf("Chtimes midBlobPath: %v", err)
	}
	midReap, err := ih.blobStore.ReapOrphans(ctx, 30*time.Minute, ih.evRepo.IsExecutionTerminal, ih.evRepo.IsBlobReferenced)
	if err != nil || midReap.RemovedBlobs != 1 {
		t.Fatalf("ReapOrphans midrun blob: rep=%+v err=%v", midReap, err)
	}

	// Scenario 2: Approval expires BETWEEN POST /execute (Queued) and DispatchOrchestrator Dual Gate #2!
	_, _, _, app2 := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookieA, origin, "Reg DualGate Expiry")
	exec2Rec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+app2.ID+"/execute", "", cookieA, origin)
	if exec2Rec.Code != http.StatusAccepted {
		t.Fatalf("execute app2 status = %d", exec2Rec.Code)
	}
	var q2 handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(exec2Rec.Body.Bytes(), &q2)

	if _, ok, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-reg-exp"}); err != nil || !ok {
		t.Fatalf("claim app2: ok=%v err=%v", ok, err)
	}
	// Advance clock past 24h TTL before Dual Gate #2 runs!
	ih.advanceTime(25 * time.Hour)
	cookieA = login()

	secretRoot := t.TempDir()
	mat, _ := execution.NewFileSecretMaterializer(secretRoot, ih.vault, ih.execRepo)
	orch, _ := execution.NewDispatchOrchestrator(ih.db, ih.execRepo, ih.auditSvc, mat, execution.WithDispatchClock(ih.now))
	dispNeverCalled := &e2eMockDispatcher{containerID: "should-not-launch", ownership: execution.SecretOwnershipOrchestrator}
	if _, _, err := orch.PrepareAndDispatch(ctx, q2.ExecutionID, "w-reg-exp", dispNeverCalled); !errors.Is(err, execution.ErrApprovalExpired) {
		t.Fatalf("Dual Gate #2 post-enqueue expiry err = %v, want ErrApprovalExpired", err)
	}
	if dispNeverCalled.seenSpec != nil {
		t.Fatal("Dispatcher.Dispatch MUST NOT be invoked when Dual Gate #2 rejects expired approval!")
	}
	det2Rec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+q2.ExecutionID, "", cookieA, origin)
	var det2DTO handlers.ExecutionDetailDTO
	_ = json.Unmarshal(det2Rec.Body.Bytes(), &det2DTO)
	if det2DTO.Status != execution.StatusFailed {
		t.Fatalf("job rejected at Dual Gate #2 expected Failed, got %s", det2DTO.Status)
	}

	// Scenario 3: Editing scope on unconsumed Approved approval auto-invalidates it & blocks execute (409).
	_, tgt3, _, app3 := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookieA, origin, "Reg Scope Invalid")
	if putScope := doAuthRequest(t, ih.authTestHarness, http.MethodPut, "/api/v1/targets/"+tgt3+"/scope", `{
		"allowed_hosts": ["exec-target.example.com"],
		"include_paths": ["/checkout/*"],
		"exclude_paths": [],
		"allowed_methods": ["GET", "POST"],
		"allow_active_scan": false,
		"max_requests_per_sec": 5,
		"max_crawl_depth": 2,
		"privacy_level": "confidential"
	}`, cookieA, origin); putScope.Code != http.StatusOK {
		t.Fatalf("PUT scope status = %d; body=%s", putScope.Code, putScope.Body.String())
	}
	if execInvalid := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+app3.ID+"/execute", "", cookieA, origin); execInvalid.Code != http.StatusConflict {
		t.Fatalf("execute invalidated approval status = %d, want 409; body=%s", execInvalid.Code, execInvalid.Body.String())
	}

	if _, err := ih.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("auditSvc.VerifyChain failed after security regressions: %v", err)
	}
}
