package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/target"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

type execHTTPHarness struct {
	*authTestHarness
	execRepo *execution.Repository
	execSvc  *execution.Service
	execH    *handlers.ExecutionHandler
}

func setupExecutionHTTPTest(t *testing.T, pollInterval, heartbeatInterval time.Duration) *execHTTPHarness {
	t.Helper()
	h := setupAuthHarness(t, false)
	if delta := time.Now().UTC().Sub(h.now()); delta > 0 {
		h.advanceTime(delta)
	}

	execRepo, err := execution.NewRepository(h.db)
	if err != nil {
		t.Fatalf("execution.NewRepository: %v", err)
	}
	execSvc, err := execution.NewService(
		h.db, execRepo, h.auditSvc,
		execution.WithNowFunc(h.now),
		execution.WithApprovalExpirer(h.approvalSvc),
		execution.WithEnqueueDeps(h.approvalSvc, h.planRepo, h.targetRepo, h.scopeRepo),
	)
	if err != nil {
		t.Fatalf("execution.NewService: %v", err)
	}
	execHandler := handlers.NewExecutionHandlerWithIntervals(execSvc, h.logger, pollInterval, heartbeatInterval)

	h.router = httpapi.NewRouterWithDeps(h.cfg, h.logger, httpapi.Dependencies{
		DB:                   h.db,
		AuthSvc:              h.authSvc,
		AuthHandler:          h.authHandler,
		AuditHandler:         h.auditHandler,
		ProjectHandler:       h.projHandler,
		TargetHandler:        h.targetHandler,
		ScopeHandler:         h.scopeHandler,
		TargetAccountHandler: h.targetAccountHandler,
		AIModelHandler:       h.aiModelHandler,
		FeatureHandler:       h.featureHandler,
		PlanHandler:          h.planHandler,
		TestCaseHandler:      h.testCaseHandler,
		ApprovalHandler:      h.approvalHandler,
		ExecutionHandler:     execHandler,
	})

	return &execHTTPHarness{
		authTestHarness: h,
		execRepo:        execRepo,
		execSvc:         execSvc,
		execH:           execHandler,
	}
}

func createApprovedPlanHTTPFixture(
	t *testing.T,
	eh *execHTTPHarness,
	cookie *http.Cookie,
	origin string,
	projName string,
) (projID string, tgtID string, planID string, appDTO handlers.ApprovalDTO) {
	t.Helper()

	proj := createTestProject(t, eh.authTestHarness, cookie, projName)

	tgtRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Auth Target",
		"web_url": "https://exec-target.example.com",
		"authorization_status": "declared_authorized",
		"authorization_note": "Authorized for E4-T04-E testing",
		"is_private_lab": false,
		"private_lab_endpoints": []
	}`, cookie, origin)
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("create target status = %d; body=%s", tgtRec.Code, tgtRec.Body.String())
	}
	var tgtDTO handlers.ProjectTargetDTO
	if err := json.Unmarshal(tgtRec.Body.Bytes(), &tgtDTO); err != nil {
		t.Fatalf("decode target: %v", err)
	}

	tcRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-cases", fmt.Sprintf(`{
		"target_id": %q,
		"classification": "Positive",
		"title": "Submit Checkout Form",
		"objective": "Verify checkout validation and confirmation banner",
		"source_type": "manual",
		"priority": "High",
		"steps": [{"action": "navigate", "target": "https://exec-target.example.com/checkout"}],
		"expected_result": "Confirmation displayed"
	}`, tgtDTO.ID), cookie, origin)
	if tcRec.Code != http.StatusCreated {
		t.Fatalf("create test case status = %d; body=%s", tcRec.Code, tcRec.Body.String())
	}
	var tcDTO handlers.TestCaseDetailDTO
	if err := json.Unmarshal(tcRec.Body.Bytes(), &tcDTO); err != nil {
		t.Fatalf("decode test case: %v", err)
	}

	revRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/test-cases/"+tcDTO.ID+"/review", `{
		"decision": "approved",
		"review_note": "LGTM"
	}`, cookie, origin)
	if revRec.Code != http.StatusOK {
		t.Fatalf("review approve status = %d; body=%s", revRec.Code, revRec.Body.String())
	}

	planRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Checkout Smoke",
		"scan_mode": "functional",
		"parameters": {"timeout_seconds": 300},
		"test_case_ids": [%q],
		"status": "ready"
	}`, tgtDTO.ID, tcDTO.ID), cookie, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create automation plan status = %d; body=%s", planRec.Code, planRec.Body.String())
	}
	var planDTO handlers.TestPlanDetailDTO
	if err := json.Unmarshal(planRec.Body.Bytes(), &planDTO); err != nil {
		t.Fatalf("decode plan: %v", err)
	}

	reqAppRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/test-plans/"+planDTO.ID+"/approvals", "", cookie, origin)
	if reqAppRec.Code != http.StatusCreated {
		t.Fatalf("request approval status = %d; body=%s", reqAppRec.Code, reqAppRec.Body.String())
	}
	var pendingApp handlers.ApprovalDTO
	if err := json.Unmarshal(reqAppRec.Body.Bytes(), &pendingApp); err != nil {
		t.Fatalf("decode pending approval: %v", err)
	}

	aprRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+pendingApp.ID+"/approve", fmt.Sprintf(`{
		"expected_plan_hash": %q,
		"decision_note": "Approved for E4-T04-E HTTP tests"
	}`, pendingApp.PlanHash), cookie, origin)
	if aprRec.Code != http.StatusOK {
		t.Fatalf("approve status = %d; body=%s", aprRec.Code, aprRec.Body.String())
	}
	if err := json.Unmarshal(aprRec.Body.Bytes(), &appDTO); err != nil {
		t.Fatalf("decode approved approval: %v", err)
	}
	return proj.ID, tgtDTO.ID, planDTO.ID, appDTO
}

func TestExecutionHTTPLifecycleAuthzAndSanitizationIntegration(t *testing.T) {
	eh := setupExecutionHTTPTest(t, 100*time.Millisecond, 200*time.Millisecond)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	// Suppress unused import warnings when compiling helpers.
	_ = target.ErrNotFound
	_ = plan.ErrNotFound
	_ = testcase.ErrNotFound
	_ = approval.ErrNotFound

	credA := randomAuthCredential(t, "exec-owner-a")
	userA, err := eh.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "exec-a@sentriq.local",
		FullName: "Exec Owner A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser(A): %v", err)
	}
	loginA := func() *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, userA.Email, credA)))
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		eh.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login A failed: %d %s", rec.Code, rec.Body.String())
		}
		return findCookie(rec.Result().Cookies(), "sentriq_access_token")
	}
	cookieA := loginA()
	_, cookieB := seedAndLoginQAUser(t, eh.authTestHarness, "exec-b@sentriq.local", "Exec Owner B", false, userA.ID)

	projA, _, _, appA := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "Exec Project A")
	_, _, _, appA2 := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "Exec Project A2")
	_, _, _, appExp := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "Exec Project Expired")
	projB, _, _, _ := createApprovedPlanHTTPFixture(t, eh, cookieB, origin, "Exec Project B")
	_ = projB

	// 1. Unauthenticated requests must return 401.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/executions"},
		{http.MethodPost, "/api/v1/approvals/" + appA.ID + "/execute"},
		{http.MethodGet, "/api/v1/executions/11111111-1111-4111-8111-111111111111"},
		{http.MethodPost, "/api/v1/executions/11111111-1111-4111-8111-111111111111/retry"},
		{http.MethodPost, "/api/v1/executions/11111111-1111-4111-8111-111111111111/cancel"},
		{http.MethodGet, "/api/v1/executions/11111111-1111-4111-8111-111111111111/events"},
	} {
		rec := doAuthRequest(t, eh.authTestHarness, tc.method, tc.path, "", nil, origin)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauthenticated status = %d, want 401; body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Cross-user execute attempt MUST be rejected with 403 Forbidden without consuming approval.
	if crossExec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", "", cookieB, origin); crossExec.Code != http.StatusForbidden {
		t.Fatalf("cross-user execute status = %d, want 403; body=%s", crossExec.Code, crossExec.Body.String())
	}

	// 3. Reject unknown JSON field on /execute (OpenAPI additionalProperties: false) & invalid UUID.
	if badBody := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", `{"unknown":true}`, cookieA, origin); badBody.Code != http.StatusBadRequest {
		t.Fatalf("unknown field on /execute status = %d, want 400; body=%s", badBody.Code, badBody.Body.String())
	}
	if badUUID := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/executions/not-a-uuid", "", cookieA, origin); badUUID.Code != http.StatusBadRequest {
		t.Fatalf("invalid UUID on /executions/{id} status = %d, want 400", badUUID.Code)
	}

	// 4. Execute with idempotency_key -> 202 Accepted; replay with same key returns same job without 409!
	idempKey := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	execRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", fmt.Sprintf(`{"idempotency_key":%q}`, idempKey), cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status = %d, want 202; body=%s", execRec.Code, execRec.Body.String())
	}
	var queuedResp handlers.ExecutionQueuedResponseDTO
	if err := json.Unmarshal(execRec.Body.Bytes(), &queuedResp); err != nil {
		t.Fatalf("decode queuedResp: %v", err)
	}
	if queuedResp.AttemptNumber != 1 || queuedResp.Status != execution.StatusQueued || queuedResp.VerifiedPlanHash != appA.PlanHash {
		t.Fatalf("unexpected ExecutionQueuedResponse: %+v", queuedResp)
	}

	// Idempotent replay with same key returns same execution_id.
	replayRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", fmt.Sprintf(`{"idempotency_key":%q}`, idempKey), cookieA, origin)
	if replayRec.Code != http.StatusAccepted {
		t.Fatalf("idempotent replay status = %d, want 202; body=%s", replayRec.Code, replayRec.Body.String())
	}
	var replayResp handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(replayRec.Body.Bytes(), &replayResp)
	if replayResp.ExecutionID != queuedResp.ExecutionID {
		t.Fatalf("idempotent replay created new job %s != %s", replayResp.ExecutionID, queuedResp.ExecutionID)
	}

	// Different/no idempotency_key on already-consumed approval -> 409 APPROVAL_CONSUMED!
	reExecRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", "", cookieA, origin)
	if reExecRec.Code != http.StatusConflict {
		t.Fatalf("re-execute consumed approval status = %d, want 409; body=%s", reExecRec.Code, reExecRec.Body.String())
	}

	// Expired approval MUST be rejected with 409 (re-login after advancing mock clock past 15m JWT TTL).
	eh.advanceTime(25 * time.Hour)
	cookieAfter25h := loginA()
	expRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appExp.ID+"/execute", "", cookieAfter25h, origin)
	if expRec.Code != http.StatusConflict {
		t.Fatalf("expired approval execute status = %d, want 409; body=%s", expRec.Code, expRec.Body.String())
	}
	eh.advanceTime(-25 * time.Hour)

	// 5. Cross-user access on User A's execution MUST fail with 403 on detail, retry, cancel, events.
	for _, ep := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/executions/" + queuedResp.ExecutionID, ""},
		{http.MethodPost, "/api/v1/executions/" + queuedResp.ExecutionID + "/retry", `{"reason":"cross user attempt"}`},
		{http.MethodPost, "/api/v1/executions/" + queuedResp.ExecutionID + "/cancel", ""},
		{http.MethodGet, "/api/v1/executions/" + queuedResp.ExecutionID + "/events", ""},
	} {
		rec := doAuthRequest(t, eh.authTestHarness, ep.method, ep.path, ep.body, cookieB, origin)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-user %s %s status = %d, want 403; body=%s", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// User B listing with User A's project_id sees 0 items (ownership isolated).
	listB := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/executions?project_id="+projA, "", cookieB, origin)
	if listB.Code != http.StatusOK {
		t.Fatalf("list B status = %d", listB.Code)
	}
	var pageB handlers.PaginatedExecutionsDTO
	_ = json.Unmarshal(listB.Body.Bytes(), &pageB)
	if len(pageB.Items) != 0 || pageB.Pagination.TotalItems != 0 {
		t.Fatalf("User B saw User A executions: %+v", pageB)
	}

	// User A listing & filtering works.
	listA := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/executions?project_id="+projA+"&module=automation&status=Queued", "", cookieA, origin)
	if listA.Code != http.StatusOK {
		t.Fatalf("list A status = %d; body=%s", listA.Code, listA.Body.String())
	}
	var pageA handlers.PaginatedExecutionsDTO
	_ = json.Unmarshal(listA.Body.Bytes(), &pageA)
	if len(pageA.Items) != 1 || pageA.Items[0].ID != queuedResp.ExecutionID {
		t.Fatalf("unexpected list A result: %+v", pageA)
	}

	// 6. Sanitization guarantee: even with dispatching sentinel & execution_results present,
	// GET /executions/{id} never leaks dispatching:*, container_id, frozen_test_cases, or secrets.
	if _, err := eh.db.ExecContext(ctx, `UPDATE execution_jobs SET container_id = 'dispatching:internal-secret-nonce' WHERE id = $1`, queuedResp.ExecutionID); err != nil {
		t.Fatalf("set sentinel container_id: %v", err)
	}
	if _, err := eh.db.ExecContext(ctx, `
		INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, ai_summary, duration_ms)
		VALUES ($1, $2, 'Passed', '{"passed":1}'::jsonb, 'Observed checkout passed.', 1234)`,
		projA, queuedResp.ExecutionID,
	); err != nil {
		t.Fatalf("insert execution_results: %v", err)
	}
	detRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/executions/"+queuedResp.ExecutionID, "", cookieA, origin)
	if detRec.Code != http.StatusOK {
		t.Fatalf("get detail status = %d; body=%s", detRec.Code, detRec.Body.String())
	}
	rawDet := detRec.Body.String()
	for _, forbidden := range []string{"dispatching:", "internal-secret-nonce", "container_id", "frozen_test_cases", "resource_limits"} {
		if strings.Contains(rawDet, forbidden) {
			t.Fatalf("execution detail leaked internal field/value %q in JSON: %s", forbidden, rawDet)
		}
	}
	var detDTO handlers.ExecutionDetailDTO
	if err := json.Unmarshal(detRec.Body.Bytes(), &detDTO); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detDTO.Result == nil || detDTO.Result.Outcome != "Passed" || detDTO.Result.DurationMs != 1234 {
		t.Fatalf("expected execution result attached cleanly, got %+v", detDTO.Result)
	}

	// 7. Zero-contact Retry HTTP API + Concurrency safety + Denial rules:
	// First make a fresh Queued job on appA2 (empty body -> no idempotency key -> succeeds).
	exec2Rec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA2.ID+"/execute", "", cookieA, origin)
	if exec2Rec.Code != http.StatusAccepted {
		t.Fatalf("execute appA2 status = %d; body=%s", exec2Rec.Code, exec2Rec.Body.String())
	}
	var job2Resp handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(exec2Rec.Body.Bytes(), &job2Resp)

	// Retry blocked while job is still Queued (status != Failed) -> 409 + reason too short -> 400.
	if shortRetry := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+job2Resp.ExecutionID+"/retry", `{"reason":"no"}`, cookieA, origin); shortRetry.Code != http.StatusBadRequest {
		t.Fatalf("short retry reason status = %d, want 400", shortRetry.Code)
	}
	if blockedQueued := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+job2Resp.ExecutionID+"/retry", `{"reason":"cannot retry queued"}`, cookieA, origin); blockedQueued.Code != http.StatusConflict {
		t.Fatalf("retry on Queued job status = %d, want 409; body=%s", blockedQueued.Code, blockedQueued.Body.String())
	}

	// Claim queuedResp first (goes to Validating), then claim job2Resp (goes to Validating).
	if _, _, err := eh.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-http-retry"}); err != nil {
		t.Fatalf("ClaimNextJob 1: %v", err)
	}
	if _, _, err := eh.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-http-retry-2"}); err != nil {
		t.Fatalf("ClaimNextJob 2: %v", err)
	}

	infraFail := execution.FailureInfraStartup
	infraErrMsg := "pre-launch image error"
	if _, err := eh.execSvc.Transition(ctx, job2Resp.ExecutionID, execution.StatusFailed, execution.TransitionOptions{
		FailureClassification: &infraFail,
		ErrorMessage:          &infraErrMsg,
	}); err != nil {
		t.Fatalf("Transition job2 Failed(infra): %v", err)
	}

	// Concurrent retry race against job2: two goroutines simultaneously call POST /retry.
	// Exactly 1 MUST return 202 (attempt 2) and 1 MUST return 409!
	var wg sync.WaitGroup
	codes := make([]int, 2)
	retryIDs := make([]string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+job2Resp.ExecutionID+"/retry",
				`{"reason":"Worker failed during startup before target contact"}`, cookieA, origin)
			codes[idx] = rec.Code
			if rec.Code == http.StatusAccepted {
				var rDTO handlers.RetryQueuedResponseDTO
				_ = json.Unmarshal(rec.Body.Bytes(), &rDTO)
				retryIDs[idx] = rDTO.ExecutionID
			}
		}(i)
	}
	wg.Wait()

	acceptedCount, conflictCount := 0, 0
	var retryExecID string
	for i, c := range codes {
		switch c {
		case http.StatusAccepted:
			acceptedCount++
			retryExecID = retryIDs[i]
		case http.StatusConflict:
			conflictCount++
		}
	}
	if acceptedCount != 1 || conflictCount != 1 || retryExecID == "" {
		t.Fatalf("concurrent retry expected 1x202 + 1x409, got codes=%v retryIDs=%v", codes, retryIDs)
	}

	// Retry attempt on child (attempt 2) MUST be rejected with 409 RETRY_NOT_ELIGIBLE (max 1 retry).
	if retryOfRetry := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+retryExecID+"/retry",
		`{"reason":"attempt 3 should fail"}`, cookieA, origin); retryOfRetry.Code != http.StatusConflict {
		t.Fatalf("attempt 3 retry status = %d, want 409; body=%s", retryOfRetry.Code, retryOfRetry.Body.String())
	}

	// 8. Cancellation semantics & truthfulness:
	// Cancel Validating queuedResp -> 200 Cancelled; repeat cancel -> 200 Cancelled idempotent;
	// verify audit_logs truthfully has runtime_terminated=false & runtime_stop_pending=true!
	cancelRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+queuedResp.ExecutionID+"/cancel", `{"reason":"User aborted run"}`, cookieA, origin)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("cancel Validating job status = %d, want 200; body=%s", cancelRec.Code, cancelRec.Body.String())
	}
	var cancelledJob handlers.ExecutionJobDTO
	_ = json.Unmarshal(cancelRec.Body.Bytes(), &cancelledJob)
	if cancelledJob.Status != execution.StatusCancelled || cancelledJob.FailureClassification == nil || *cancelledJob.FailureClassification != execution.FailureCancelled {
		t.Fatalf("unexpected cancelled DTO: %+v", cancelledJob)
	}
	// Idempotent re-cancel returns 200 Cancelled cleanly.
	reCancel := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+queuedResp.ExecutionID+"/cancel", "", cookieA, origin)
	if reCancel.Code != http.StatusOK {
		t.Fatalf("idempotent re-cancel status = %d, want 200", reCancel.Code)
	}
	// Cancel already-Failed job2 MUST return 409.
	if cancelFailed := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+job2Resp.ExecutionID+"/cancel", "", cookieA, origin); cancelFailed.Code != http.StatusConflict {
		t.Fatalf("cancel Failed job status = %d, want 409; body=%s", cancelFailed.Code, cancelFailed.Body.String())
	}

	// Verify truthful audit_logs metadata for runtime_terminated=false.
	logsPage, err := eh.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &projA,
		EventType: strPtrExecutionTest("execution.cancelled"),
		Limit:     10,
	})
	if err != nil || len(logsPage.Items) == 0 {
		t.Fatalf("list execution.cancelled audit logs: err=%v len=%d", err, len(logsPage.Items))
	}
	meta := logsPage.Items[0].Metadata
	if rt, ok := meta["runtime_terminated"].(bool); !ok || rt {
		t.Fatalf("audit execution.cancelled must truthfully record runtime_terminated=false, got %v", meta)
	}
	if sp, ok := meta["runtime_stop_pending"].(bool); !ok || !sp {
		t.Fatalf("audit execution.cancelled for Validating job must record runtime_stop_pending=true, got %v", meta)
	}
}

func TestExecutionSSEStreamTimeoutSeparationHeartbeatAndDisconnectIntegration(t *testing.T) {
	eh := setupExecutionHTTPTest(t, 40*time.Millisecond, 60*time.Millisecond)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "sse-owner")
	userA, err := eh.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "sse-owner@sentriq.local",
		FullName: "SSE Owner",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, userA.Email, credA)))
	reqLogin.Header.Set("Origin", origin)
	recLogin := httptest.NewRecorder()
	eh.router.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login status = %d; body=%s", recLogin.Code, recLogin.Body.String())
	}
	cookieA := findCookie(recLogin.Result().Cookies(), "sentriq_access_token")

	_, _, _, appA := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "SSE Project")

	execRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appA.ID+"/execute", "", cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status = %d; body=%s", execRec.Code, execRec.Body.String())
	}
	var queued handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &queued)

	// Start a real TCP HTTP server with tight 80ms RequestTimeout and 180ms WriteTimeout!
	// This directly proves SSE bypasses BOTH chimw.Timeout(cfg.RequestTimeout) AND http.Server.WriteTimeout,
	// while normal REST endpoints return 504 on RequestTimeout before WriteTimeout fires.
	tightCfg := eh.cfg
	tightCfg.RequestTimeout = 80 * time.Millisecond
	tightCfg.WriteTimeout = 180 * time.Millisecond

	router := httpapi.NewRouterWithDeps(tightCfg, eh.logger, httpapi.Dependencies{
		DB:                   eh.db,
		AuthSvc:              eh.authSvc,
		AuthHandler:          eh.authHandler,
		AuditHandler:         eh.auditHandler,
		ProjectHandler:       eh.projHandler,
		TargetHandler:        eh.targetHandler,
		ScopeHandler:         eh.scopeHandler,
		TargetAccountHandler: eh.targetAccountHandler,
		AIModelHandler:       eh.aiModelHandler,
		FeatureHandler:       eh.featureHandler,
		PlanHandler:          eh.planHandler,
		TestCaseHandler:      eh.testCaseHandler,
		ApprovalHandler:      eh.approvalHandler,
		ExecutionHandler:     eh.execH,
	})

	srv := httpapi.NewServerWithDeps(tightCfg, eh.logger, httpapi.Dependencies{
		DB:                   eh.db,
		AuthSvc:              eh.authSvc,
		AuthHandler:          eh.authHandler,
		AuditHandler:         eh.auditHandler,
		ProjectHandler:       eh.projHandler,
		TargetHandler:        eh.targetHandler,
		ScopeHandler:         eh.scopeHandler,
		TargetAccountHandler: eh.targetAccountHandler,
		AIModelHandler:       eh.aiModelHandler,
		FeatureHandler:       eh.featureHandler,
		PlanHandler:          eh.planHandler,
		TestCaseHandler:      eh.testCaseHandler,
		ApprovalHandler:      eh.approvalHandler,
		ExecutionHandler:     eh.execH,
	})
	_ = srv

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	httpSrv := &http.Server{
		Handler:           router,
		ReadTimeout:       tightCfg.ReadTimeout,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      tightCfg.WriteTimeout,
		IdleTimeout:       tightCfg.IdleTimeout,
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = httpSrv.Serve(ln)
	}()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = httpSrv.Shutdown(shutCtx)
		<-srvDone
	}()

	baseURL := "http://" + ln.Addr().String()

	// 0. Prove non-streaming REST endpoints STILL enforce tightCfg.RequestTimeout (120ms -> 504):
	// Hold a FOR UPDATE lock on appA's execution job row for 300ms while calling POST /cancel.
	lockTx, err := eh.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lockTx: %v", err)
	}
	var lockedID string
	if err := lockTx.QueryRowContext(ctx, `SELECT id::text FROM execution_jobs WHERE id = $1 FOR UPDATE`, queued.ExecutionID).Scan(&lockedID); err != nil {
		_ = lockTx.Rollback()
		t.Fatalf("lock execution_jobs row: %v", err)
	}
	restReq, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/executions/"+queued.ExecutionID+"/cancel", nil)
	if err != nil {
		_ = lockTx.Rollback()
		t.Fatalf("new cancel timeout probe: %v", err)
	}
	restReq.AddCookie(cookieA)
	restReq.Header.Set("Origin", origin)
	restResp, err := (&http.Client{Timeout: 2 * time.Second}).Do(restReq)
	_ = lockTx.Rollback()
	if err != nil {
		t.Fatalf("REST timeout probe call: %v", err)
	}
	_ = restResp.Body.Close()
	if restResp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("blocked non-streaming REST route expected 504 Gateway Timeout from RequestTimeout=80ms, got %d", restResp.StatusCode)
	}

	// 1. Connect SSE stream, verify headers + stay open > 320ms (well past 120ms WriteTimeout & RequestTimeout)
	// receiving >= 2 heartbeats + live status transition + terminal completed event!
	streamCtx, streamCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer streamCancel()

	sseReq, err := http.NewRequestWithContext(streamCtx, http.MethodGet, baseURL+"/api/v1/executions/"+queued.ExecutionID+"/events", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	sseReq.AddCookie(cookieA)
	sseReq.Header.Set("Origin", origin)
	sseReq.Header.Set("Last-Event-ID", "42")

	resp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		t.Fatalf("SSE status = %d, want 200; body=%s", resp.StatusCode, string(bodyBytes))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type = %q, want text/event-stream", ct)
	}

	type sseFrame struct {
		event string
		data  string
	}
	framesCh := make(chan sseFrame, 32)
	readErrCh := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		var curEvent, curData string
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case line == "":
				if curEvent != "" || curData != "" {
					framesCh <- sseFrame{event: curEvent, data: curData}
					curEvent, curData = "", ""
				}
			case strings.HasPrefix(line, "event:"):
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				curData = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
		readErrCh <- scanner.Err()
	}()

	// Verify initial Queued snapshot & wait past 280ms (> 2x WriteTimeout/RequestTimeout!) collecting heartbeats.
	startStream := time.Now()
	gotInitialStatus := false
	heartbeatCount := 0
	for heartbeatCount < 2 {
		select {
		case fr := <-framesCh:
			for _, forbidden := range []string{"dispatching:", "container_id", "frozen_test_cases", "resource_limits"} {
				if strings.Contains(fr.data, forbidden) {
					t.Fatalf("SSE leaked forbidden field %q: %s", forbidden, fr.data)
				}
			}
			switch fr.event {
			case "status":
				gotInitialStatus = true
				if !strings.Contains(fr.data, `"replay_mode":"snapshot_on_reconnect"`) {
					t.Fatalf("expected replay_mode=snapshot_on_reconnect in status payload, got: %s", fr.data)
				}
			case "heartbeat":
				heartbeatCount++
			}
		case err := <-readErrCh:
			t.Fatalf("SSE closed unexpectedly before heartbeats completed (elapsed=%s): err=%v", time.Since(startStream), err)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for SSE heartbeats (gotInitial=%v, heartbeats=%d)", gotInitialStatus, heartbeatCount)
		}
	}
	// Guarantee stream survived well past BOTH 80ms RequestTimeout and 180ms WriteTimeout cleanly.
	time.Sleep(240 * time.Millisecond)

	// Transition job in DB to Validating -> Cancelled while SSE stream is active -> assert status & completed delivered!
	if _, ok, err := eh.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-sse-live"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	cancelRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+queued.ExecutionID+"/cancel", `{"reason":"finish sse"}`, cookieA, origin)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("cancel during SSE status = %d", cancelRec.Code)
	}

	gotCompleted := false
	deadline := time.After(2 * time.Second)
	for !gotCompleted {
		select {
		case fr := <-framesCh:
			if fr.event == "completed" && strings.Contains(fr.data, `"status":"Cancelled"`) {
				gotCompleted = true
			}
		case err := <-readErrCh:
			if err != nil {
				t.Fatalf("SSE stream read err: %v", err)
			}
			if !gotCompleted {
				t.Fatal("SSE closed before sending completed event")
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE completed event")
		}
	}

	// 2. Disconnect test on active Queued job: verify zero leaked goroutines when client disconnects abruptly.
	_, _, _, appDisconnect := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "SSE Disconnect Project")
	execDisc := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDisconnect.ID+"/execute", "", cookieA, origin)
	if execDisc.Code != http.StatusAccepted {
		t.Fatalf("execute disconnect status = %d", execDisc.Code)
	}
	var discJob handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execDisc.Body.Bytes(), &discJob)

	baseG := runtime.NumGoroutine()
	discCtx, discCancel := context.WithCancel(context.Background())
	discReq, _ := http.NewRequestWithContext(discCtx, http.MethodGet, baseURL+"/api/v1/executions/"+discJob.ExecutionID+"/events", nil)
	discReq.AddCookie(cookieA)
	discReq.Header.Set("Origin", origin)

	discResp, err := (&http.Client{}).Do(discReq)
	if err != nil {
		t.Fatalf("SSE disconnect connect: %v", err)
	}
	buf := make([]byte, 256)
	_, _ = discResp.Body.Read(buf)
	discCancel()
	_ = discResp.Body.Close()

	runtime.Gosched()
	time.Sleep(80 * time.Millisecond)
	if afterG := runtime.NumGoroutine(); afterG > baseG+2 {
		t.Fatalf("SSE disconnect leaked goroutines: before=%d after=%d", baseG, afterG)
	}
}

func strPtrExecutionTest(s string) *string { return &s }
