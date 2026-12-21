package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/target"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

func TestApprovalWorkflowOwnershipRetryInvalidationAndExpirationIntegration(t *testing.T) {
	h := setupAuthHarness(t, false)
	if delta := time.Now().UTC().Sub(h.now()); delta > 0 {
		h.advanceTime(delta)
	}
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "apr-owner-a")
	userA, err := h.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "apr-owner-a@sentriq.local",
		FullName: "Owner A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser(A): %v", err)
	}
	loginUserA := func() *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, userA.Email, credA)))
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login(%s) failed: status=%d body=%s", userA.Email, rec.Code, rec.Body.String())
		}
		ck := findCookie(rec.Result().Cookies(), httpx.AccessTokenCookieName)
		if ck == nil {
			t.Fatalf("missing access cookie")
		}
		return ck
	}
	cookieA := loginUserA()
	_, cookieB := seedAndLoginQAUser(t, h, "apr-owner-b@sentriq.local", "Owner B", false, userA.ID)

	projA := createTestProject(t, h, cookieA, "Approval Gov Project A")
	projB := createTestProject(t, h, cookieB, "Approval Gov Project B")

	// Unready target fails readiness gate (422) until authorized + approved test case attached.
	tgtDraftRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Draft Pending App",
		"web_url": "https://gov-app.example.com",
		"authorization_status": "pending_verification",
		"authorization_note": "Awaiting signoff",
		"is_private_lab": false,
		"private_lab_endpoints": []
	}`, cookieA, origin)
	if tgtDraftRec.Code != http.StatusCreated {
		t.Fatalf("create draft target status = %d; body=%s", tgtDraftRec.Code, tgtDraftRec.Body.String())
	}
	var tgtA handlers.ProjectTargetDTO
	if err := json.Unmarshal(tgtDraftRec.Body.Bytes(), &tgtA); err != nil {
		t.Fatalf("decode tgtA: %v", err)
	}

	secPlanRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/security/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Passive Security Baseline",
		"scan_mode": "passive",
		"tools": ["zap"],
		"status": "ready"
	}`, tgtA.ID), cookieA, origin)
	if secPlanRec.Code != http.StatusCreated {
		t.Fatalf("create passive plan status = %d; body=%s", secPlanRec.Code, secPlanRec.Body.String())
	}
	var secPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(secPlanRec.Body.Bytes(), &secPlan); err != nil {
		t.Fatalf("decode secPlan: %v", err)
	}

	// Plan on pending_declaration target cannot request approval -> 422.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+secPlan.ID+"/approvals", "", cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unready plan approval request status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}

	// Mark target declared_authorized; because target snapshot changed after secPlan was saved,
	// secPlan has live drift -> RequestForPlan MUST refuse stale plan_hash with 409 until plan is synced.
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+tgtA.ID, `{"authorization_status":"declared_authorized"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("authorize target status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if driftedRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+secPlan.ID+"/approvals", "", cookieA, origin); driftedRec.Code != http.StatusConflict {
		t.Fatalf("drifted plan approval request status = %d, want 409; body=%s", driftedRec.Code, driftedRec.Body.String())
	}

	// Re-save secPlan to recompute canonical plan_hash against authorized target.
	syncRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+secPlan.ID, `{"title":"Passive Security Baseline Synced"}`, cookieA, origin)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("sync drifted secPlan status = %d; body=%s", syncRec.Code, syncRec.Body.String())
	}
	if err := json.Unmarshal(syncRec.Body.Bytes(), &secPlan); err != nil {
		t.Fatalf("decode synced secPlan: %v", err)
	}

	// 1. Request approval -> 201 Pending Approval.
	reqRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+secPlan.ID+"/approvals", "", cookieA, origin)
	if reqRec.Code != http.StatusCreated {
		t.Fatalf("request approval status = %d, want 201; body=%s", reqRec.Code, reqRec.Body.String())
	}
	var app1 handlers.ApprovalDTO
	if err := json.Unmarshal(reqRec.Body.Bytes(), &app1); err != nil {
		t.Fatalf("decode app1: %v", err)
	}
	if app1.Status != approval.StatusPendingApproval || app1.EffectiveState != approval.StatusPendingApproval {
		t.Fatalf("unexpected initial state: status=%q effective=%q", app1.Status, app1.EffectiveState)
	}
	if app1.IsConsumed || app1.IsExpired || app1.MaxExecutions != 1 || app1.ExecutionsUsed != 0 {
		t.Fatalf("unexpected initial quota/flags: %+v", app1)
	}

	// Duplicate active approval request on same plan MUST return 409 CONFLICT.
	if dupRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+secPlan.ID+"/approvals", "", cookieA, origin); dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate approval request status = %d, want 409; body=%s", dupRec.Code, dupRec.Body.String())
	}

	// 2. Reject requires >= 3 char note (400 if empty/short), transitions Pending -> Rejected (200),
	// and allows submitting a fresh approval afterwards.
	if badRej := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+app1.ID+"/reject", `{"decision_note":"no"}`, cookieA, origin); badRej.Code != http.StatusBadRequest {
		t.Fatalf("short reject note status = %d, want 400; body=%s", badRej.Code, badRej.Body.String())
	}
	rejRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+app1.ID+"/reject", `{"decision_note":"Perlu verifikasi scope tambahan"}`, cookieA, origin)
	if rejRec.Code != http.StatusOK {
		t.Fatalf("reject status = %d, want 200; body=%s", rejRec.Code, rejRec.Body.String())
	}
	var rejectedDTO handlers.ApprovalDTO
	if err := json.Unmarshal(rejRec.Body.Bytes(), &rejectedDTO); err != nil {
		t.Fatalf("decode rejectedDTO: %v", err)
	}
	if rejectedDTO.Status != approval.StatusRejected || rejectedDTO.EffectiveState != approval.StatusRejected || rejectedDTO.DecidedBy == nil || *rejectedDTO.DecidedBy != userA.ID {
		t.Fatalf("unexpected rejected DTO: %+v", rejectedDTO)
	}
	// Approving a rejected approval MUST return 409.
	if reApprove := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+app1.ID+"/approve",
		fmt.Sprintf(`{"expected_plan_hash":%q}`, app1.PlanHash), cookieA, origin); reApprove.Code != http.StatusConflict {
		t.Fatalf("approve rejected approval status = %d, want 409; body=%s", reApprove.Code, reApprove.Body.String())
	}

	// Submit new approval after rejection.
	req2Rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+secPlan.ID+"/approvals", "", cookieA, origin)
	if req2Rec.Code != http.StatusCreated {
		t.Fatalf("re-request approval status = %d, want 201; body=%s", req2Rec.Code, req2Rec.Body.String())
	}
	var app2 handlers.ApprovalDTO
	if err := json.Unmarshal(req2Rec.Body.Bytes(), &app2); err != nil {
		t.Fatalf("decode app2: %v", err)
	}

	// 3. Cross-user IDOR isolation (403 on every approval route & filter, list returns empty for User B).
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/test-plans/" + secPlan.ID + "/approvals", ""},
		{http.MethodGet, "/api/v1/approvals/" + app2.ID, ""},
		{http.MethodPost, "/api/v1/approvals/" + app2.ID + "/approve", fmt.Sprintf(`{"expected_plan_hash":%q}`, app2.PlanHash)},
		{http.MethodPost, "/api/v1/approvals/" + app2.ID + "/reject", `{"decision_note":"Hijack reject"}`},
		{http.MethodGet, "/api/v1/approvals?project_id=" + projA.ID, ""},
	} {
		rec := doAuthRequest(t, h, tc.method, tc.path, tc.body, cookieB, origin)
		if rec.Code != http.StatusForbidden {
			t.Errorf("cross-user %s %s status = %d, want 403; body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// Non-existent approval -> 404, malformed UUID -> 400.
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals/00000000-0000-4000-8000-000000000999", "", cookieA, origin); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown approval status = %d, want 404", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals/bad-uuid", "", cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad uuid approval status = %d, want 400", rec.Code)
	}
	// User B listing /approvals without filter or filtered to own projB must return 0 items from User A.
	listBRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals?project_id="+projB.ID, "", cookieB, origin)
	if listBRec.Code != http.StatusOK {
		t.Fatalf("listB status = %d; body=%s", listBRec.Code, listBRec.Body.String())
	}
	var listB handlers.PaginatedApprovalsDTO
	if err := json.Unmarshal(listBRec.Body.Bytes(), &listB); err != nil {
		t.Fatalf("decode listB: %v", err)
	}
	if len(listB.Items) != 0 {
		t.Fatalf("expected 0 approvals for userB, got %d", len(listB.Items))
	}

	// 4. Approve hash mismatch guard + concurrent Approve test (5 goroutines -> 1 success, 4 conflict).
	wrongHash := strings.Repeat("a", 64)
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+app2.ID+"/approve",
		fmt.Sprintf(`{"expected_plan_hash":%q,"decision_note":"Wrong hash"}`, wrongHash), cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("wrong expected_plan_hash approve status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}

	var wg sync.WaitGroup
	approveCodes := make(chan int, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+app2.ID+"/approve",
				fmt.Sprintf(`{"expected_plan_hash":%q,"decision_note":"Race approve %d"}`, app2.PlanHash, idx), cookieA, origin)
			approveCodes <- rec.Code
		}(i)
	}
	wg.Wait()
	close(approveCodes)
	okCount, conflictCount := 0, 0
	for code := range approveCodes {
		switch code {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected concurrent approve code %d", code)
		}
	}
	if okCount != 1 || conflictCount != 4 {
		t.Fatalf("concurrent approve counts = (ok=%d, conflict=%d), want (1, 4)", okCount, conflictCount)
	}

	// Verify 24h TTL expiration behavior via injected clock.
	get2Rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals/"+app2.ID, "", cookieA, origin)
	if get2Rec.Code != http.StatusOK {
		t.Fatalf("GET app2 status = %d", get2Rec.Code)
	}
	var approvedDTO handlers.ApprovalDTO
	if err := json.Unmarshal(get2Rec.Body.Bytes(), &approvedDTO); err != nil {
		t.Fatalf("decode approvedDTO: %v", err)
	}
	if approvedDTO.Status != approval.StatusApproved || approvedDTO.ExpiresAt == nil || approvedDTO.DecidedAt == nil {
		t.Fatalf("expected Approved with timestamps, got %+v", approvedDTO)
	}
	h.advanceTime(24*time.Hour + time.Minute)
	cookieA = loginUserA()
	getExpiredView := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals/"+app2.ID, "", cookieA, origin)
	if getExpiredView.Code != http.StatusOK {
		t.Fatalf("GET expired view status = %d; body=%s", getExpiredView.Code, getExpiredView.Body.String())
	}
	var expiredViewDTO handlers.ApprovalDTO
	if err := json.Unmarshal(getExpiredView.Body.Bytes(), &expiredViewDTO); err != nil {
		t.Fatalf("decode expiredViewDTO: %v", err)
	}
	if expiredViewDTO.EffectiveState != approval.StatusExpired || !expiredViewDTO.IsExpired {
		t.Fatalf("expected EffectiveState=Expired and IsExpired=true after 24h+, got %+v", expiredViewDTO)
	}
	// Attempting to consume an expired approval returns ErrAlreadyExpired.
	expTx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin expTx: %v", err)
	}
	if _, err := h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, expTx, approval.ActorContext{UserID: userA.ID}, app2.ID, secPlan.PlanHash); !errors.Is(err, approval.ErrAlreadyExpired) {
		_ = expTx.Rollback()
		t.Fatalf("consume expired approval err = %v, want ErrAlreadyExpired", err)
	}
	_ = expTx.Rollback()

	// ExpireOverdue transitions app2 in PostgreSQL to Status='Expired'.
	expiredIDs, err := h.approvalSvc.ExpireOverdue(ctx)
	if err != nil {
		t.Fatalf("ExpireOverdue failed: %v", err)
	}
	if len(expiredIDs) != 1 || expiredIDs[0] != app2.ID {
		t.Fatalf("ExpireOverdue IDs = %v, want [%s]", expiredIDs, app2.ID)
	}

	// Reset time to within valid window & create app3 for atomic consumption + rollback + retry tests.
	req3Rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+secPlan.ID+"/approvals", "", cookieA, origin)
	if req3Rec.Code != http.StatusCreated {
		t.Fatalf("request app3 status = %d, want 201; body=%s", req3Rec.Code, req3Rec.Body.String())
	}
	var app3 handlers.ApprovalDTO
	if err := json.Unmarshal(req3Rec.Body.Bytes(), &app3); err != nil {
		t.Fatalf("decode app3: %v", err)
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+app3.ID+"/approve",
		fmt.Sprintf(`{"expected_plan_hash":%q,"decision_note":"Ready for atomic execution"}`, app3.PlanHash), cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("approve app3 status = %d; body=%s", rec.Code, rec.Body.String())
	}

	// 5. Transaction rollback safety: consume quota then abort before execution_job insert completes -> quota stays 0.
	rbTx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin rbTx: %v", err)
	}
	if _, err := h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, rbTx, approval.ActorContext{UserID: userA.ID}, app3.ID, app3.PlanHash); err != nil {
		_ = rbTx.Rollback()
		t.Fatalf("consume in rbTx: %v", err)
	}
	_ = rbTx.Rollback()
	var usedAfterRB int
	if err := h.db.QueryRowContext(ctx, `SELECT executions_used FROM approvals WHERE id = $1::uuid`, app3.ID).Scan(&usedAfterRB); err != nil || usedAfterRB != 0 {
		t.Fatalf("executions_used after rollback = %d (err=%v), want 0", usedAfterRB, err)
	}

	// 6. Concurrent single-use consumption race (10 goroutines): ONLY 1 wins ConsumeForPrimaryExecutionTx + job insert.
	type consumeRes struct {
		jobID string
		err   error
	}
	results := make(chan consumeRes, 10)
	var cwg sync.WaitGroup
	for i := 0; i < 10; i++ {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			tx, err := h.db.BeginTx(ctx, nil)
			if err != nil {
				results <- consumeRes{err: err}
				return
			}
			defer func() { _ = tx.Rollback() }()

			consumed, err := h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, tx, approval.ActorContext{UserID: userA.ID}, app3.ID, app3.PlanHash)
			if err != nil {
				results <- consumeRes{err: err}
				return
			}
			var jid string
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO execution_jobs (
					project_id, test_plan_id, approval_id, verified_plan_hash, attempt_number,
					module, worker_type, status, triggered_by
				) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 1, 'security', 'zap', 'Queued', $5::uuid)
				RETURNING id::text`,
				consumed.ProjectID, consumed.TestPlanID, consumed.ID, consumed.PlanHash, userA.ID,
			).Scan(&jid); err != nil {
				results <- consumeRes{err: err}
				return
			}
			if err := tx.Commit(); err != nil {
				results <- consumeRes{err: err}
				return
			}
			results <- consumeRes{jobID: jid}
		}()
	}
	cwg.Wait()
	close(results)

	var primaryJobID string
	winCount, alreadyConsumedCount := 0, 0
	for res := range results {
		if res.err == nil {
			winCount++
			primaryJobID = res.jobID
			continue
		}
		if errors.Is(res.err, approval.ErrAlreadyConsumed) {
			alreadyConsumedCount++
			continue
		}
		t.Fatalf("unexpected concurrent consume err: %v", res.err)
	}
	if winCount != 1 || alreadyConsumedCount != 9 {
		t.Fatalf("concurrent consume = (wins=%d, alreadyConsumed=%d), want (1, 9)", winCount, alreadyConsumedCount)
	}

	// Verify API view of consumed approval reports EffectiveState="Consumed", IsConsumed=true, while Status="Approved".
	consumedViewRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals/"+app3.ID, "", cookieA, origin)
	var consumedDTO handlers.ApprovalDTO
	if err := json.Unmarshal(consumedViewRec.Body.Bytes(), &consumedDTO); err != nil {
		t.Fatalf("decode consumedDTO: %v", err)
	}
	if consumedDTO.Status != approval.StatusApproved || consumedDTO.EffectiveState != approval.EffectiveStateConsumed || !consumedDTO.IsConsumed || consumedDTO.ExecutionsUsed != 1 {
		t.Fatalf("unexpected consumed approval DTO: %+v", consumedDTO)
	}

	// 7. Zero-contact Retry Semantics (attempt_number = 2):
	// Mark attempt 1 Failed with target_contacted = false -> ValidateZeroContactRetryTx SUCCEEDS,
	// inserts attempt_number = 2 execution_job reusing app3 without re-consuming quota (stays 1).
	if _, err := h.db.ExecContext(ctx, `UPDATE execution_jobs SET status = 'Failed', target_contacted = FALSE WHERE id = $1::uuid`, primaryJobID); err != nil {
		t.Fatalf("mark target_contacted=false: %v", err)
	}
	retryTx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin retryTx: %v", err)
	}
	reusedApp, parentState, err := h.approvalSvc.ValidateZeroContactRetryTx(ctx, retryTx, userA.ID, primaryJobID, app3.PlanHash)
	if err != nil {
		_ = retryTx.Rollback()
		t.Fatalf("ValidateZeroContactRetryTx failed: %v", err)
	}
	if reusedApp.ID != app3.ID || reusedApp.ExecutionsUsed != 1 || parentState.TargetContacted {
		_ = retryTx.Rollback()
		t.Fatalf("unexpected reused approval or parent state: app=%+v parent=%+v", reusedApp, parentState)
	}
	var retryJobID string
	if err := retryTx.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (
			project_id, test_plan_id, approval_id, verified_plan_hash, attempt_number,
			parent_execution_id, module, worker_type, status, triggered_by
		) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 2, $5::uuid, 'security', 'zap', 'Queued', $6::uuid)
		RETURNING id::text`,
		reusedApp.ProjectID, reusedApp.TestPlanID, reusedApp.ID, reusedApp.PlanHash, parentState.ID, userA.ID,
	).Scan(&retryJobID); err != nil {
		_ = retryTx.Rollback()
		t.Fatalf("insert attempt_number=2 retry execution_job failed: %v", err)
	}
	if err := retryTx.Commit(); err != nil {
		t.Fatalf("commit retryTx: %v", err)
	}
	if retryJobID == "" {
		t.Fatal("expected non-empty retryJobID")
	}

	// Verify Consumed approval app3 CANNOT be invalidated by target or scope updates!
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+tgtA.ID+"/scope", `{
		"allowed_hosts": ["gov-app.example.com"],
		"include_paths": ["/*"],
		"exclude_paths": [],
		"allowed_methods": ["GET", "POST"],
		"allow_active_scan": false,
		"max_requests_per_sec": 10,
		"max_crawl_depth": 4,
		"privacy_level": "standard"
	}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("update scope with consumed plan approval status = %d; body=%s", rec.Code, rec.Body.String())
	}
	var app3StatusAfterScope string
	var app3InvAt *time.Time
	if err := h.db.QueryRowContext(ctx, `SELECT status, invalidated_at FROM approvals WHERE id = $1::uuid`, app3.ID).Scan(&app3StatusAfterScope, &app3InvAt); err != nil {
		t.Fatalf("check app3 preservation: %v", err)
	}
	if app3StatusAfterScope != approval.StatusApproved || app3InvAt != nil {
		t.Fatalf("Consumed approval was mutated! status=%q invalidated_at=%v", app3StatusAfterScope, app3InvAt)
	}

	// 8. Atomic Invalidation Hooks across Target, Scope, Plan, and TestCase (including non-material preservation & rollback):
	tgtAuto := createWebTargetForPlanTest(t, h, cookieA, projA.ID, "Auto Target", "https://auto-gov.example.com")
	tcAuto := createTestCaseAPI(t, h, cookieA, projA.ID, tgtAuto.ID, nil, nil, nil, "TC-GOV-1", "manual", "Checkout Flow")
	postReviewAPI(t, h, cookieA, tcAuto.ID, "approved", "Ready for plan")

	autoPlanRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Automation Governance Plan",
		"test_case_ids": [%q],
		"status": "ready"
	}`, tgtAuto.ID, tcAuto.ID), cookieA, origin)
	if autoPlanRec.Code != http.StatusCreated {
		t.Fatalf("create autoPlan status = %d; body=%s", autoPlanRec.Code, autoPlanRec.Body.String())
	}
	var autoPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(autoPlanRec.Body.Bytes(), &autoPlan); err != nil {
		t.Fatalf("decode autoPlan: %v", err)
	}

	freshSeq := 0
	approveFresh := func() handlers.ApprovalDTO {
		freshSeq++
		autoPlan = getPlanDetailAPI(t, h, cookieA, autoPlan.ID)
		if !autoPlan.ApprovalReadiness.PlanHashMatchesLiveState {
			syncBody := fmt.Sprintf(`{"title":"Automation Governance Plan v%d"}`, freshSeq)
			sr := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+autoPlan.ID, syncBody, cookieA, origin)
			if sr.Code != http.StatusOK {
				t.Fatalf("resync drifted autoPlan status = %d; body=%s", sr.Code, sr.Body.String())
			}
			if err := json.Unmarshal(sr.Body.Bytes(), &autoPlan); err != nil {
				t.Fatalf("decode synced autoPlan: %v", err)
			}
		}
		r1 := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+autoPlan.ID+"/approvals", "", cookieA, origin)
		if r1.Code != http.StatusCreated {
			t.Fatalf("request fresh approval status = %d; body=%s", r1.Code, r1.Body.String())
		}
		var a handlers.ApprovalDTO
		if err := json.Unmarshal(r1.Body.Bytes(), &a); err != nil {
			t.Fatalf("decode fresh approval: %v", err)
		}
		r2 := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+a.ID+"/approve",
			fmt.Sprintf(`{"expected_plan_hash":%q,"decision_note":"Approve v%d"}`, a.PlanHash, a.PlanVersion), cookieA, origin)
		if r2.Code != http.StatusOK {
			t.Fatalf("approve fresh status = %d; body=%s", r2.Code, r2.Body.String())
		}
		var out handlers.ApprovalDTO
		if err := json.Unmarshal(r2.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode approved fresh: %v", err)
		}
		return out
	}

	checkStatus := func(approvalID, wantStatus string) {
		t.Helper()
		var st string
		if err := h.db.QueryRowContext(ctx, `SELECT status FROM approvals WHERE id = $1::uuid`, approvalID).Scan(&st); err != nil {
			t.Fatalf("query approval %s status: %v", approvalID, err)
		}
		if st != wantStatus {
			t.Fatalf("approval %s status = %q, want %q", approvalID, st, wantStatus)
		}
	}

	// (a) Non-material edits MUST NOT invalidate active approval!
	activeA := approveFresh()
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+tgtAuto.ID, `{"name":"Auto Target Renamed","authorization_note":"Minor note update"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("non-material target rename status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+tcAuto.ID, `{"notes":"Editorial notes","assignee_1":"QA One"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("non-material testcase metadata PATCH status = %d; body=%s", rec.Code, rec.Body.String())
	}
	checkStatus(activeA.ID, approval.StatusApproved)

	// (b) Material target URL change -> atomically invalidates activeA!
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+tgtAuto.ID, `{"web_url":"https://auto-gov-v2.example.com"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("material target URL PATCH status = %d; body=%s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), activeA.ID) {
		t.Fatalf("expected invalidated_approval_ids to include %s, body=%s", activeA.ID, rec.Body.String())
	}
	checkStatus(activeA.ID, approval.StatusInvalidated)

	// (c) Material scope change -> atomically invalidates activeB!
	activeB := approveFresh()
	if rec := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+tgtAuto.ID+"/scope", `{
		"allowed_hosts": ["auto-gov-v2.example.com"],
		"include_paths": ["/*"],
		"exclude_paths": [],
		"allowed_methods": ["GET", "POST"],
		"allow_active_scan": false,
		"max_requests_per_sec": 8,
		"max_crawl_depth": 5,
		"privacy_level": "standard"
	}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("scope PUT status = %d; body=%s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), activeB.ID) {
		t.Fatalf("expected scope PUT invalidated_approval_ids to include %s, body=%s", activeB.ID, rec.Body.String())
	}
	checkStatus(activeB.ID, approval.StatusInvalidated)

	// (d) Material test plan edit -> atomically invalidates activeC!
	activeC := approveFresh()
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+autoPlan.ID, `{"parameters":{"headless":true,"timeout_ms":45000}}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("plan PATCH status = %d; body=%s", rec.Code, rec.Body.String())
	}
	checkStatus(activeC.ID, approval.StatusInvalidated)

	// (e) Material test case edits (review_status, disable, title) -> atomically invalidate active approvals!
	activeD := approveFresh()
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+tcAuto.ID+"/disable", "", cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("disable test case status = %d; body=%s", rec.Code, rec.Body.String())
	}
	checkStatus(activeD.ID, approval.StatusInvalidated)

	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+tcAuto.ID+"/enable", "", cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("enable test case status = %d; body=%s", rec.Code, rec.Body.String())
	}
	activeE := approveFresh()
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+tcAuto.ID, `{"title":"Materially Changed Checkout Flow"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("material testcase title PATCH status = %d; body=%s", rec.Code, rec.Body.String())
	}
	checkStatus(activeE.ID, approval.StatusInvalidated)

	// Verify re-reviewing tcAuto + requesting + approving new approval yields latest valid hash,
	// and verify changing test_cases.objective cannot bypass approval governance:
	// editing objective resets review_status -> ai_suggested, changes plan_hash, and atomically invalidates active approval!
	postReviewAPI(t, h, cookieA, tcAuto.ID, "approved", "Re-approved after edit")
	activeObj := approveFresh()
	checkStatus(activeObj.ID, approval.StatusApproved)
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+tcAuto.ID, `{"objective":"Altered test objective post-approval"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("objective PATCH status = %d; body=%s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), `"review_status":"ai_suggested"`) {
		t.Fatalf("expected review_status reset to ai_suggested on objective change, body=%s", rec.Body.String())
	}
	checkStatus(activeObj.ID, approval.StatusInvalidated)
	// Old invalidated approval cannot be consumed and plan cannot request new approval until objective change is re-reviewed.
	staleConsumeTx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin staleConsumeTx: %v", err)
	}
	if _, err := h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, staleConsumeTx, approval.ActorContext{UserID: userA.ID}, activeObj.ID, activeObj.PlanHash); !errors.Is(err, approval.ErrInvalidTransition) {
		_ = staleConsumeTx.Rollback()
		t.Fatalf("expected ErrInvalidTransition consuming objective-invalidated approval, got %v", err)
	}
	_ = staleConsumeTx.Rollback()
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+autoPlan.ID+"/approvals", "", cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 requesting approval while objective-edited case is ai_suggested, got %d; body=%s", rec.Code, rec.Body.String())
	}

	postReviewAPI(t, h, cookieA, tcAuto.ID, "approved", "Re-approved after objective update")
	activeF := approveFresh()
	checkStatus(activeF.ID, approval.StatusApproved)

	// (f) Atomic Rollback Test: if Invalidation fails during target update (failing audit recorder),
	// target URL update itself MUST roll back cleanly AND activeF remains Approved!
	badAudit := failingAuditRecorder{err: errors.New("audit down")}
	brokenAppSvc, err := approval.NewService(h.db, h.approvalRepo, h.planRepo, h.targetRepo, h.scopeRepo, badAudit)
	if err != nil {
		t.Fatalf("new broken approval service: %v", err)
	}
	failingTargetSvc, err := target.NewService(
		h.db, h.targetRepo, h.auditSvc, h.vault, h.targetPolicy,
		target.WithApprovalInvalidator(brokenAppSvc),
	)
	if err != nil {
		t.Fatalf("new failingTargetSvc: %v", err)
	}
	newURL := "https://should-rollback.example.com"
	if _, err := failingTargetSvc.Update(ctx, target.ActorContext{UserID: userA.ID}, tgtAuto.ID, target.UpdateInput{
		WebURL: &newURL,
	}); err == nil {
		t.Fatal("expected target Update to fail when approval invalidation audit fails")
	}
	checkStatus(activeF.ID, approval.StatusApproved)
	var curWebURL string
	if err := h.db.QueryRowContext(ctx, `SELECT web_url FROM project_targets WHERE id = $1::uuid`, tgtAuto.ID).Scan(&curWebURL); err != nil {
		t.Fatalf("query tgtAuto URL: %v", err)
	}
	if curWebURL == newURL {
		t.Fatalf("target URL mutated to %q despite rollback!", newURL)
	}

	// Double-check plan service rejects un-executed delete while activeF is Approved.
	if err := h.planSvc.Delete(ctx, plan.ActorContext{UserID: userA.ID}, autoPlan.ID); !errors.Is(err, plan.ErrPlanLockedByApproval) {
		t.Fatalf("Delete under active approval err = %v, want ErrPlanLockedByApproval", err)
	}

	// Verify attempt_number=1 with target_contacted=TRUE REJECTS attempt_number=2 retry in both Service and DB trigger!
	consTxF, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin consTxF: %v", err)
	}
	consAppF, err := h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, consTxF, approval.ActorContext{UserID: userA.ID}, activeF.ID, activeF.PlanHash)
	if err != nil {
		_ = consTxF.Rollback()
		t.Fatalf("consume activeF: %v", err)
	}
	var jobF1 string
	if err := consTxF.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (
			project_id, test_plan_id, approval_id, verified_plan_hash, attempt_number,
			module, worker_type, status, target_contacted, triggered_by
		) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 1, 'automation', 'playwright', 'Failed', TRUE, $5::uuid)
		RETURNING id::text`,
		consAppF.ProjectID, consAppF.TestPlanID, consAppF.ID, consAppF.PlanHash, userA.ID,
	).Scan(&jobF1); err != nil {
		_ = consTxF.Rollback()
		t.Fatalf("insert contacted primary job: %v", err)
	}
	if err := consTxF.Commit(); err != nil {
		t.Fatalf("commit consTxF: %v", err)
	}
	badRetryTx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin badRetryTx: %v", err)
	}
	if _, _, err := h.approvalSvc.ValidateZeroContactRetryTx(ctx, badRetryTx, userA.ID, jobF1, consAppF.PlanHash); !errors.Is(err, approval.ErrRetryNotEligible) {
		_ = badRetryTx.Rollback()
		t.Fatalf("retry when target_contacted=true err = %v, want ErrRetryNotEligible", err)
	}
	if _, err := badRetryTx.ExecContext(ctx, `
		INSERT INTO execution_jobs (
			project_id, test_plan_id, approval_id, verified_plan_hash, attempt_number,
			parent_execution_id, module, worker_type, status, triggered_by
		) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 2, $5::uuid, 'automation', 'playwright', 'Queued', $6::uuid)`,
		consAppF.ProjectID, consAppF.TestPlanID, consAppF.ID, consAppF.PlanHash, jobF1, userA.ID,
	); err == nil {
		_ = badRetryTx.Rollback()
		t.Fatal("expected trg_exec_jobs_approval_gate to reject retry when target_contacted=true")
	}
	_ = badRetryTx.Rollback()

	// Verify GET /approvals filtered by status=Invalidated returns multiple invalidated approvals with valid canonical JSON snapshots
	// and non-empty invalidation_reason hydrated from audit_logs metadata.
	listInvRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals?project_id="+projA.ID+"&status=Invalidated&limit=50", "", cookieA, origin)
	if listInvRec.Code != http.StatusOK {
		t.Fatalf("list Invalidated status = %d; body=%s", listInvRec.Code, listInvRec.Body.String())
	}
	var invList handlers.PaginatedApprovalsDTO
	if err := json.Unmarshal(listInvRec.Body.Bytes(), &invList); err != nil {
		t.Fatalf("decode invList: %v", err)
	}
	if len(invList.Items) < 5 {
		t.Fatalf("expected >= 5 Invalidated approvals, got %d", len(invList.Items))
	}
	for _, item := range invList.Items {
		reHash, err := planhash.HashJSON(item.PlanSnapshot)
		if err != nil || reHash != item.PlanHash {
			t.Fatalf("approval %s snapshot hash mismatch: reHash=%s stored=%s err=%v", item.ID, reHash, item.PlanHash, err)
		}
		if item.EffectiveState != approval.StatusInvalidated || item.Status != approval.StatusInvalidated {
			t.Fatalf("unexpected invalidated item state: %+v", item)
		}
		if item.InvalidationReason == nil || *item.InvalidationReason == "" {
			t.Fatalf("expected invalidation_reason hydrated from audit_logs on approval %s", item.ID)
		}
	}
	// Also verify GET /approvals/{activeB.ID} exposes exact audit metadata reason "target_scope_updated".
	invDetailRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals/"+activeB.ID, "", cookieA, origin)
	if invDetailRec.Code != http.StatusOK {
		t.Fatalf("GET invalidated detail status = %d; body=%s", invDetailRec.Code, invDetailRec.Body.String())
	}
	var invDetail handlers.ApprovalDTO
	if err := json.Unmarshal(invDetailRec.Body.Bytes(), &invDetail); err != nil {
		t.Fatalf("decode invDetail: %v", err)
	}
	if invDetail.InvalidationReason == nil || *invDetail.InvalidationReason != "target_scope_updated" {
		t.Fatalf("expected invalidation_reason='target_scope_updated', got %v", invDetail.InvalidationReason)
	}

	// 9. E4-T03-D Edge Checks:
	// (a) Replay Approval rejection: re-approving or re-consuming activeF MUST fail with ErrAlreadyConsumed / 409.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+activeF.ID+"/approve",
		fmt.Sprintf(`{"expected_plan_hash":%q}`, activeF.PlanHash), cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("replay approve consumed approval status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	replayTx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin replayTx: %v", err)
	}
	if _, err := h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, replayTx, approval.ActorContext{UserID: userA.ID}, activeF.ID, activeF.PlanHash); !errors.Is(err, approval.ErrAlreadyConsumed) {
		_ = replayTx.Rollback()
		t.Fatalf("replay ConsumeForPrimaryExecutionTx err = %v, want ErrAlreadyConsumed", err)
	}
	_ = replayTx.Rollback()

	// (b) Snapshot Tampering rejection: corrupting plan_snapshot directly in DB causes Approve to fail (409) even with expected_plan_hash matching stored hash.
	cleanPlanRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/security/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Tamper Check Security Plan",
		"scan_mode": "passive",
		"tools": ["zap"],
		"status": "ready"
	}`, tgtA.ID), cookieA, origin)
	if cleanPlanRec.Code != http.StatusCreated {
		t.Fatalf("create cleanPlan status = %d; body=%s", cleanPlanRec.Code, cleanPlanRec.Body.String())
	}
	var cleanPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(cleanPlanRec.Body.Bytes(), &cleanPlan); err != nil {
		t.Fatalf("decode cleanPlan: %v", err)
	}
	tamperReqRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-plans/"+cleanPlan.ID+"/approvals", "", cookieA, origin)
	if tamperReqRec.Code != http.StatusCreated {
		t.Fatalf("request tamperReq status = %d; body=%s", tamperReqRec.Code, tamperReqRec.Body.String())
	}
	var tamperApp handlers.ApprovalDTO
	if err := json.Unmarshal(tamperReqRec.Body.Bytes(), &tamperApp); err != nil {
		t.Fatalf("decode tamperApp: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET plan_snapshot = '{"tampered":true}'::jsonb WHERE id = $1::uuid`, tamperApp.ID); err != nil {
		t.Fatalf("tamper plan_snapshot in DB: %v", err)
	}
	if tamperApprove := doAuthRequest(t, h, http.MethodPost, "/api/v1/approvals/"+tamperApp.ID+"/approve",
		fmt.Sprintf(`{"expected_plan_hash":%q}`, tamperApp.PlanHash), cookieA, origin); tamperApprove.Code != http.StatusConflict {
		t.Fatalf("approve tampered snapshot status = %d, want 409; body=%s", tamperApprove.Code, tamperApprove.Body.String())
	}

	// (c) Draft persisted status filter (`GET /approvals?status=Draft`).
	var draftID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5::jsonb, 'Draft', $6::uuid)
		RETURNING id::text`,
		projA.ID, cleanPlan.ID, cleanPlan.Version, cleanPlan.PlanHash, string(cleanPlan.CanonicalSnapshot), userA.ID,
	).Scan(&draftID); err != nil {
		t.Fatalf("seed Draft approval: %v", err)
	}
	draftRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals?status=Draft", "", cookieA, origin)
	if draftRec.Code != http.StatusOK {
		t.Fatalf("GET Draft approvals status = %d; body=%s", draftRec.Code, draftRec.Body.String())
	}
	var draftList handlers.PaginatedApprovalsDTO
	if err := json.Unmarshal(draftRec.Body.Bytes(), &draftList); err != nil {
		t.Fatalf("decode draftList: %v", err)
	}
	if len(draftList.Items) != 1 || draftList.Items[0].ID != draftID || draftList.Items[0].EffectiveState != approval.StatusDraft {
		t.Fatalf("unexpected Draft list items: %+v", draftList.Items)
	}

	// (d) Cross-project isolation under the same owner: projA2 returns 0 approvals belonging to projA.
	projA2 := createTestProject(t, h, cookieA, "Approval Cross-Project Isolation")
	listA2Rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals?project_id="+projA2.ID, "", cookieA, origin)
	if listA2Rec.Code != http.StatusOK {
		t.Fatalf("GET projA2 approvals status = %d; body=%s", listA2Rec.Code, listA2Rec.Body.String())
	}
	var listA2 handlers.PaginatedApprovalsDTO
	if err := json.Unmarshal(listA2Rec.Body.Bytes(), &listA2); err != nil {
		t.Fatalf("decode listA2: %v", err)
	}
	if len(listA2.Items) != 0 {
		t.Fatalf("expected 0 approvals in projA2, got %d", len(listA2.Items))
	}

	// (e) Consumed approval remains listed under status=Approved even after 25h elapsed!
	h.advanceTime(25 * time.Hour)
	cookieA = loginUserA()
	approvedAfter25h := doAuthRequest(t, h, http.MethodGet, "/api/v1/approvals?project_id="+projA.ID+"&status=Approved&limit=50", "", cookieA, origin)
	if approvedAfter25h.Code != http.StatusOK {
		t.Fatalf("GET status=Approved after 25h status = %d; body=%s", approvedAfter25h.Code, approvedAfter25h.Body.String())
	}
	if !strings.Contains(approvedAfter25h.Body.String(), app3.ID) {
		t.Fatalf("expected consumed approval %s to stay listed under status=Approved after 25h", app3.ID)
	}

	// Finally verify full auditlog hash chain integrity across all operations!
	var count int
	if count, err = h.auditSvc.VerifyChain(ctx); err != nil || count == 0 {
		t.Fatalf("auditlog VerifyChain failed: count=%d err=%v", count, err)
	}
	// Spot-check that approval.invalidated audit metadata records reason.
	var invAuditCount int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND event_type = 'approval.invalidated' AND metadata ? 'reason'`, projA.ID).Scan(&invAuditCount); err != nil || invAuditCount < 5 {
		t.Fatalf("expected >= 5 approval.invalidated audit events with reason, got %d (err=%v)", invAuditCount, err)
	}
}
