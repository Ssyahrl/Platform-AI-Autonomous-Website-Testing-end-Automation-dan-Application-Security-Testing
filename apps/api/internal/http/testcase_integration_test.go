package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
)

func createFeatureForTestCaseTest(t *testing.T, h *authTestHarness, cookie *http.Cookie, projectID, name string) handlers.FeatureDTO {
	t.Helper()
	rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projectID+"/features",
		fmt.Sprintf(`{"name":%q,"description":"Test feature"}`, name),
		cookie, "http://127.0.0.1:5173")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create feature %q failed: status=%d body=%s", name, rec.Code, rec.Body.String())
	}
	var feat handlers.FeatureDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &feat); err != nil {
		t.Fatalf("decode feature dto: %v", err)
	}
	return feat
}

func seedExecutionJobForTarget(t *testing.T, h *authTestHarness, ownerID, projectID, targetID, hashChar string) string {
	t.Helper()
	ctx := context.Background()
	planHash := strings.Repeat(hashChar, 64)
	var planID, approvalID, jobID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		VALUES ($1::uuid, $2::uuid, $3, 'automation', 'functional', '["playwright"]'::jsonb, '{}'::jsonb, $4, 'ready', $5::uuid)
		RETURNING id::text`,
		projectID, targetID, "Historical Run "+hashChar, planHash, ownerID,
	).Scan(&planID); err != nil {
		t.Fatalf("seed plan for execution: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		) VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
		RETURNING id::text`,
		projectID, planID, planHash, ownerID,
	).Scan(&approvalID); err != nil {
		t.Fatalf("seed approval for execution: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', 'Completed', $5::uuid)
		RETURNING id::text`,
		projectID, planID, approvalID, planHash, ownerID,
	).Scan(&jobID); err != nil {
		t.Fatalf("seed execution_job: %v", err)
	}
	return jobID
}

func TestTestCaseCRUDReviewEnableDisableTriggerAndHistoryPreservation(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, h, "tc-owner@sentriq.local", "TestCase QA", true, "")
	proj := createTestProject(t, h, cookie, "Test Cases Core Project")
	prov := seedExplorationProvenanceForProject(t, h, owner.ID, proj.ID, "https://tc-app.example.test", "c")
	feat := createFeatureForTestCaseTest(t, h, cookie, proj.ID, "Authentication")

	// Create unlocked automation draft plan on prov.TargetID.
	planRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Auth Automation Suite",
		"scan_mode": "functional",
		"parameters": {"timeout_seconds": 600}
	}`, prov.TargetID), cookie, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create automation plan status = %d; body=%s", planRec.Code, planRec.Body.String())
	}
	var autoPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(planRec.Body.Bytes(), &autoPlan); err != nil {
		t.Fatalf("decode autoPlan: %v", err)
	}

	// 1. Create manual test case (must start as review_status='ai_suggested', never auto-approved).
	manualRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-cases", fmt.Sprintf(`{
		"target_id": %q,
		"feature_id": %q,
		"test_case_code": "TC-AUTH-001",
		"classification": "Negative",
		"title": "Invalid password shows error",
		"objective": "Verify login error on wrong password",
		"source_type": "manual",
		"priority": "High",
		"preconditions": "User registered",
		"test_data": {"email": "qa@example.test"},
		"steps": [{"step": 1, "action": "fill", "target": "#password"}],
		"expected_result": "Error banner displayed",
		"assertions": [{"type": "text", "value": "Invalid credentials"}]
	}`, prov.TargetID, feat.ID), cookie, origin)
	if manualRec.Code != http.StatusCreated {
		t.Fatalf("POST manual test case status = %d, want 201; body=%s", manualRec.Code, manualRec.Body.String())
	}
	var manualTC handlers.TestCaseDetailDTO
	if err := json.Unmarshal(manualRec.Body.Bytes(), &manualTC); err != nil {
		t.Fatalf("decode manualTC: %v", err)
	}
	if !project.IsValidUUID(manualTC.ID) || manualTC.ReviewStatus != testcase.ReviewAISuggested || !manualTC.IsEnabled {
		t.Fatalf("unexpected initial manual test case state: %+v", manualTC)
	}

	// 2. Create observed test case linked to feature, observation, exploration, and unlocked plan.
	obsRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-cases", fmt.Sprintf(`{
		"target_id": %q,
		"feature_id": %q,
		"test_plan_id": %q,
		"observation_id": %q,
		"exploration_id": %q,
		"test_case_code": "TC-AUTH-002",
		"classification": "Positive",
		"title": "Valid login navigates to dashboard",
		"objective": "Grounded in DOM login form observation",
		"source_type": "observed",
		"priority": "Critical",
		"preconditions": "Active account exists",
		"steps": [{"step": 1, "action": "click", "target": "#login-btn"}],
		"expected_result": "Navigates to /dashboard",
		"order_index": 1
	}`, prov.TargetID, feat.ID, autoPlan.ID, prov.ObservationID, prov.ExplorationID), cookie, origin)
	if obsRec.Code != http.StatusCreated {
		t.Fatalf("POST observed test case status = %d, want 201; body=%s", obsRec.Code, obsRec.Body.String())
	}
	var obsTC handlers.TestCaseDetailDTO
	if err := json.Unmarshal(obsRec.Body.Bytes(), &obsTC); err != nil {
		t.Fatalf("decode obsTC: %v", err)
	}
	if obsTC.ReviewStatus != testcase.ReviewAISuggested || obsTC.Observation == nil || obsTC.Observation.ID != prov.ObservationID {
		t.Fatalf("unexpected observed provenance or review_status: %+v", obsTC)
	}
	if obsTC.FeatureName == nil || *obsTC.FeatureName != "Authentication" || obsTC.TestPlanTitle == nil || *obsTC.TestPlanTitle != "Auth Automation Suite" {
		t.Fatalf("expected relational feature_name & test_plan_title, got feat=%v plan=%v", obsTC.FeatureName, obsTC.TestPlanTitle)
	}

	// Linked unlocked plan hash MUST have rotated to reflect the attached test case!
	planAfterAdd := doAuthRequest(t, h, http.MethodGet, "/api/v1/test-plans/"+autoPlan.ID, "", cookie, "")
	if planAfterAdd.Code != http.StatusOK {
		t.Fatalf("GET plan after test case attach status = %d", planAfterAdd.Code)
	}
	var refreshedPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(planAfterAdd.Body.Bytes(), &refreshedPlan); err != nil {
		t.Fatalf("decode refreshedPlan: %v", err)
	}
	if refreshedPlan.PlanHash == autoPlan.PlanHash || !refreshedPlan.ApprovalReadiness.PlanHashMatchesLiveState {
		t.Fatalf("expected unlocked plan_hash synchronized after test case create; old=%s new=%s match=%v",
			autoPlan.PlanHash, refreshedPlan.PlanHash, refreshedPlan.ApprovalReadiness.PlanHashMatchesLiveState)
	}

	// 3. List with pagination, filters, and dynamic summary counters.
	listRec := doAuthRequest(t, h, http.MethodGet,
		"/api/v1/projects/"+proj.ID+"/test-cases?feature_id="+feat.ID+"&source_type=observed&is_enabled=true&page=1&limit=10",
		"", cookie, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /test-cases filtered status = %d; body=%s", listRec.Code, listRec.Body.String())
	}
	var listRes handlers.PaginatedTestCasesDTO
	if err := json.Unmarshal(listRec.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("decode listRes: %v", err)
	}
	if len(listRes.Items) != 1 || listRes.Items[0].ID != obsTC.ID || listRes.Summary.ClassificationSummary["Positive"] != 1 {
		t.Fatalf("unexpected list/summary result: %+v", listRes)
	}

	// 4. Verify PostgreSQL trigger trg_tc_exec_require_approved blocks execution before approval!
	histJobID := seedExecutionJobForTarget(t, h, owner.ID, proj.ID, prov.TargetID, "d")
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, expected_result, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'Dash', $4::uuid)`,
		proj.ID, histJobID, obsTC.ID, owner.ID,
	); err == nil {
		t.Fatal("expected trg_tc_exec_require_approved to reject ai_suggested test case execution")
	}

	// Review reject -> still blocked by trigger.
	rejectRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+obsTC.ID+"/review",
		`{"decision":"rejected","review_note":"Missing assertion"}`, cookie, origin)
	if rejectRec.Code != http.StatusOK {
		t.Fatalf("review reject status = %d; body=%s", rejectRec.Code, rejectRec.Body.String())
	}
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, expected_result, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'Dash', $4::uuid)`,
		proj.ID, histJobID, obsTC.ID, owner.ID,
	); err == nil {
		t.Fatal("expected trg_tc_exec_require_approved to reject rejected test case")
	}

	// Review approve -> records reviewer & timestamp in audit_logs and exposes LatestReview.
	approveRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+obsTC.ID+"/review",
		`{"decision":"approved","review_note":"Selectors verified"}`, cookie, origin)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("review approve status = %d; body=%s", approveRec.Code, approveRec.Body.String())
	}
	var approvedTC handlers.TestCaseDetailDTO
	if err := json.Unmarshal(approveRec.Body.Bytes(), &approvedTC); err != nil {
		t.Fatalf("decode approvedTC: %v", err)
	}
	if approvedTC.ReviewStatus != testcase.ReviewApproved || approvedTC.LatestReview == nil || approvedTC.LatestReview.ReviewedBy != owner.ID {
		t.Fatalf("expected approved review metadata, got %+v", approvedTC)
	}

	// 5. Disable test case -> trigger trg_tc_exec_require_approved MUST block execution!
	disableRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+obsTC.ID+"/disable", "", cookie, origin)
	if disableRec.Code != http.StatusOK {
		t.Fatalf("POST /disable status = %d; body=%s", disableRec.Code, disableRec.Body.String())
	}
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, expected_result, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'Dash', $4::uuid)`,
		proj.ID, histJobID, obsTC.ID, owner.ID,
	); err == nil {
		t.Fatal("expected trg_tc_exec_require_approved to reject disabled test case")
	}

	// Enable test case -> now approved && is_enabled succeeds in test_case_executions!
	enableRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+obsTC.ID+"/enable", "", cookie, origin)
	if enableRec.Code != http.StatusOK {
		t.Fatalf("POST /enable status = %d; body=%s", enableRec.Code, enableRec.Body.String())
	}
	var tcExecID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'PASS', 'Navigated cleanly', 'Navigates to /dashboard', $4::uuid)
		RETURNING id::text`,
		proj.ID, histJobID, obsTC.ID, owner.ID,
	).Scan(&tcExecID); err != nil {
		t.Fatalf("insert approved+enabled test_case_execution failed: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO execution_step_results (project_id, test_case_execution_id, step_index, action, target_locator, status, actual_output)
		VALUES ($1::uuid, $2::uuid, 1, 'click', '#login-btn', 'PASS', 'Clicked')`,
		proj.ID, tcExecID,
	); err != nil {
		t.Fatalf("seed execution_step_results failed: %v", err)
	}

	// 6. Content PATCH on approved test case MUST reset review_status -> 'ai_suggested'
	// while preserving immutable test_case_executions & execution_step_results history!
	nonContentPatch := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+obsTC.ID,
		`{"notes":"Updated triage note only"}`, cookie, origin)
	if nonContentPatch.Code != http.StatusOK {
		t.Fatalf("non-content PATCH status = %d; body=%s", nonContentPatch.Code, nonContentPatch.Body.String())
	}
	var afterNote handlers.TestCaseDetailDTO
	if err := json.Unmarshal(nonContentPatch.Body.Bytes(), &afterNote); err != nil {
		t.Fatalf("decode afterNote: %v", err)
	}
	if afterNote.ReviewStatus != testcase.ReviewApproved {
		t.Fatalf("non-content note update should keep approved, got %s", afterNote.ReviewStatus)
	}

	contentPatch := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+obsTC.ID,
		`{"expected_result":"Navigates to /home","steps":[{"step":1,"action":"click","target":"#submit"}]}`,
		cookie, origin)
	if contentPatch.Code != http.StatusOK {
		t.Fatalf("content PATCH status = %d; body=%s", contentPatch.Code, contentPatch.Body.String())
	}
	var afterContent handlers.TestCaseDetailDTO
	if err := json.Unmarshal(contentPatch.Body.Bytes(), &afterContent); err != nil {
		t.Fatalf("decode afterContent: %v", err)
	}
	if afterContent.ReviewStatus != testcase.ReviewAISuggested {
		t.Fatalf("expected review_status reset to ai_suggested after content edit, got %s", afterContent.ReviewStatus)
	}
	if afterContent.ExecutionsCount != 1 || len(afterContent.Executions) != 1 || afterContent.Executions[0].ID != tcExecID {
		t.Fatalf("expected immutable execution history preserved, got count=%d execs=%+v", afterContent.ExecutionsCount, afterContent.Executions)
	}
	var stepCount int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM execution_step_results WHERE test_case_execution_id = $1::uuid`, tcExecID).Scan(&stepCount); err != nil {
		t.Fatalf("check step results preserved: %v", err)
	}
	if stepCount != 1 {
		t.Fatalf("expected execution_step_results preserved, got %d", stepCount)
	}

	// 7. Hard DELETE on test case WITH execution history MUST be blocked (409),
	// whereas DELETE on execution-free manualTC succeeds (204).
	if delBlocked := doAuthRequest(t, h, http.MethodDelete, "/api/v1/test-cases/"+obsTC.ID, "", cookie, origin); delBlocked.Code != http.StatusConflict {
		t.Fatalf("DELETE test case with execution history status = %d, want 409; body=%s", delBlocked.Code, delBlocked.Body.String())
	}
	if delFree := doAuthRequest(t, h, http.MethodDelete, "/api/v1/test-cases/"+manualTC.ID, "", cookie, origin); delFree.Code != http.StatusNoContent {
		t.Fatalf("DELETE execution-free test case status = %d, want 204; body=%s", delFree.Code, delFree.Body.String())
	}
	if gone := doAuthRequest(t, h, http.MethodGet, "/api/v1/test-cases/"+manualTC.ID, "", cookie, ""); gone.Code != http.StatusNotFound {
		t.Fatalf("GET deleted test case status = %d, want 404", gone.Code)
	}

	for _, ev := range []string{"test_case.created", "test_case.updated", "test_case.reviewed", "test_case.disabled", "test_case.enabled", "test_case.deleted"} {
		var count int
		if err := h.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND actor_id = $2::uuid AND event_type = $3`,
			proj.ID, owner.ID, ev,
		).Scan(&count); err != nil {
			t.Fatalf("query audit_logs %s: %v", ev, err)
		}
		if count == 0 {
			t.Fatalf("expected audit_logs event %q", ev)
		}
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("auditlog VerifyChain failed: %v", err)
	}
}

func TestTestCaseProvenanceCrossProjectOwnershipLocksAndRollback(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "tc-a@sentriq.local", "Owner A", true, "")
	_, cookieB := seedAndLoginQAUser(t, h, "tc-b@sentriq.local", "Owner B", false, userA.ID)

	projA1 := createTestProject(t, h, cookieA, "TC Project A1")
	projA2 := createTestProject(t, h, cookieA, "TC Project A2")
	provA1 := seedExplorationProvenanceForProject(t, h, userA.ID, projA1.ID, "https://a1.example.test", "e")
	provA2 := seedExplorationProvenanceForProject(t, h, userA.ID, projA2.ID, "https://a2.example.test", "f")
	featA2 := createFeatureForTestCaseTest(t, h, cookieA, projA2.ID, "Other Project Feature")

	// 1. Observed without observation_id -> 422.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/test-cases", fmt.Sprintf(`{
		"target_id": %q, "classification": "Positive", "title": "Observed without obs",
		"source_type": "observed", "expected_result": "OK"
	}`, provA1.TargetID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("observed missing observation_id status = %d, want 422", rec.Code)
	}

	// 2. Cross-project observation_id, feature_id, target_id, and mismatched exploration_id -> 422.
	crossCases := []struct {
		name string
		body string
	}{
		{"cross_observation", fmt.Sprintf(`{"target_id":%q,"observation_id":%q,"classification":"Positive","title":"Cross Obs","source_type":"observed","expected_result":"OK"}`, provA1.TargetID, provA2.ObservationID)},
		{"cross_feature", fmt.Sprintf(`{"target_id":%q,"feature_id":%q,"classification":"Positive","title":"Cross Feat","source_type":"manual","expected_result":"OK"}`, provA1.TargetID, featA2.ID)},
		{"cross_target", fmt.Sprintf(`{"target_id":%q,"classification":"Positive","title":"Cross Target","source_type":"manual","expected_result":"OK"}`, provA2.TargetID)},
		{"exploration_mismatch", fmt.Sprintf(`{"target_id":%q,"observation_id":%q,"exploration_id":%q,"classification":"Positive","title":"Mismatch Exp","source_type":"observed","expected_result":"OK"}`, provA1.TargetID, provA1.ObservationID, provA2.ExplorationID)},
	}
	for _, tc := range crossCases {
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/test-cases", tc.body, cookieA, origin)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s status = %d, want 422; body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 3. Create valid manual TC & duplicate code check (409).
	recA := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/test-cases", fmt.Sprintf(`{
		"target_id": %q, "test_case_code": "TC-DUP-1", "classification": "Boundary",
		"title": "Max length boundary", "source_type": "manual", "expected_result": "Validation message"
	}`, provA1.TargetID), cookieA, origin)
	if recA.Code != http.StatusCreated {
		t.Fatalf("create TC-DUP-1 status = %d; body=%s", recA.Code, recA.Body.String())
	}
	var tcA handlers.TestCaseDetailDTO
	if err := json.Unmarshal(recA.Body.Bytes(), &tcA); err != nil {
		t.Fatalf("decode tcA: %v", err)
	}
	if dupRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/test-cases", fmt.Sprintf(`{
		"target_id": %q, "test_case_code": "TC-DUP-1", "classification": "Boundary",
		"title": "Duplicate code", "source_type": "manual", "expected_result": "OK"
	}`, provA1.TargetID), cookieA, origin); dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate code status = %d, want 409; body=%s", dupRec.Code, dupRec.Body.String())
	}

	// 4. Ownership isolation: User B gets 403 on all project & test case routes.
	for _, req := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/projects/" + projA1.ID + "/test-cases", ""},
		{http.MethodPost, "/api/v1/projects/" + projA1.ID + "/test-cases", fmt.Sprintf(`{"target_id":%q,"classification":"Positive","title":"Hijack","source_type":"manual","expected_result":"OK"}`, provA1.TargetID)},
		{http.MethodGet, "/api/v1/test-cases/" + tcA.ID, ""},
		{http.MethodPatch, "/api/v1/test-cases/" + tcA.ID, `{"title":"Hijack"}`},
		{http.MethodPost, "/api/v1/test-cases/" + tcA.ID + "/review", `{"decision":"approved"}`},
		{http.MethodPost, "/api/v1/test-cases/" + tcA.ID + "/disable", ""},
		{http.MethodDelete, "/api/v1/test-cases/" + tcA.ID, ""},
	} {
		rec := doAuthRequest(t, h, req.method, req.path, req.body, cookieB, origin)
		if rec.Code != http.StatusForbidden {
			t.Errorf("cross-user %s %s status = %d, want 403; body=%s", req.method, req.path, rec.Code, rec.Body.String())
		}
	}

	// 5. Approval Invalidation on Material Case Mutation & In-Flight Lock:
	// Bound to an unconsumed Approved approval, non-hash metadata edit (`notes`) keeps the approval Approved;
	// material case edit (`title`) invalidates it atomically.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+tcA.ID+"/review", `{"decision":"approved"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("approve tcA status = %d", rec.Code)
	}
	planRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q, "title": "Bound Plan", "test_case_ids": [%q], "status": "ready"
	}`, provA1.TargetID, tcA.ID), cookieA, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create bound plan status = %d; body=%s", planRec.Code, planRec.Body.String())
	}
	var boundPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(planRec.Body.Bytes(), &boundPlan); err != nil {
		t.Fatalf("decode boundPlan: %v", err)
	}
	var activeAppID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		) VALUES ($1::uuid, $2::uuid, $3, $4, $5::jsonb, 'Approved', $6::uuid, $6::uuid, NOW(), NOW() + INTERVAL '24 hours', 0)
		RETURNING id::text`,
		projA1.ID, boundPlan.ID, boundPlan.Version, boundPlan.PlanHash, string(boundPlan.CanonicalSnapshot), userA.ID,
	).Scan(&activeAppID); err != nil {
		t.Fatalf("seed active approval: %v", err)
	}
	// Non-hash metadata edit (`notes`) MUST NOT invalidate the active approval.
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+tcA.ID, `{"notes":"Reviewer metadata note"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("non-hash notes PATCH status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var stAfterNotes string
	if err := h.db.QueryRowContext(ctx, `SELECT status FROM approvals WHERE id = $1::uuid`, activeAppID).Scan(&stAfterNotes); err != nil || stAfterNotes != "Approved" {
		t.Fatalf("notes edit unexpectedly changed approval status = %q err=%v", stAfterNotes, err)
	}
	// Material edit (`title`) succeeds and atomically invalidates activeAppID.
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+tcA.ID, `{"title":"Materially Updated Case"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("material PATCH on bound case status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var stAfterTitle string
	if err := h.db.QueryRowContext(ctx, `SELECT status FROM approvals WHERE id = $1::uuid`, activeAppID).Scan(&stAfterTitle); err != nil || stAfterTitle != "Invalidated" {
		t.Fatalf("material edit status = %q, want Invalidated (err=%v)", stAfterTitle, err)
	}

	// 6. Transaction rollback atomicity if audit recording fails.
	failingSvc, err := testcase.NewService(h.db, h.testCaseRepo, h.planRepo, h.targetRepo, h.scopeRepo, failingAuditRecorder{err: errors.New("audit failure")})
	if err != nil {
		t.Fatalf("testcase.NewService failingAuditRecorder: %v", err)
	}
	if _, err := failingSvc.Create(ctx, testcase.ActorContext{UserID: userA.ID}, projA2.ID, testcase.CreateInput{
		TargetID:       provA2.TargetID,
		Classification: testcase.ClassificationPositive,
		Title:          "Should Rollback TC",
		SourceType:     testcase.SourceManual,
		ExpectedResult: "OK",
	}); err == nil {
		t.Fatal("expected rollback error when audit fails")
	}
	var rbCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM test_cases WHERE project_id = $1::uuid AND title = 'Should Rollback TC'`, projA2.ID,
	).Scan(&rbCount); err != nil {
		t.Fatalf("check testcase rollback: %v", err)
	}
	if rbCount != 0 {
		t.Fatalf("expected 0 test_cases after rollback, got %d", rbCount)
	}
}
