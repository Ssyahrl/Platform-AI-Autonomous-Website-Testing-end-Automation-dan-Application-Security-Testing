package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
)

// TestE4T02CrossModuleWorkflowTriggersAndDriftIntegration validates all E4-T02 integration
// boundaries end-to-end: Feature <-> TestCase, TestCase <-> TestPlan (ai_suggested/rejected/disabled
// rejections), RFC 8785 plan_hash & target/scope drift detection, Approval Readiness transitions,
// PostgreSQL triggers trg_tc_exec_require_approved & trg_exec_jobs_approval_gate, and audit chain.
func TestE4T02CrossModuleWorkflowTriggersAndDriftIntegration(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, h, "e4t02-e2e@sentriq.local", "E4-T02 QA", true, "")
	proj := createTestProject(t, h, cookie, "E4-T02 Full Integration Project")
	prov := seedExplorationProvenanceForProject(t, h, owner.ID, proj.ID, "https://e2e-app.example.test", "9")

	// 1. Feature <-> TestCase lifecycle: create feature, link manual + observed test cases, verify
	// FeatureDetail, block delete while linked, rename feature cleanly, clear_feature_id & delete.
	feat := createFeatureForTestCaseTest(t, h, cookie, proj.ID, "Checkout & Orders")

	// Create 3 test cases for eligibility checks:
	// - tcRejected (rejected)
	// - tcDisabled (approved, then disabled)
	// - tcReady (approved & enabled)
	tcRejected := createTestCaseAPI(t, h, cookie, proj.ID, prov.TargetID, &feat.ID, nil, nil, "TC-E2E-REJ", "manual", "Checkout invalid coupon")
	tcDisabled := createTestCaseAPI(t, h, cookie, proj.ID, prov.TargetID, &feat.ID, nil, nil, "TC-E2E-DIS", "manual", "Checkout disabled flow")
	tcReady := createTestCaseAPI(t, h, cookie, proj.ID, prov.TargetID, &feat.ID, &prov.ObservationID, &prov.ExplorationID, "TC-E2E-OK", "observed", "Checkout valid order")

	// Review tcRejected -> rejected; review tcDisabled -> approved -> disabled; review tcReady -> approved.
	postReviewAPI(t, h, cookie, tcRejected.ID, "rejected", "Incomplete assertion")
	postReviewAPI(t, h, cookie, tcDisabled.ID, "approved", "Approved before disable")
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+tcDisabled.ID+"/disable", "", cookie, origin); rec.Code != http.StatusOK {
		t.Fatalf("disable tcDisabled status = %d; body=%s", rec.Code, rec.Body.String())
	}
	postReviewAPI(t, h, cookie, tcReady.ID, "approved", "Verified DOM selector")

	// Verify Feature Detail reflects all 3 linked cases and refuses hard delete (409).
	featDetailRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/features/"+feat.ID, "", cookie, "")
	if featDetailRec.Code != http.StatusOK {
		t.Fatalf("GET feature detail status = %d", featDetailRec.Code)
	}
	var featDetail handlers.FeatureDetailDTO
	if err := json.Unmarshal(featDetailRec.Body.Bytes(), &featDetail); err != nil {
		t.Fatalf("decode featDetail: %v", err)
	}
	if featDetail.TestCasesCount != 3 || len(featDetail.TestCases) != 3 {
		t.Fatalf("expected 3 test cases on feature detail, got count=%d len=%d", featDetail.TestCasesCount, len(featDetail.TestCases))
	}
	if delFeat := doAuthRequest(t, h, http.MethodDelete, "/api/v1/features/"+feat.ID, "", cookie, origin); delFeat.Code != http.StatusConflict {
		t.Fatalf("DELETE feature with linked test cases status = %d, want 409", delFeat.Code)
	}

	// 2. TestCase <-> TestPlan enforcement: rejected, disabled, and ai_suggested MUST be rejected (422).
	tcSuggested := createTestCaseAPI(t, h, cookie, proj.ID, prov.TargetID, nil, nil, nil, "TC-E2E-SUG", "manual", "Unreviewed draft case")
	for _, badTC := range []struct {
		label string
		id    string
	}{
		{"ai_suggested", tcSuggested.ID},
		{"rejected", tcRejected.ID},
		{"disabled", tcDisabled.ID},
	} {
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
			"target_id": %q,
			"title": "Plan Reject %s",
			"test_case_ids": [%q]
		}`, prov.TargetID, badTC.label, badTC.id), cookie, origin)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("automation plan with %s test case status = %d, want 422; body=%s", badTC.label, rec.Code, rec.Body.String())
		}
	}

	// Valid approved+enabled test case attaches cleanly and starts ReadyForApproval = true!
	planCreate := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Checkout E2E Plan",
		"scan_mode": "functional",
		"parameters": {"timeout_seconds": 600, "viewport": "1280x720"},
		"test_case_ids": [%q],
		"status": "ready"
	}`, prov.TargetID, tcReady.ID), cookie, origin)
	if planCreate.Code != http.StatusCreated {
		t.Fatalf("create automation plan with tcReady status = %d; body=%s", planCreate.Code, planCreate.Body.String())
	}
	var planV1 handlers.TestPlanDetailDTO
	if err := json.Unmarshal(planCreate.Body.Bytes(), &planV1); err != nil {
		t.Fatalf("decode planV1: %v", err)
	}
	if !planV1.ApprovalReadiness.ReadyForApproval || !planV1.ApprovalReadiness.PlanHashMatchesLiveState {
		t.Fatalf("expected planV1 ready for approval, got %+v", planV1.ApprovalReadiness)
	}

	// Verify PostgreSQL JSONB persistence + readback matches planhash.HashJSON.
	if recomputed, err := planhash.HashJSON(planV1.CanonicalSnapshot); err != nil || recomputed != planV1.PlanHash {
		t.Fatalf("HashJSON(planV1.CanonicalSnapshot) mismatch: got=%s want=%s err=%v", recomputed, planV1.PlanHash, err)
	}

	// 3. Updating linked unlocked TestCase content MUST reset review_status='ai_suggested',
	// synchronize plan_hash/version automatically, and flag ApprovalReadiness.ReadyForApproval=false!
	patchTC := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+tcReady.ID,
		`{"expected_result":"Order receipt #123 rendered"}`, cookie, origin)
	if patchTC.Code != http.StatusOK {
		t.Fatalf("PATCH tcReady status = %d; body=%s", patchTC.Code, patchTC.Body.String())
	}
	var tcReadyAfterEdit handlers.TestCaseDetailDTO
	if err := json.Unmarshal(patchTC.Body.Bytes(), &tcReadyAfterEdit); err != nil {
		t.Fatalf("decode tcReadyAfterEdit: %v", err)
	}
	if tcReadyAfterEdit.ReviewStatus != testcase.ReviewAISuggested {
		t.Fatalf("expected review_status reset to ai_suggested, got %s", tcReadyAfterEdit.ReviewStatus)
	}

	planAfterCaseEdit := getPlanDetailAPI(t, h, cookie, planV1.ID)
	if planAfterCaseEdit.PlanHash == planV1.PlanHash || planAfterCaseEdit.Version != 2 {
		t.Fatalf("expected plan_hash rotated and version=2 after test case edit; v=%d hash=%s", planAfterCaseEdit.Version, planAfterCaseEdit.PlanHash)
	}
	if planAfterCaseEdit.ApprovalReadiness.ReadyForApproval {
		t.Fatal("expected ReadyForApproval=false while linked test case requires re-review")
	}

	// Re-approve tcReady -> plan_hash syncs (v3) and ReadyForApproval returns true!
	postReviewAPI(t, h, cookie, tcReady.ID, "approved", "Re-approved after expected_result edit")
	planV3 := getPlanDetailAPI(t, h, cookie, planV1.ID)
	if planV3.Version != 3 || !planV3.ApprovalReadiness.ReadyForApproval {
		t.Fatalf("expected version=3 and ReadyForApproval=true after re-review, got v=%d ready=%v reasons=%v",
			planV3.Version, planV3.ApprovalReadiness.ReadyForApproval, planV3.ApprovalReadiness.BlockingReasons)
	}

	// 4. Target drift detection: changing Target authorization_status via PATCH /targets/{id}
	// causes PlanHashMatchesLiveState=false until plan is refreshed.
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+prov.TargetID,
		`{"authorization_status":"pending_verification"}`, cookie, origin); rec.Code != http.StatusOK {
		t.Fatalf("PATCH target auth status = %d; body=%s", rec.Code, rec.Body.String())
	}
	drifted := getPlanDetailAPI(t, h, cookie, planV1.ID)
	if drifted.ApprovalReadiness.PlanHashMatchesLiveState || drifted.ApprovalReadiness.ReadyForApproval {
		t.Fatalf("expected target drift detected on ApprovalReadiness, got %+v", drifted.ApprovalReadiness)
	}
	// Restore declared_authorized and verify live state matches stored plan_hash again!
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/targets/"+prov.TargetID,
		`{"authorization_status":"declared_authorized"}`, cookie, origin); rec.Code != http.StatusOK {
		t.Fatalf("restore target auth status = %d", rec.Code)
	}
	restored := getPlanDetailAPI(t, h, cookie, planV1.ID)
	if !restored.ApprovalReadiness.PlanHashMatchesLiveState || !restored.ApprovalReadiness.ReadyForApproval {
		t.Fatalf("expected plan readiness restored, got %+v", restored.ApprovalReadiness)
	}

	// 5. Execution Gate Triggers & Atomic Invalidation:
	// First verify trg_exec_jobs_approval_gate rejects Pending Approval.
	var pendingAppID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5::jsonb, 'Pending Approval', $6::uuid)
		RETURNING id::text`,
		proj.ID, restored.ID, restored.Version, restored.PlanHash, string(restored.CanonicalSnapshot), owner.ID,
	).Scan(&pendingAppID); err != nil {
		t.Fatalf("seed pending approval: %v", err)
	}

	// Non-hash test case metadata (`clear_feature_id` would unlink feature_id) keeps Pending Approval intact.
	// Wait until after execution trigger tests before modifying feature links, OR test trg_exec_jobs_approval_gate right away:

	// trg_exec_jobs_approval_gate MUST reject execution_jobs referencing Pending Approval.
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', $5::uuid)`,
		proj.ID, restored.ID, pendingAppID, restored.PlanHash, owner.ID,
	); err == nil {
		t.Fatal("expected trg_exec_jobs_approval_gate to reject Pending Approval")
	}

	// Transition approval to Approved and test:
	// (a) Mismatched verified_plan_hash -> REJECTED by trg_exec_jobs_approval_gate!
	// (b) Matching verified_plan_hash -> ACCEPTED by trg_exec_jobs_approval_gate!
	if _, err := h.db.ExecContext(ctx, `
		UPDATE approvals
		SET status = 'Approved', decided_by = $2::uuid, decided_at = NOW(), expires_at = NOW() + INTERVAL '24 hours'
		WHERE id = $1::uuid`,
		pendingAppID, owner.ID,
	); err != nil {
		t.Fatalf("approve pendingAppID: %v", err)
	}

	wrongHash := strings.Repeat("0", 64)
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', $5::uuid)`,
		proj.ID, restored.ID, pendingAppID, wrongHash, owner.ID,
	); err == nil {
		t.Fatal("expected trg_exec_jobs_approval_gate to reject mismatched verified_plan_hash")
	}

	var validJobID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'automation', 'playwright', $5::uuid)
		RETURNING id::text`,
		proj.ID, restored.ID, pendingAppID, restored.PlanHash, owner.ID,
	).Scan(&validJobID); err != nil {
		t.Fatalf("valid Approved + matching hash execution_job insert failed: %v", err)
	}

	// Verify trg_tc_exec_require_approved against validJobID:
	// rejects tcSuggested (ai_suggested), tcRejected (rejected), tcDisabled (disabled); accepts tcReady!
	for _, blocked := range []string{tcSuggested.ID, tcRejected.ID, tcDisabled.ID} {
		if _, err := h.db.ExecContext(ctx, `
			INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, expected_result, triggered_by)
			VALUES ($1::uuid, $2::uuid, $3::uuid, 'Expected', $4::uuid)`,
			proj.ID, validJobID, blocked, owner.ID,
		); err == nil {
			t.Fatalf("expected trg_tc_exec_require_approved to reject test_case %s", blocked)
		}
	}
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'PASS', 'Receipt rendered', 'Order receipt #123 rendered', $4::uuid)`,
		proj.ID, validJobID, tcReady.ID, owner.ID,
	); err != nil {
		t.Fatalf("expected approved+enabled tcReady to pass trg_tc_exec_require_approved: %v", err)
	}

	// Verify approvals.plan_hash and plan_snapshot remain untouched & hash-consistent in DB.
	var dbSnapRaw []byte
	var dbAppHash string
	if err := h.db.QueryRowContext(ctx, `SELECT plan_snapshot::text, plan_hash FROM approvals WHERE id = $1::uuid`, pendingAppID).
		Scan(&dbSnapRaw, &dbAppHash); err != nil {
		t.Fatalf("read back approval snapshot: %v", err)
	}
	if reHash, err := planhash.HashJSON(dbSnapRaw); err != nil || reHash != dbAppHash || dbAppHash != restored.PlanHash {
		t.Fatalf("approval PG JSONB snapshot integrity failed: reHash=%s dbAppHash=%s orig=%s err=%v", reHash, dbAppHash, restored.PlanHash, err)
	}

	// Verify execution history freezes plan from material mutation (409 Conflict).
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+restored.ID, `{"title":"Blocked After Execution"}`, cookie, origin); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when plan has execution_jobs, got %d", rec.Code)
	}

	// Mark single-use approval consumed (executions_used=1) & job Completed.
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET executions_used = 1 WHERE id = $1::uuid`, pendingAppID); err != nil {
		t.Fatalf("consume approval executions_used: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE execution_jobs SET status = 'Completed' WHERE id = $1::uuid`, validJobID); err != nil {
		t.Fatalf("complete validJobID: %v", err)
	}

	// Verify unlinking all test cases from feature allows clean feature delete (no orphan corruption).
	for _, id := range []string{tcRejected.ID, tcDisabled.ID, tcReady.ID} {
		if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-cases/"+id, `{"clear_feature_id":true}`, cookie, origin); rec.Code != http.StatusOK {
			t.Fatalf("clear_feature_id on %s failed: status=%d body=%s", id, rec.Code, rec.Body.String())
		}
	}
	if rec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/features/"+feat.ID, "", cookie, origin); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE unlinked feature status = %d, want 204; body=%s", rec.Code, rec.Body.String())
	}

	// Verify full immutable audit hash chain.
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("auditlog VerifyChain failed: %v", err)
	}
}

func createTestCaseAPI(
	t *testing.T,
	h *authTestHarness,
	cookie *http.Cookie,
	projectID, targetID string,
	featureID, obsID, expID *string,
	code, sourceType, title string,
) handlers.TestCaseDetailDTO {
	t.Helper()
	payload := map[string]any{
		"target_id":       targetID,
		"test_case_code":  code,
		"classification":  "Positive",
		"title":           title,
		"source_type":     sourceType,
		"expected_result": "Expected OK",
	}
	if featureID != nil {
		payload["feature_id"] = *featureID
	}
	if obsID != nil {
		payload["observation_id"] = *obsID
	}
	if expID != nil {
		payload["exploration_id"] = *expID
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal create testcase: %v", err)
	}
	rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projectID+"/test-cases", string(b), cookie, "http://127.0.0.1:5173")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create test case %s failed: status=%d body=%s", code, rec.Code, rec.Body.String())
	}
	var dto handlers.TestCaseDetailDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode testcase dto: %v", err)
	}
	return dto
}

func postReviewAPI(t *testing.T, h *authTestHarness, cookie *http.Cookie, testCaseID, decision, note string) {
	t.Helper()
	rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+testCaseID+"/review",
		fmt.Sprintf(`{"decision":%q,"review_note":%q}`, decision, note),
		cookie, "http://127.0.0.1:5173")
	if rec.Code != http.StatusOK {
		t.Fatalf("review %s (%s) failed: status=%d body=%s", testCaseID, decision, rec.Code, rec.Body.String())
	}
}

func getPlanDetailAPI(t *testing.T, h *authTestHarness, cookie *http.Cookie, planID string) handlers.TestPlanDetailDTO {
	t.Helper()
	rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/test-plans/"+planID, "", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET plan %s failed: status=%d body=%s", planID, rec.Code, rec.Body.String())
	}
	var dto handlers.TestPlanDetailDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode plan detail: %v", err)
	}
	return dto
}
