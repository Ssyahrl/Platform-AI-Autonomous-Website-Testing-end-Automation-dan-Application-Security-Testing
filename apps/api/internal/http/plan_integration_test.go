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
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

func createWebTargetForPlanTest(t *testing.T, h *authTestHarness, cookie *http.Cookie, projectID, name, rawURL string) handlers.ProjectTargetDTO {
	t.Helper()
	payload := fmt.Sprintf(`{
		"target_type": "web_url",
		"name": %q,
		"web_url": %q,
		"authorization_status": "declared_authorized",
		"authorization_note": "Plan integration test",
		"is_private_lab": false,
		"private_lab_endpoints": [],
		"auth_config": {
			"type": "bearer",
			"token": "top-secret-bearer-token-value"
		}
	}`, name, rawURL)
	rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projectID+"/targets", payload, cookie, "http://127.0.0.1:5173")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create web target failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dto handlers.ProjectTargetDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode target dto: %v", err)
	}
	return dto
}

func createGitHubTargetForPlanTest(t *testing.T, h *authTestHarness, cookie *http.Cookie, projectID, name, repoURL string) handlers.ProjectTargetDTO {
	t.Helper()
	payload := fmt.Sprintf(`{
		"target_type": "github_repo",
		"name": %q,
		"repo_url": %q,
		"default_branch": "main",
		"authorization_status": "declared_authorized",
		"authorization_note": "Repo audit integration"
	}`, name, repoURL)
	rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projectID+"/targets", payload, cookie, "http://127.0.0.1:5173")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create github target failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dto handlers.ProjectTargetDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode github target dto: %v", err)
	}
	return dto
}

func seedTestCaseForPlanTest(
	t *testing.T,
	h *authTestHarness,
	ownerID, projectID, targetID, code, reviewStatus string,
	isEnabled bool,
) string {
	t.Helper()
	var id string
	if err := h.db.QueryRowContext(context.Background(), `
		INSERT INTO test_cases (
			project_id, target_id, test_case_code, classification, title,
			source_type, review_status, priority, expected_result, is_enabled, order_index, created_by
		) VALUES (
			$1::uuid, $2::uuid, $3, 'Positive', $4,
			'manual', $5, 'High', 'Expected OK', $6, 1, $7::uuid
		)
		RETURNING id::text`,
		projectID, targetID, code, "[Positive] "+code, reviewStatus, isEnabled, ownerID,
	).Scan(&id); err != nil {
		t.Fatalf("seed test_case %s: %v", code, err)
	}
	return id
}

func TestTestPlanCRUDCanonicalHashKeyOrderAndReadinessIntegration(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, h, "plan-owner@sentriq.local", "Plan QA", true, "")
	proj := createTestProject(t, h, cookie, "Test Plans Core Project")
	webTgt := createWebTargetForPlanTest(t, h, cookie, proj.ID, "Shop Web", "https://shop.example.test")
	repoTgt := createGitHubTargetForPlanTest(t, h, cookie, proj.ID, "Shop Repo", "https://github.com/org/shop-repo")

	approvedCaseID := seedTestCaseForPlanTest(t, h, owner.ID, proj.ID, webTgt.ID, "TC-PLAN-001", "approved", true)
	secondApprovedID := seedTestCaseForPlanTest(t, h, owner.ID, proj.ID, webTgt.ID, "TC-PLAN-002", "approved", true)

	// 1. Create Automation Plan with approved test cases via typed route.
	autoPayload := fmt.Sprintf(`{
		"target_id": %q,
		"title": "Checkout E2E Plan",
		"scan_mode": "functional",
		"parameters": {"timeout_seconds": 600, "viewport": "1280x720", "record_trace": true},
		"test_case_ids": [%q],
		"status": "ready"
	}`, webTgt.ID, approvedCaseID)
	autoRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", autoPayload, cookie, origin)
	if autoRec.Code != http.StatusCreated {
		t.Fatalf("POST /automation/plans status = %d, want 201; body=%s", autoRec.Code, autoRec.Body.String())
	}
	if strings.Contains(autoRec.Body.String(), "top-secret-bearer-token-value") {
		t.Fatal("target auth secret leaked in TestPlanDetail response")
	}

	var autoPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(autoRec.Body.Bytes(), &autoPlan); err != nil {
		t.Fatalf("decode auto plan: %v", err)
	}
	if !project.IsValidUUID(autoPlan.ID) || !planhash.IsValidSHA256Hex(autoPlan.PlanHash) {
		t.Fatalf("invalid id=%q or plan_hash=%q", autoPlan.ID, autoPlan.PlanHash)
	}
	if autoPlan.Version != 1 || autoPlan.Status != plan.StatusReady || autoPlan.Module != plan.ModuleAutomation {
		t.Fatalf("unexpected auto plan metadata: version=%d status=%s module=%s", autoPlan.Version, autoPlan.Status, autoPlan.Module)
	}
	if !autoPlan.Target.HasAuthConfig || len(autoPlan.TestCases) != 1 || autoPlan.TestCases[0].ID != approvedCaseID {
		t.Fatalf("unexpected target/test_cases in detail: hasAuth=%v cases=%+v", autoPlan.Target.HasAuthConfig, autoPlan.TestCases)
	}
	if !autoPlan.ApprovalReadiness.ReadyForApproval || !autoPlan.ApprovalReadiness.PlanHashMatchesLiveState {
		t.Fatalf("expected plan ready for approval, got %+v", autoPlan.ApprovalReadiness)
	}

	// Verify CanonicalSnapshot hashes identically to stored plan_hash using planhash.HashJSON.
	recomputed, err := planhash.HashJSON(autoPlan.CanonicalSnapshot)
	if err != nil {
		t.Fatalf("planhash.HashJSON(CanonicalSnapshot): %v", err)
	}
	if recomputed != autoPlan.PlanHash {
		t.Fatalf("canonical snapshot hash %s != stored plan_hash %s", recomputed, autoPlan.PlanHash)
	}

	// Verify no execution_jobs rows were created by Test Plans CRUD.
	var execJobsCount int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM execution_jobs WHERE project_id = $1::uuid`, proj.ID).Scan(&execJobsCount); err != nil {
		t.Fatalf("count execution_jobs: %v", err)
	}
	if execJobsCount != 0 {
		t.Fatalf("expected 0 execution_jobs created by CRUD Test Plans, got %d", execJobsCount)
	}

	// 2. Verify key-ordering invariance: identical content with reordered parameter keys gives IDENTICAL snapshot digest
	// when evaluated against the same plan ID & version via plan.BuildCanonicalSnapshot.
	var storedPlanHash string
	if err := h.db.QueryRowContext(ctx, `SELECT plan_hash FROM test_plans WHERE id = $1::uuid`, autoPlan.ID).Scan(&storedPlanHash); err != nil {
		t.Fatalf("read test_plans.plan_hash: %v", err)
	}
	if storedPlanHash != autoPlan.PlanHash {
		t.Fatalf("DB plan_hash = %s, response plan_hash = %s", storedPlanHash, autoPlan.PlanHash)
	}

	reorderedUpdateCheck, err := planhash.HashJSON([]byte(fmt.Sprintf(`{
		"schema_version":"1.2",
		"plan":{
			"scan_mode":"functional",
			"tools":["playwright"],
			"module":"automation",
			"version":1,
			"test_cases_digest":%q,
			"id":%q,
			"parameters":{"record_trace":true,"viewport":"1280x720","timeout_seconds":600.0}
		},
		"scope":%s,
		"target":%s,
		"project_id":%q
	}`, mustDigest(t, autoPlan.TestCases), autoPlan.ID, mustMarshal(t, autoPlan.Scope), mustMarshal(t, autoPlan.Target), proj.ID)))
	if err != nil {
		t.Fatalf("HashJSON reordered snapshot: %v", err)
	}
	if reorderedUpdateCheck != autoPlan.PlanHash {
		t.Fatalf("expected key-order invariant plan_hash %s, got %s", autoPlan.PlanHash, reorderedUpdateCheck)
	}

	// 3. Create Security & Source Audit & Generic Exploration plans + test List filters & pagination.
	secRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/security/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Passive ZAP Baseline",
		"scan_mode": "passive",
		"tools": ["zap", "nuclei"],
		"parameters": {"timeout_seconds": 900}
	}`, webTgt.ID), cookie, origin)
	if secRec.Code != http.StatusCreated {
		t.Fatalf("POST /security/plans status = %d; body=%s", secRec.Code, secRec.Body.String())
	}

	saRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/source-audit/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Main Branch SAST",
		"parameters": {"analyzers": ["gitleaks", "semgrep"], "audit_profile": "standard"}
	}`, repoTgt.ID), cookie, origin)
	if saRec.Code != http.StatusCreated {
		t.Fatalf("POST /source-audit/plans status = %d; body=%s", saRec.Code, saRec.Body.String())
	}

	expRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Site Discovery Explore",
		"module": "exploration"
	}`, webTgt.ID), cookie, origin)
	if expRec.Code != http.StatusCreated {
		t.Fatalf("POST /test-plans (exploration) status = %d; body=%s", expRec.Code, expRec.Body.String())
	}
	var expPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(expRec.Body.Bytes(), &expPlan); err != nil {
		t.Fatalf("decode exp plan: %v", err)
	}

	listPage := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/test-plans?page=1&limit=2", "", cookie, "")
	if listPage.Code != http.StatusOK {
		t.Fatalf("GET /test-plans status = %d; body=%s", listPage.Code, listPage.Body.String())
	}
	var listed handlers.PaginatedTestPlansDTO
	if err := json.Unmarshal(listPage.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list page: %v", err)
	}
	if len(listed.Items) != 2 || listed.Pagination.TotalItems != 4 || listed.Pagination.TotalPages != 2 {
		t.Fatalf("unexpected pagination metadata: %+v", listed.Pagination)
	}

	filterRepo := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/test-plans?module=source_audit&target_id="+repoTgt.ID+"&status=draft", "", cookie, "")
	if filterRepo.Code != http.StatusOK {
		t.Fatalf("GET /test-plans filtered status = %d; body=%s", filterRepo.Code, filterRepo.Body.String())
	}
	var repoListed handlers.PaginatedTestPlansDTO
	if err := json.Unmarshal(filterRepo.Body.Bytes(), &repoListed); err != nil {
		t.Fatalf("decode repo list: %v", err)
	}
	if len(repoListed.Items) != 1 || repoListed.Items[0].TargetID != repoTgt.ID {
		t.Fatalf("expected 1 filtered source_audit plan, got %+v", repoListed.Items)
	}

	// 4. PATCH Test Plan: updating parameters & test_case_ids MUST increment version and alter plan_hash.
	patchRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+autoPlan.ID, fmt.Sprintf(`{
		"parameters": {"timeout_seconds": 1200, "viewport": "1440x900"},
		"test_case_ids": [%q, %q]
	}`, approvedCaseID, secondApprovedID), cookie, origin)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /test-plans status = %d; body=%s", patchRec.Code, patchRec.Body.String())
	}
	var updatedAuto handlers.TestPlanDetailDTO
	if err := json.Unmarshal(patchRec.Body.Bytes(), &updatedAuto); err != nil {
		t.Fatalf("decode updated plan: %v", err)
	}
	if updatedAuto.Version != 2 {
		t.Fatalf("expected version=2 after update, got %d", updatedAuto.Version)
	}
	if updatedAuto.PlanHash == autoPlan.PlanHash {
		t.Fatalf("expected plan_hash to change when plan content changed (%s)", updatedAuto.PlanHash)
	}
	if len(updatedAuto.TestCases) != 2 {
		t.Fatalf("expected 2 linked test cases after update, got %d", len(updatedAuto.TestCases))
	}
	recomputedV2, err := planhash.HashJSON(updatedAuto.CanonicalSnapshot)
	if err != nil || recomputedV2 != updatedAuto.PlanHash {
		t.Fatalf("v2 canonical snapshot mismatch: got=%s want=%s err=%v", recomputedV2, updatedAuto.PlanHash, err)
	}

	// 5. Verify scope drift detection: editing target_scopes flags PlanHashMatchesLiveState=false on GET detail.
	scopeUpdate := doAuthRequest(t, h, http.MethodPut, "/api/v1/targets/"+webTgt.ID+"/scope", `{
		"allowed_hosts": ["shop.example.test"],
		"include_paths": ["/*"],
		"exclude_paths": ["/admin"],
		"allowed_methods": ["GET", "POST"],
		"allow_active_scan": false,
		"max_requests_per_sec": 5,
		"max_crawl_depth": 4,
		"privacy_level": "standard"
	}`, cookie, origin)
	if scopeUpdate.Code != http.StatusOK {
		t.Fatalf("PUT /scope status = %d; body=%s", scopeUpdate.Code, scopeUpdate.Body.String())
	}
	driftDetailRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/test-plans/"+autoPlan.ID, "", cookie, "")
	if driftDetailRec.Code != http.StatusOK {
		t.Fatalf("GET drifted plan detail status = %d", driftDetailRec.Code)
	}
	var driftDetail handlers.TestPlanDetailDTO
	if err := json.Unmarshal(driftDetailRec.Body.Bytes(), &driftDetail); err != nil {
		t.Fatalf("decode drift detail: %v", err)
	}
	if driftDetail.ApprovalReadiness.PlanHashMatchesLiveState || driftDetail.ApprovalReadiness.ReadyForApproval {
		t.Fatalf("expected approval readiness to detect target_scopes drift, got %+v", driftDetail.ApprovalReadiness)
	}

	// 6. Delete unlocked exploration plan succeeds (204) and records test_plan.deleted audit log.
	delRec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/test-plans/"+expPlan.ID, "", cookie, origin)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE unlocked plan status = %d, want 204; body=%s", delRec.Code, delRec.Body.String())
	}
	if getGone := doAuthRequest(t, h, http.MethodGet, "/api/v1/test-plans/"+expPlan.ID, "", cookie, ""); getGone.Code != http.StatusNotFound {
		t.Fatalf("GET deleted plan status = %d, want 404", getGone.Code)
	}

	// Also delete updatedAuto before approval/execution locks to verify linked test_cases survive with feature/plan detached cleanly.
	delAuto := doAuthRequest(t, h, http.MethodDelete, "/api/v1/test-plans/"+autoPlan.ID, "", cookie, origin)
	if delAuto.Code != http.StatusNoContent {
		t.Fatalf("DELETE unlocked automation plan status = %d, want 204; body=%s", delAuto.Code, delAuto.Body.String())
	}
	var detachedPlanID *string
	if err := h.db.QueryRowContext(ctx, `SELECT test_plan_id::text FROM test_cases WHERE id = $1::uuid`, approvedCaseID).Scan(&detachedPlanID); err != nil {
		t.Fatalf("check test_case survived plan deletion: %v", err)
	}
	if detachedPlanID != nil {
		t.Fatalf("expected test_case.test_plan_id = NULL after plan delete, got %q", *detachedPlanID)
	}

	for _, ev := range []string{"test_plan.created", "test_plan.updated", "test_plan.deleted"} {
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

func TestTestPlanPolicyIsolationApprovalExecutionLocksAndRollback(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "plan-a@sentriq.local", "User A", true, "")
	_, cookieB := seedAndLoginQAUser(t, h, "plan-b@sentriq.local", "User B", false, userA.ID)

	projA := createTestProject(t, h, cookieA, "Plan Security & Locks Project")
	projA2 := createTestProject(t, h, cookieA, "Plan Other Project")
	tgtA := createWebTargetForPlanTest(t, h, cookieA, projA.ID, "Target A", "https://a.example.test")
	repoA := createGitHubTargetForPlanTest(t, h, cookieA, projA.ID, "Repo A", "https://github.com/org/repo-a")
	tgtA2 := createWebTargetForPlanTest(t, h, cookieA, projA2.ID, "Target A2", "https://a2.example.test")

	draftCaseID := seedTestCaseForPlanTest(t, h, userA.ID, projA.ID, tgtA.ID, "TC-DRAFT-1", "ai_suggested", true)
	crossTargetCaseID := seedTestCaseForPlanTest(t, h, userA.ID, projA2.ID, tgtA2.ID, "TC-OTHER-1", "approved", true)

	// 1. Policy rejections (422):
	// Active scan disallowed when allow_active_scan=false.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/security/plans", fmt.Sprintf(`{
		"target_id": %q, "title": "Disallowed Active", "scan_mode": "active", "tools": ["zap"]
	}`, tgtA.ID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("active scan when allow_active_scan=false status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}
	// Cross-project target rejected (422).
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q, "title": "Cross Project Target"
	}`, tgtA2.ID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-project target status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}
	// Target type mismatch: web_url for source_audit, github_repo for automation.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/source-audit/plans", fmt.Sprintf(`{
		"target_id": %q, "title": "Wrong Target Type", "parameters": {"analyzers": ["gitleaks"]}
	}`, tgtA.ID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("web target on source_audit status = %d, want 422", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q, "title": "Repo On Automation"
	}`, repoA.ID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("github target on automation status = %d, want 422", rec.Code)
	}
	// Unapproved or cross-project test_case_ids rejected (422).
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q, "title": "Unapproved Case", "test_case_ids": [%q]
	}`, tgtA.ID, draftCaseID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unapproved test case status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q, "title": "Cross Case", "test_case_ids": [%q]
	}`, tgtA.ID, crossTargetCaseID), cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-project test case status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}

	// Create valid plan to test ownership isolation, approval lock, and execution lock.
	planRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA.ID+"/security/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Approval Locked Plan",
		"scan_mode": "passive",
		"tools": ["zap"],
		"parameters": {"timeout_seconds": 600},
		"status": "ready"
	}`, tgtA.ID), cookieA, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create valid plan status = %d; body=%s", planRec.Code, planRec.Body.String())
	}
	var lockedPlan handlers.TestPlanDetailDTO
	if err := json.Unmarshal(planRec.Body.Bytes(), &lockedPlan); err != nil {
		t.Fatalf("decode locked plan: %v", err)
	}

	// 2. Ownership isolation (403) across User B.
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/test-plans", ""},
		{http.MethodPost, "/api/v1/projects/" + projA.ID + "/test-plans", fmt.Sprintf(`{"target_id":%q,"title":"Hijack","module":"exploration"}`, tgtA.ID)},
		{http.MethodGet, "/api/v1/test-plans/" + lockedPlan.ID, ""},
		{http.MethodPatch, "/api/v1/test-plans/" + lockedPlan.ID, `{"title":"Hijack Edit"}`},
		{http.MethodDelete, "/api/v1/test-plans/" + lockedPlan.ID, ""},
	} {
		rec := doAuthRequest(t, h, tc.method, tc.path, tc.body, cookieB, origin)
		if rec.Code != http.StatusForbidden {
			t.Errorf("cross-user %s %s status = %d, want 403; body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 3. Approval Lock (Pending Approval / Approved unconsumed):
	// Under E4-T03-B, DELETE still returns 409 CONFLICT, while a material PATCH succeeds
	// and atomically transitions the unconsumed active approval to 'Invalidated' without
	// altering the old approval row's immutable plan_snapshot / plan_hash.
	var invalidatedAppID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		) VALUES (
			$1::uuid, $2::uuid, $3, $4, $5::jsonb, 'Approved',
			$6::uuid, $6::uuid, NOW(), NOW() + INTERVAL '24 hours', 0
		) RETURNING id::text`,
		projA.ID, lockedPlan.ID, lockedPlan.Version, lockedPlan.PlanHash, string(lockedPlan.CanonicalSnapshot), userA.ID,
	).Scan(&invalidatedAppID); err != nil {
		t.Fatalf("seed unconsumed approval: %v", err)
	}

	if rec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/test-plans/"+lockedPlan.ID,
		"", cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("DELETE under active approval status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+lockedPlan.ID,
		`{"title":"Mutate Under Unconsumed Approval"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("PATCH under unconsumed approval status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	} else if err := json.Unmarshal(rec.Body.Bytes(), &lockedPlan); err != nil {
		t.Fatalf("decode updated lockedPlan: %v", err)
	}
	var invalidatedStatus string
	if err := h.db.QueryRowContext(ctx, `SELECT status FROM approvals WHERE id = $1::uuid`, invalidatedAppID).Scan(&invalidatedStatus); err != nil {
		t.Fatalf("query invalidated approval: %v", err)
	}
	if invalidatedStatus != "Invalidated" {
		t.Fatalf("unconsumed approval status after material PATCH = %q, want Invalidated", invalidatedStatus)
	}

	// 4. Execution History Lock: seed Approved approval tied to latest lockedPlan, mark consumed, + insert execution_jobs row.
	var approvalID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		) VALUES (
			$1::uuid, $2::uuid, $3, $4, $5::jsonb, 'Approved',
			$6::uuid, $6::uuid, NOW(), NOW() + INTERVAL '24 hours', 1
		) RETURNING id::text`,
		projA.ID, lockedPlan.ID, lockedPlan.Version, lockedPlan.PlanHash, string(lockedPlan.CanonicalSnapshot), userA.ID,
	).Scan(&approvalID); err != nil {
		t.Fatalf("seed consumed approval: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO execution_jobs (
			project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4, 'security', 'zap', 'Completed', $5::uuid
		)`,
		projA.ID, lockedPlan.ID, approvalID, lockedPlan.PlanHash, userA.ID,
	); err != nil {
		t.Fatalf("seed execution_job: %v", err)
	}

	// Material update & delete MUST fail with 409 CONFLICT when execution history exists!
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+lockedPlan.ID,
		`{"title":"Mutate After Execution"}`, cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("material PATCH after execution status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/test-plans/"+lockedPlan.ID,
		"", cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("DELETE after execution status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}

	// Archiving a Completed plan (non-material lifecycle transition) succeeds without mutating approval/execution hash!
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+lockedPlan.ID,
		`{"status":"archived"}`, cookieA, origin); rec.Code != http.StatusOK {
		t.Fatalf("archive completed plan status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var boundApprovalHash, boundJobHash string
	if err := h.db.QueryRowContext(ctx, `SELECT plan_hash FROM approvals WHERE id = $1::uuid`, approvalID).Scan(&boundApprovalHash); err != nil {
		t.Fatalf("read approval hash: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `SELECT verified_plan_hash FROM execution_jobs WHERE approval_id = $1::uuid`, approvalID).Scan(&boundJobHash); err != nil {
		t.Fatalf("read job verified hash: %v", err)
	}
	if boundApprovalHash != lockedPlan.PlanHash || boundJobHash != lockedPlan.PlanHash {
		t.Fatalf("bound approval/execution hash mutated! approval=%s job=%s orig=%s", boundApprovalHash, boundJobHash, lockedPlan.PlanHash)
	}

	// Attempting to unarchive an archived plan MUST return 409 CONFLICT.
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/test-plans/"+lockedPlan.ID,
		`{"status":"ready"}`, cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("unarchive test plan status = %d, want 409", rec.Code)
	}

	// 5. Rollback atomicity when audit log recording fails.
	failingSvc, err := plan.NewService(h.db, h.planRepo, h.targetRepo, h.scopeRepo, failingAuditRecorder{err: errors.New("audit down")})
	if err != nil {
		t.Fatalf("plan.NewService with failingAuditRecorder: %v", err)
	}
	if _, err := failingSvc.Create(ctx, plan.ActorContext{UserID: userA.ID}, projA2.ID, plan.CreateInput{
		TargetID: tgtA2.ID,
		Title:    "Should Rollback Plan",
		Module:   plan.ModuleExploration,
	}); err == nil {
		t.Fatal("expected rollback error when audit fails")
	}
	var rbCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM test_plans WHERE project_id = $1::uuid AND title = 'Should Rollback Plan'`, projA2.ID,
	).Scan(&rbCount); err != nil {
		t.Fatalf("check plan rollback: %v", err)
	}
	if rbCount != 0 {
		t.Fatalf("expected 0 rows after rollback, got %d", rbCount)
	}
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func mustDigest(t *testing.T, cases []planhash.TestCaseSnapshot) string {
	t.Helper()
	d, err := planhash.ComputeTestCasesDigest(cases)
	if err != nil {
		t.Fatalf("ComputeTestCasesDigest: %v", err)
	}
	return d
}

func TestAutonomousPlan13AndEnvelopeValidationHTTPIntegration(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "auto13@sentriq.local", "Autonomous User", true, "")
	proj := createTestProject(t, h, cookieA, "Autonomous Envelope 1.3 Project")
	tgt := createWebTargetForPlanTest(t, h, cookieA, proj.ID, "Auto Target", "https://staging.example.test")

	// Seed one active account and one revoked account on this target.
	var activeAcctID, revokedAcctID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO target_accounts (
			project_id, target_id, account_label, email, password_encrypted, password_nonce,
			account_origin, registration_status, created_by
		) VALUES ($1::uuid, $2::uuid, 'active-qa', 'active@staging.example.test', $3, $4, 'manual', 'login_verified', $5::uuid)
		RETURNING id::text`,
		proj.ID, tgt.ID, []byte("cipher"), make([]byte, 12), userA.ID,
	).Scan(&activeAcctID); err != nil {
		t.Fatalf("seed active target_account: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO target_accounts (
			project_id, target_id, account_label, email, password_encrypted, password_nonce,
			account_origin, registration_status, revoked_at, created_by
		) VALUES ($1::uuid, $2::uuid, 'revoked-qa', 'revoked@staging.example.test', $3, $4, 'manual', 'revoked', NOW(), $5::uuid)
		RETURNING id::text`,
		proj.ID, tgt.ID, []byte("cipher"), make([]byte, 12), userA.ID,
	).Scan(&revokedAcctID); err != nil {
		t.Fatalf("seed revoked target_account: %v", err)
	}

	// 1. Out-of-scope host in autonomous_envelope MUST return 409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL.
	hostExpRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Out of Scope Envelope",
		"scan_mode": "functional",
		"parameters": {
			"autonomous_envelope": {
				"mode": "autonomous_hybrid",
				"allowed_hosts": ["evil.example.net"],
				"include_paths": ["/*"],
				"exclude_paths": [],
				"allowed_methods": ["GET"],
				"mutation_policy": "read_only",
				"max_pages": 15,
				"max_reasoning_steps": 40,
				"max_replans": 2,
				"repeat_state_limit": 2,
				"authorized_account_ids": []
			}
		}
	}`, tgt.ID), cookieA, origin)
	if hostExpRec.Code != http.StatusConflict || !strings.Contains(hostExpRec.Body.String(), planhash.ErrCodeEnvelopeExpansionRequiresApproval) {
		t.Fatalf("scope-expanding envelope status=%d body=%s, want 409 %s", hostExpRec.Code, hostExpRec.Body.String(), planhash.ErrCodeEnvelopeExpansionRequiresApproval)
	}

	// 2. Revoked target_account_id in authorized_account_ids MUST return 409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL.
	revokedRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Revoked Account Envelope",
		"scan_mode": "functional",
		"parameters": {
			"autonomous_envelope": {
				"mode": "autonomous_testing",
				"allowed_hosts": ["staging.example.test"],
				"include_paths": ["/*"],
				"exclude_paths": [],
				"allowed_methods": ["GET"],
				"mutation_policy": "read_only",
				"max_pages": 15,
				"max_reasoning_steps": 40,
				"max_replans": 2,
				"repeat_state_limit": 2,
				"authorized_account_ids": [%q]
			}
		}
	}`, tgt.ID, revokedAcctID), cookieA, origin)
	if revokedRec.Code != http.StatusConflict || !strings.Contains(revokedRec.Body.String(), planhash.ErrCodeEnvelopeExpansionRequiresApproval) {
		t.Fatalf("revoked account envelope status=%d body=%s, want 409 %s", revokedRec.Code, revokedRec.Body.String(), planhash.ErrCodeEnvelopeExpansionRequiresApproval)
	}

	// 3. Valid autonomous 1.3 automation plan with status="ready" and zero pre-linked test cases succeeds (201) and locks schema_version="1.3".
	okRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Valid Autonomous 1.3 Plan",
		"scan_mode": "functional",
		"status": "ready",
		"parameters": {
			"timeout_seconds": 900,
			"autonomous_envelope": {
				"mode": "autonomous_hybrid",
				"allowed_hosts": ["staging.example.test"],
				"include_paths": ["/*"],
				"exclude_paths": [],
				"allowed_methods": ["GET", "POST"],
				"mutation_policy": "form_test_bounded",
				"max_pages": 25,
				"max_reasoning_steps": 60,
				"max_replans": 3,
				"repeat_state_limit": 2,
				"authorized_account_ids": [%q]
			}
		}
	}`, tgt.ID, activeAcctID), cookieA, origin)
	if okRec.Code != http.StatusCreated {
		t.Fatalf("valid 1.3 POST /automation/plans status = %d, want 201; body=%s", okRec.Code, okRec.Body.String())
	}
	var created handlers.TestPlanDetailDTO
	if err := json.Unmarshal(okRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode 1.3 plan response: %v", err)
	}
	if !created.ApprovalReadiness.ReadyForApproval {
		t.Fatalf("expected autonomous ready plan with valid envelope to be ReadyForApproval, blocking=%v", created.ApprovalReadiness.BlockingReasons)
	}
	if !strings.Contains(string(created.CanonicalSnapshot), `"schema_version":"1.3"`) ||
		!strings.Contains(string(created.CanonicalSnapshot), `"autonomous_envelope":{`) {
		t.Fatalf("expected 1.3 canonical snapshot with autonomous_envelope, got %s", string(created.CanonicalSnapshot))
	}
	recomputed, err := planhash.HashJSON(created.CanonicalSnapshot)
	if err != nil || recomputed != created.PlanHash {
		t.Fatalf("HashJSON mismatch: recomputed=%s plan_hash=%s err=%v", recomputed, created.PlanHash, err)
	}
}
