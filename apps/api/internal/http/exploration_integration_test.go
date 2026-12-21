package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
)

func TestExplorationReadAPITenantIsolationFilteringAndPagination(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	ownerA, cookieA := seedAndLoginQAUser(t, h, "exp-a@sentriq.local", "Owner A", true, "")
	_, cookieB := seedAndLoginQAUser(t, h, "exp-b@sentriq.local", "Owner B", false, ownerA.ID)

	projA := createTestProject(t, h, cookieA, "Project Alpha")
	projB := createTestProject(t, h, cookieB, "Project Beta")

	provA := seedExplorationProvenanceForProject(t, h, ownerA.ID, projA.ID, "https://alpha.example.test", "d")

	// Seed a second exploration (BLOCKED) and extra observations in Project Alpha to test filtering + pagination.
	var appID2, jobID2, expID2 string
	planHash2 := strings.Repeat("e", 64)
	var planID2 string
	if err := h.db.QueryRowContext(ctx, `SELECT test_plan_id::text FROM execution_jobs WHERE project_id = $1::uuid LIMIT 1`, projA.ID).Scan(&planID2); err != nil {
		t.Fatalf("lookup planID2: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		) VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
		RETURNING id::text`,
		projA.ID, planID2, planHash2, ownerA.ID,
	).Scan(&appID2); err != nil {
		t.Fatalf("seed approval2: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'exploration', 'playwright', $5::uuid)
		RETURNING id::text`,
		projA.ID, planID2, appID2, planHash2, ownerA.ID,
	).Scan(&jobID2); err != nil {
		t.Fatalf("seed job2: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO explorations (project_id, target_id, execution_job_id, status, pages_visited, forms_detected, summary, blocked_reason, created_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'BLOCKED', 1, 0, 'Hit login wall', 'CAPTCHA challenge required', $4::uuid)
		RETURNING id::text`,
		projA.ID, provA.TargetID, jobID2, ownerA.ID,
	).Scan(&expID2); err != nil {
		t.Fatalf("seed exp2: %v", err)
	}

	// Add 2 more observations on provA.ExplorationID for pagination & search filtering (total 3 observations).
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO exploration_observations (project_id, exploration_id, observation_type, observed_url, page_title, observation_notes, observed_at)
		VALUES
			($1::uuid, $2::uuid, 'register_flow', 'https://alpha.example.test/register', 'Create Account', '100% real signup form', NOW() + INTERVAL '1 second'),
			($1::uuid, $2::uuid, 'barrier', 'https://alpha.example.test/mfa', 'MFA Required', 'OTP prompt', NOW() + INTERVAL '2 seconds')`,
		projA.ID, provA.ExplorationID,
	); err != nil {
		t.Fatalf("seed extra observations: %v", err)
	}

	// Internal worker ingestion endpoints MUST NOT be exposed to QA user sessions (require worker Ed25519 JWT).
	internalRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/internal/executions/"+jobID2+"/result", `{}`, cookieA, origin)
	if internalRec.Code != http.StatusNotFound && internalRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401/404 when QA cookie calls internal worker endpoint, got %d", internalRec.Code)
	}
	unauthRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA.ID+"/explorations", "", nil, origin)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauthRec.Code)
	}

	// 2. Tenant isolation: Owner B MUST NOT read Project Alpha's explorations or observations (403).
	crossList := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA.ID+"/explorations", "", cookieB, origin)
	if crossList.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant list explorations, got %d (%s)", crossList.Code, crossList.Body.String())
	}
	crossDetail := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/"+provA.ExplorationID, "", cookieB, origin)
	if crossDetail.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant exploration detail, got %d", crossDetail.Code)
	}
	crossObs := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/"+provA.ExplorationID+"/observations", "", cookieB, origin)
	if crossObs.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant exploration observations, got %d", crossObs.Code)
	}

	// Project Beta has 0 explorations (zero cross-tenant leakage).
	betaList := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projB.ID+"/explorations", "", cookieB, origin)
	if betaList.Code != http.StatusOK {
		t.Fatalf("beta list status = %d", betaList.Code)
	}
	var betaRes handlers.PaginatedExplorationsDTO
	if err := json.Unmarshal(betaList.Body.Bytes(), &betaRes); err != nil {
		t.Fatalf("decode beta list: %v", err)
	}
	if len(betaRes.Items) != 0 || betaRes.Pagination.TotalItems != 0 {
		t.Fatalf("expected 0 explorations in Project Beta, got %+v", betaRes)
	}

	// 3. Invalid UUID and missing resources return 400 / 404.
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/not-a-uuid", "", cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid explorationId, got %d", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/99999999-9999-4999-8999-999999999999", "", cookieA, origin); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing explorationId, got %d", rec.Code)
	}

	// 4. Owner A lists explorations with status filter and pagination.
	listAll := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA.ID+"/explorations?limit=1&page=1", "", cookieA, origin)
	if listAll.Code != http.StatusOK {
		t.Fatalf("list explorations status = %d (%s)", listAll.Code, listAll.Body.String())
	}
	var page1 handlers.PaginatedExplorationsDTO
	if err := json.Unmarshal(listAll.Body.Bytes(), &page1); err != nil {
		t.Fatalf("decode page1: %v", err)
	}
	if len(page1.Items) != 1 || page1.Pagination.TotalItems != 2 || page1.Pagination.TotalPages != 2 {
		t.Fatalf("unexpected explorations pagination: %+v", page1.Pagination)
	}

	listBlocked := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA.ID+"/explorations?status=BLOCKED&execution_job_id="+jobID2, "", cookieA, origin)
	if listBlocked.Code != http.StatusOK {
		t.Fatalf("filter blocked explorations status = %d", listBlocked.Code)
	}
	var blockedRes handlers.PaginatedExplorationsDTO
	if err := json.Unmarshal(listBlocked.Body.Bytes(), &blockedRes); err != nil {
		t.Fatalf("decode blockedRes: %v", err)
	}
	if len(blockedRes.Items) != 1 || blockedRes.Items[0].ID != expID2 || blockedRes.Items[0].BlockedReason == nil {
		t.Fatalf("unexpected blocked exploration filter result: %+v", blockedRes.Items)
	}

	// 5. Get exploration detail with observation counts.
	detRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/"+provA.ExplorationID, "", cookieA, origin)
	if detRec.Code != http.StatusOK {
		t.Fatalf("detail status = %d (%s)", detRec.Code, detRec.Body.String())
	}
	var det handlers.ExplorationDetailDTO
	if err := json.Unmarshal(detRec.Body.Bytes(), &det); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if det.ObservationsCount != 3 || det.ObservationSummary["form"] != 1 || det.ObservationSummary["register_flow"] != 1 || det.ObservationSummary["barrier"] != 1 {
		t.Fatalf("unexpected exploration detail summary: %+v", det)
	}

	// 6. Observations pagination + observation_type + escaped LIKE search filter.
	obsRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/"+provA.ExplorationID+"/observations?page=1&limit=2", "", cookieA, origin)
	if obsRec.Code != http.StatusOK {
		t.Fatalf("observations list status = %d", obsRec.Code)
	}
	var obsP1 handlers.PaginatedExplorationObservationsDTO
	if err := json.Unmarshal(obsRec.Body.Bytes(), &obsP1); err != nil {
		t.Fatalf("decode obsP1: %v", err)
	}
	if len(obsP1.Items) != 2 || obsP1.Pagination.TotalItems != 3 || obsP1.Pagination.TotalPages != 2 {
		t.Fatalf("unexpected observation pagination: %+v", obsP1.Pagination)
	}

	obsFilter := doAuthRequest(t, h, http.MethodGet, "/api/v1/explorations/"+provA.ExplorationID+"/observations?observation_type=register_flow&search=100%25", "", cookieA, origin)
	if obsFilter.Code != http.StatusOK {
		t.Fatalf("observations filter status = %d", obsFilter.Code)
	}
	var obsFiltered handlers.PaginatedExplorationObservationsDTO
	if err := json.Unmarshal(obsFilter.Body.Bytes(), &obsFiltered); err != nil {
		t.Fatalf("decode obsFiltered: %v", err)
	}
	if len(obsFiltered.Items) != 1 || obsFiltered.Items[0].ObservationType != "register_flow" {
		t.Fatalf("unexpected filtered observations: %+v", obsFiltered.Items)
	}
}

func TestDynamicLatestExecutionStatusWithoutMasterTableMutation(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, h, "dyn-tc@sentriq.local", "Dyn QA", true, "")
	proj := createTestProject(t, h, cookie, "Dynamic Status Project")
	prov := seedExplorationProvenanceForProject(t, h, owner.ID, proj.ID, "https://dyn.example.test", "f")

	feat := createFeatureForTestCaseTest(t, h, cookie, proj.ID, "Checkout")

	// Create 2 manual approved test cases; master table rows remain latest_execution_status='NOT EXECUTED', latest_execution_case_id=NULL.
	createAndApprove := func(code, title string) string {
		rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-cases", fmt.Sprintf(`{
			"target_id": %q,
			"feature_id": %q,
			"test_case_code": %q,
			"classification": "Positive",
			"title": %q,
			"source_type": "manual",
			"expected_result": "OK"
		}`, prov.TargetID, feat.ID, code, title), cookie, origin)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create tc %s: %d %s", code, rec.Code, rec.Body.String())
		}
		var detail handlers.TestCaseDetailDTO
		_ = json.Unmarshal(rec.Body.Bytes(), &detail)
		rev := doAuthRequest(t, h, http.MethodPost, "/api/v1/test-cases/"+detail.ID+"/review", `{"decision":"approved"}`, cookie, origin)
		if rev.Code != http.StatusOK {
			t.Fatalf("approve tc %s: %d %s", code, rev.Code, rev.Body.String())
		}
		return detail.ID
	}
	tc1 := createAndApprove("TC-DYN-1", "First Checkout Flow")
	tc2 := createAndApprove("TC-DYN-2", "Second Checkout Flow")

	job1 := seedExecutionJobForTarget(t, h, owner.ID, proj.ID, prov.TargetID, "1")
	job2 := seedExecutionJobForTarget(t, h, owner.ID, proj.ID, prov.TargetID, "2")

	// tc1 had an older PASS then a newer FAIL; tc2 has never been executed (NOT EXECUTED).
	older := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, triggered_by, finished_at, created_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'PASS', 'Passed early', 'OK', $4::uuid, $5, $5)`,
		proj.ID, job1, tc1, owner.ID, older,
	); err != nil {
		t.Fatalf("insert older tce: %v", err)
	}
	var latestTCEID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, triggered_by, finished_at, created_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'FAIL', 'Failed later', 'OK', $4::uuid, $5, $5)
		RETURNING id::text`,
		proj.ID, job2, tc1, owner.ID, newer,
	).Scan(&latestTCEID); err != nil {
		t.Fatalf("insert newer tce: %v", err)
	}

	// Verify master test_cases physical columns were NOT mutated!
	var physicalStatus string
	var physicalCaseID *string
	if err := h.db.QueryRowContext(ctx, `SELECT latest_execution_status, latest_execution_case_id::text FROM test_cases WHERE id = $1::uuid`, tc1).Scan(&physicalStatus, &physicalCaseID); err != nil {
		t.Fatalf("check physical test_cases: %v", err)
	}
	if physicalStatus != "NOT EXECUTED" || physicalCaseID != nil {
		t.Fatalf("expected physical test_cases untouched, got status=%q case=%v", physicalStatus, physicalCaseID)
	}

	// 1. GET /test-cases/{testCaseId} computes FAIL + latestTCEID dynamically.
	tc1Rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/test-cases/"+tc1, "", cookie, origin)
	if tc1Rec.Code != http.StatusOK {
		t.Fatalf("get tc1 detail status = %d", tc1Rec.Code)
	}
	var tc1Detail handlers.TestCaseDetailDTO
	if err := json.Unmarshal(tc1Rec.Body.Bytes(), &tc1Detail); err != nil {
		t.Fatalf("decode tc1Detail: %v", err)
	}
	if tc1Detail.LatestExecutionStatus != "FAIL" || tc1Detail.LatestExecutionCaseID == nil || *tc1Detail.LatestExecutionCaseID != latestTCEID {
		t.Fatalf("expected computed FAIL & caseID=%s, got status=%q caseID=%v", latestTCEID, tc1Detail.LatestExecutionStatus, tc1Detail.LatestExecutionCaseID)
	}

	// 2. GET /projects/{projectId}/test-cases computes summary counters and filtering dynamically.
	listFail := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/test-cases?latest_execution_status=FAIL", "", cookie, origin)
	if listFail.Code != http.StatusOK {
		t.Fatalf("list fail filter status = %d", listFail.Code)
	}
	var failRes handlers.PaginatedTestCasesDTO
	if err := json.Unmarshal(listFail.Body.Bytes(), &failRes); err != nil {
		t.Fatalf("decode failRes: %v", err)
	}
	if len(failRes.Items) != 1 || failRes.Items[0].ID != tc1 || failRes.Summary.ExecutionSummary["FAIL"] != 1 {
		t.Fatalf("unexpected dynamic FAIL filter/summary: items=%d summary=%+v", len(failRes.Items), failRes.Summary.ExecutionSummary)
	}

	listAll := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/test-cases", "", cookie, origin)
	var allRes handlers.PaginatedTestCasesDTO
	if err := json.Unmarshal(listAll.Body.Bytes(), &allRes); err != nil {
		t.Fatalf("decode allRes: %v", err)
	}
	if allRes.Summary.ExecutionSummary["FAIL"] != 1 || allRes.Summary.ExecutionSummary["NOT EXECUTED"] != 1 {
		t.Fatalf("expected FAIL=1 and NOT EXECUTED=1 in summary, got %+v", allRes.Summary.ExecutionSummary)
	}

	// 3. GET /features/{featureId} computes FeatureTestCaseSummary.LatestExecutionStatus dynamically.
	featRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/features/"+feat.ID, "", cookie, origin)
	if featRec.Code != http.StatusOK {
		t.Fatalf("get feature detail status = %d", featRec.Code)
	}
	var featDetail handlers.FeatureDetailDTO
	if err := json.Unmarshal(featRec.Body.Bytes(), &featDetail); err != nil {
		t.Fatalf("decode featDetail: %v", err)
	}
	statusByID := map[string]string{}
	for _, item := range featDetail.TestCases {
		statusByID[item.ID] = item.LatestExecutionStatus
	}
	if statusByID[tc1] != "FAIL" || statusByID[tc2] != "NOT EXECUTED" {
		t.Fatalf("expected feature test cases FAIL & NOT EXECUTED, got %+v", statusByID)
	}
}
