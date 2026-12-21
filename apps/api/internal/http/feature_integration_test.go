package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/feature"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

type seededExplorationProvenance struct {
	TargetID      string
	ExplorationID string
	ObservationID string
}

func seedExplorationProvenanceForProject(
	t *testing.T,
	h *authTestHarness,
	ownerID, projectID, targetURL, planHashChar string,
) seededExplorationProvenance {
	t.Helper()
	ctx := context.Background()

	var targetID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, target_type, name, web_url, authorization_status)
		VALUES ($1::uuid, 'web_url', $2, $3, 'declared_authorized')
		RETURNING id::text`,
		projectID, "Target "+planHashChar, targetURL,
	).Scan(&targetID); err != nil {
		t.Fatalf("seed project_target: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO target_scopes (target_id, allowed_hosts, allowed_methods, updated_by)
		VALUES ($1::uuid, '["example.test"]'::jsonb, '["GET","POST"]'::jsonb, $2::uuid)`,
		targetID, ownerID,
	); err != nil {
		t.Fatalf("seed target_scope: %v", err)
	}

	planHash := strings.Repeat(planHashChar, 64)
	var planID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		VALUES ($1::uuid, $2::uuid, 'Explore Plan', 'exploration', 'exploration', '["playwright"]'::jsonb, '{}'::jsonb, $3, 'ready', $4::uuid)
		RETURNING id::text`,
		projectID, targetID, planHash, ownerID,
	).Scan(&planID); err != nil {
		t.Fatalf("seed test_plan: %v", err)
	}

	var approvalID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at, executions_used
		) VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
		RETURNING id::text`,
		projectID, planID, planHash, ownerID,
	).Scan(&approvalID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}

	var jobID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'exploration', 'playwright', $5::uuid)
		RETURNING id::text`,
		projectID, planID, approvalID, planHash, ownerID,
	).Scan(&jobID); err != nil {
		t.Fatalf("seed execution_job: %v", err)
	}

	var expID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO explorations (project_id, target_id, execution_job_id, status, created_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'COMPLETED', $4::uuid)
		RETURNING id::text`,
		projectID, targetID, jobID, ownerID,
	).Scan(&expID); err != nil {
		t.Fatalf("seed exploration: %v", err)
	}

	var obsID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO exploration_observations (project_id, exploration_id, observation_type, observed_url, page_title)
		VALUES ($1::uuid, $2::uuid, 'form', $3, 'Login Page')
		RETURNING id::text`,
		projectID, expID, targetURL+"/login",
	).Scan(&obsID); err != nil {
		t.Fatalf("seed exploration_observation: %v", err)
	}

	return seededExplorationProvenance{
		TargetID:      targetID,
		ExplorationID: expID,
		ObservationID: obsID,
	}
}

func TestFeatureCRUDLifecycleProvenanceAndAuditIntegration(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, h, "feature-owner@sentriq.local", "Feature QA", true, "")
	proj := createTestProject(t, h, cookie, "Features Core Project")
	prov := seedExplorationProvenanceForProject(t, h, owner.ID, proj.ID, "https://app.example.test", "a")

	// 1. Create manual feature (with whitespace trimming) and observed feature (with provenance).
	createManual := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/features",
		`{"name":"  100%_Auth & Session  ","description":"Login, refresh, logout flows"}`,
		cookie, origin)
	if createManual.Code != http.StatusCreated {
		t.Fatalf("create manual feature status = %d, want 201; body=%s", createManual.Code, createManual.Body.String())
	}
	var manualFeat handlers.FeatureDTO
	if err := json.Unmarshal(createManual.Body.Bytes(), &manualFeat); err != nil {
		t.Fatalf("decode manual feature: %v", err)
	}
	if !project.IsValidUUID(manualFeat.ID) || manualFeat.ProjectID != proj.ID {
		t.Fatalf("unexpected feature identifiers: id=%q project_id=%q", manualFeat.ID, manualFeat.ProjectID)
	}
	if manualFeat.Name != "100%_Auth & Session" || manualFeat.TestCasesCount != 0 {
		t.Fatalf("unexpected manual feature fields: %+v", manualFeat)
	}

	createObservedPayload := fmt.Sprintf(`{
		"name": "Checkout Cart",
		"description": "Cart & checkout summary",
		"exploration_id": %q,
		"source_observation_id": %q
	}`, prov.ExplorationID, prov.ObservationID)
	createObserved := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+proj.ID+"/features",
		createObservedPayload, cookie, origin)
	if createObserved.Code != http.StatusCreated {
		t.Fatalf("create observed feature status = %d, want 201; body=%s", createObserved.Code, createObserved.Body.String())
	}
	var obsFeat handlers.FeatureDTO
	if err := json.Unmarshal(createObserved.Body.Bytes(), &obsFeat); err != nil {
		t.Fatalf("decode observed feature: %v", err)
	}
	if obsFeat.ExplorationID == nil || *obsFeat.ExplorationID != prov.ExplorationID ||
		obsFeat.SourceObservationID == nil || *obsFeat.SourceObservationID != prov.ObservationID {
		t.Fatalf("expected provenance IDs persisted, got %+v", obsFeat)
	}

	// 2. List with pagination, literal wildcard search escaping (`100%_`), and exploration_id filter.
	listAll := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+proj.ID+"/features?page=1&limit=1", "", cookie, "")
	if listAll.Code != http.StatusOK {
		t.Fatalf("GET /features paginated status = %d; body=%s", listAll.Code, listAll.Body.String())
	}
	var page1 handlers.PaginatedFeaturesDTO
	if err := json.Unmarshal(listAll.Body.Bytes(), &page1); err != nil {
		t.Fatalf("decode list page 1: %v", err)
	}
	if len(page1.Items) != 1 || page1.Pagination.TotalItems != 2 || page1.Pagination.TotalPages != 2 {
		t.Fatalf("unexpected pagination result: %+v", page1)
	}

	searchWildcard := doAuthRequest(t, h, http.MethodGet,
		"/api/v1/projects/"+proj.ID+"/features?search=100%25_", "", cookie, "")
	if searchWildcard.Code != http.StatusOK {
		t.Fatalf("GET /features?search=100%%_ status = %d; body=%s", searchWildcard.Code, searchWildcard.Body.String())
	}
	var wildcardRes handlers.PaginatedFeaturesDTO
	if err := json.Unmarshal(searchWildcard.Body.Bytes(), &wildcardRes); err != nil {
		t.Fatalf("decode wildcard search: %v", err)
	}
	if len(wildcardRes.Items) != 1 || wildcardRes.Items[0].ID != manualFeat.ID {
		t.Fatalf("expected literal wildcard search to match only manualFeat, got %+v", wildcardRes.Items)
	}

	filterExp := doAuthRequest(t, h, http.MethodGet,
		"/api/v1/projects/"+proj.ID+"/features?exploration_id="+prov.ExplorationID, "", cookie, "")
	if filterExp.Code != http.StatusOK {
		t.Fatalf("GET /features?exploration_id status = %d; body=%s", filterExp.Code, filterExp.Body.String())
	}
	var expRes handlers.PaginatedFeaturesDTO
	if err := json.Unmarshal(filterExp.Body.Bytes(), &expRes); err != nil {
		t.Fatalf("decode exp filter: %v", err)
	}
	if len(expRes.Items) != 1 || expRes.Items[0].ID != obsFeat.ID {
		t.Fatalf("expected exploration filter to match only obsFeat, got %+v", expRes.Items)
	}

	// 3. Link a test case to obsFeat and verify Feature Detail returns relational test_cases summary.
	var linkedCaseID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO test_cases (
			project_id, target_id, feature_id, observation_id,
			test_case_code, classification, title, source_type, review_status,
			priority, expected_result, order_index, created_by
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4::uuid,
			'TC-CHK-001', 'Positive', '[Positive] Valid checkout', 'observed', 'approved',
			'Critical', 'Order confirmation displayed', 1, $5::uuid
		)
		RETURNING id::text`,
		proj.ID, prov.TargetID, obsFeat.ID, prov.ObservationID, owner.ID,
	).Scan(&linkedCaseID); err != nil {
		t.Fatalf("seed linked test_case: %v", err)
	}

	detailRec := doAuthRequest(t, h, http.MethodGet, "/api/v1/features/"+obsFeat.ID, "", cookie, "")
	if detailRec.Code != http.StatusOK {
		t.Fatalf("GET /features/{id} status = %d; body=%s", detailRec.Code, detailRec.Body.String())
	}
	var detail handlers.FeatureDetailDTO
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode feature detail: %v", err)
	}
	if detail.TestCasesCount != 1 || len(detail.TestCases) != 1 {
		t.Fatalf("expected 1 linked test case in detail, got count=%d len=%d", detail.TestCasesCount, len(detail.TestCases))
	}
	if detail.TestCases[0].ID != linkedCaseID || detail.TestCases[0].TestCaseCode != "TC-CHK-001" {
		t.Fatalf("unexpected linked test case summary: %+v", detail.TestCases[0])
	}

	// 4. Update feature name & description, and verify DB persistence & test_cases link intact.
	patchRec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/features/"+obsFeat.ID,
		`{"name":"Checkout & Payments","description":"Updated checkout and payment flow"}`,
		cookie, origin)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /features/{id} status = %d; body=%s", patchRec.Code, patchRec.Body.String())
	}
	var updated handlers.FeatureDTO
	if err := json.Unmarshal(patchRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated feature: %v", err)
	}
	if updated.Name != "Checkout & Payments" || updated.TestCasesCount != 1 {
		t.Fatalf("unexpected updated feature: %+v", updated)
	}

	// 5. Hard DELETE of feature WITH linked test cases MUST be blocked (409) to preserve grouping history!
	blockedDelete := doAuthRequest(t, h, http.MethodDelete, "/api/v1/features/"+obsFeat.ID, "", cookie, origin)
	if blockedDelete.Code != http.StatusConflict {
		t.Fatalf("DELETE feature with linked test case status = %d, want 409; body=%s", blockedDelete.Code, blockedDelete.Body.String())
	}
	var retainedFeatureID string
	if err := h.db.QueryRowContext(ctx, `SELECT feature_id::text FROM test_cases WHERE id = $1::uuid`, linkedCaseID).Scan(&retainedFeatureID); err != nil {
		t.Fatalf("check linked test_case feature_id retained: %v", err)
	}
	if retainedFeatureID != obsFeat.ID {
		t.Fatalf("expected test_case.feature_id retained as %s, got %s", obsFeat.ID, retainedFeatureID)
	}

	// 6. Hard DELETE of empty feature (0 linked test cases) MUST succeed (204) and record audit log.
	deleteEmpty := doAuthRequest(t, h, http.MethodDelete, "/api/v1/features/"+manualFeat.ID, "", cookie, origin)
	if deleteEmpty.Code != http.StatusNoContent {
		t.Fatalf("DELETE empty feature status = %d, want 204; body=%s", deleteEmpty.Code, deleteEmpty.Body.String())
	}
	afterDelete := doAuthRequest(t, h, http.MethodGet, "/api/v1/features/"+manualFeat.ID, "", cookie, "")
	if afterDelete.Code != http.StatusNotFound {
		t.Fatalf("GET deleted feature status = %d, want 404", afterDelete.Code)
	}

	// 7. Verify immutable audit_logs recorded feature.created, feature.updated, feature.deleted & valid hash chain.
	for _, evType := range []string{"feature.created", "feature.updated", "feature.deleted"} {
		var count int
		if err := h.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND actor_id = $2::uuid AND event_type = $3`,
			proj.ID, owner.ID, evType,
		).Scan(&count); err != nil {
			t.Fatalf("query audit_logs %s: %v", evType, err)
		}
		if count == 0 {
			t.Fatalf("expected audit_logs event %q for project %s", evType, proj.ID)
		}
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("auditlog hash chain integrity broken: %v", err)
	}
}

func TestFeatureOwnershipCrossProjectIsolationAndGuards(t *testing.T) {
	h := setupAuthHarness(t, false)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, h, "feat-a@sentriq.local", "Owner A", true, "")
	_, cookieB := seedAndLoginQAUser(t, h, "feat-b@sentriq.local", "Owner B", false, userA.ID)

	projA1 := createTestProject(t, h, cookieA, "Project A1")
	projA2 := createTestProject(t, h, cookieA, "Project A2")
	provA1 := seedExplorationProvenanceForProject(t, h, userA.ID, projA1.ID, "https://a1.example.test", "b")

	// Create feature in A1.
	recA1 := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/features",
		`{"name":"User Profile","description":"Profile edit"}`, cookieA, origin)
	if recA1.Code != http.StatusCreated {
		t.Fatalf("create feature A1 status = %d; body=%s", recA1.Code, recA1.Body.String())
	}
	var featA1 handlers.FeatureDTO
	if err := json.Unmarshal(recA1.Body.Bytes(), &featA1); err != nil {
		t.Fatalf("decode featA1: %v", err)
	}

	// Project isolation: listing A2 must NOT show featA1.
	listA2 := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA2.ID+"/features", "", cookieA, "")
	if listA2.Code != http.StatusOK {
		t.Fatalf("list A2 status = %d; body=%s", listA2.Code, listA2.Body.String())
	}
	var pageA2 handlers.PaginatedFeaturesDTO
	if err := json.Unmarshal(listA2.Body.Bytes(), &pageA2); err != nil {
		t.Fatalf("decode A2 list: %v", err)
	}
	if len(pageA2.Items) != 0 {
		t.Fatalf("cross-project feature leak into A2: %+v", pageA2.Items)
	}

	// Cross-project provenance MUST be rejected (422): using projA1's exploration/observation in projA2.
	crossExpPayload := fmt.Sprintf(`{"name":"Stolen Exp","exploration_id":%q}`, provA1.ExplorationID)
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA2.ID+"/features", crossExpPayload, cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-project exploration_id status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}
	crossObsPayload := fmt.Sprintf(`{"name":"Stolen Obs","source_observation_id":%q}`, provA1.ObservationID)
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA2.ID+"/features", crossObsPayload, cookieA, origin); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-project source_observation_id status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}

	// Cross-user isolation: User B gets 403 FORBIDDEN on all project & feature endpoints.
	crossUserCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/projects/" + projA1.ID + "/features", ""},
		{http.MethodPost, "/api/v1/projects/" + projA1.ID + "/features", `{"name":"Injected"}`},
		{http.MethodGet, "/api/v1/features/" + featA1.ID, ""},
		{http.MethodPatch, "/api/v1/features/" + featA1.ID, `{"name":"Hijacked"}`},
		{http.MethodDelete, "/api/v1/features/" + featA1.ID, ""},
	}
	for _, tc := range crossUserCases {
		rec := doAuthRequest(t, h, tc.method, tc.path, tc.body, cookieB, origin)
		if rec.Code != http.StatusForbidden {
			t.Errorf("cross-user %s %s status = %d, want 403; body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Duplicate feature name within same project -> 409 CONFLICT, whereas same name in another project -> 201 OK.
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/features",
		`{"name":"User Profile"}`, cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name in same project status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA2.ID+"/features",
		`{"name":"User Profile"}`, cookieA, origin); rec.Code != http.StatusCreated {
		t.Fatalf("same feature name in distinct project status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}

	// Archived parent project blocks Create/Update/Delete (409), while GET stays permitted (200).
	archiveRec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/archive", "", cookieA, origin)
	if archiveRec.Code != http.StatusOK {
		t.Fatalf("archive projA1 status = %d; body=%s", archiveRec.Code, archiveRec.Body.String())
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA1.ID+"/features",
		`{"name":"After Archive"}`, cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("create feature on archived project status = %d, want 409", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/features/"+featA1.ID,
		`{"name":"Rename After Archive"}`, cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("update feature on archived project status = %d, want 409", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodDelete, "/api/v1/features/"+featA1.ID,
		"", cookieA, origin); rec.Code != http.StatusConflict {
		t.Fatalf("delete feature on archived project status = %d, want 409", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/features/"+featA1.ID, "", cookieA, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET feature on archived project status = %d, want 200", rec.Code)
	}

	// Invalid input, unknown fields, invalid UUID, not found, unauthenticated, CSRF missing Origin.
	unknownUUID := "99999999-9999-4999-8999-999999999999"
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/features/not-a-uuid", "", cookieA, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid featureId status = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/features/"+unknownUUID, "", cookieA, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown featureId status = %d, want 404", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPatch, "/api/v1/features/"+featA1.ID,
		`{"name":"Valid","project_id":"`+projA2.ID+`"}`, cookieA, origin); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown project_id field in PATCH status = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodGet, "/api/v1/projects/"+projA2.ID+"/features?exploration_id=bad", "", cookieA, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid exploration_id query status = %d, want 400", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA2.ID+"/features", `{"name":"NoAuth"}`, nil, origin); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST feature status = %d, want 401", rec.Code)
	}
	if rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/projects/"+projA2.ID+"/features", `{"name":"NoOrigin"}`, cookieA, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF Origin POST feature status = %d, want 403", rec.Code)
	}

	// Verify transaction rollback atomicity if audit recording fails during feature creation.
	failingSvc, err := feature.NewService(h.db, h.featureRepo, failingAuditRecorder{err: errors.New("audit down")})
	if err != nil {
		t.Fatalf("feature.NewService with failingAuditRecorder: %v", err)
	}
	if _, err := failingSvc.Create(ctx, feature.ActorContext{UserID: userA.ID}, projA2.ID, feature.CreateInput{
		Name: "Should Rollback",
	}); err == nil {
		t.Fatal("expected rollback error when audit recorder fails")
	}
	var rollbackCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM features WHERE project_id = $1::uuid AND name = 'Should Rollback'`, projA2.ID,
	).Scan(&rollbackCount); err != nil {
		t.Fatalf("check feature rollback: %v", err)
	}
	if rollbackCount != 0 {
		t.Fatalf("expected 0 features after rolled-back tx, got %d", rollbackCount)
	}
}
