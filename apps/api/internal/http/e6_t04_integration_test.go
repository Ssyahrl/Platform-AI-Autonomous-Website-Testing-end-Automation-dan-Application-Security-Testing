package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"

	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
)

type e6T04Harness struct {
	*ingestHTTPHarness
	defectRepo *defect.Repository
	defectSvc  *defect.Service
	secRepo    *securityfinding.Repository
	secSvc     *securityfinding.Service
	saRepo     *sourceaudit.Repository
	saSvc      *sourceaudit.Service
}

func setupE6T04Harness(t *testing.T) *e6T04Harness {
	t.Helper()
	ih := setupIngestHTTPTest(t, 1<<20)

	defRepo, err := defect.NewRepository(ih.db)
	if err != nil {
		t.Fatalf("defect.NewRepository: %v", err)
	}
	defSvc, err := defect.NewService(ih.db, defRepo, ih.auditSvc)
	if err != nil {
		t.Fatalf("defect.NewService: %v", err)
	}
	secRepo, err := securityfinding.NewRepository(ih.db)
	if err != nil {
		t.Fatalf("securityfinding.NewRepository: %v", err)
	}
	secSvc, err := securityfinding.NewService(ih.db, secRepo, ih.auditSvc)
	if err != nil {
		t.Fatalf("securityfinding.NewService: %v", err)
	}
	saRepo, err := sourceaudit.NewRepository(ih.db)
	if err != nil {
		t.Fatalf("sourceaudit.NewRepository: %v", err)
	}
	saSvc, err := sourceaudit.NewService(ih.db, saRepo, ih.auditSvc)
	if err != nil {
		t.Fatalf("sourceaudit.NewService: %v", err)
	}

	evHandler := handlers.NewEvidenceHandler(ih.evSvc, ih.logger)
	workerHandler := handlers.NewWorkerIngestHandler(ih.execSvc, ih.logger, execution.DefaultMaxResultPayloadBytes, 1<<20)

	ih.router = httpapi.NewRouterWithDeps(ih.cfg, ih.logger, httpapi.Dependencies{
		DB:                     ih.db,
		AuthSvc:                ih.authSvc,
		AuthHandler:            ih.authHandler,
		AuditHandler:           ih.auditHandler,
		ProjectHandler:         ih.projHandler,
		TargetHandler:          ih.targetHandler,
		ScopeHandler:           ih.scopeHandler,
		TargetAccountHandler:   ih.targetAccountHandler,
		AIModelHandler:         ih.aiModelHandler,
		FeatureHandler:         ih.featureHandler,
		ExplorationHandler:     ih.explorationHandler,
		PlanHandler:            ih.planHandler,
		TestCaseHandler:        ih.testCaseHandler,
		ApprovalHandler:        ih.approvalHandler,
		ExecutionHandler:       ih.execH,
		EvidenceHandler:        evHandler,
		DefectHandler:          handlers.NewDefectHandler(defSvc, ih.logger),
		SecurityFindingHandler: handlers.NewSecurityFindingHandler(secSvc, ih.logger),
		SourceAuditHandler:     handlers.NewSourceAuditHandler(saSvc, ih.logger),
		WorkerTokenVerifier:    ih.workerIssuer.Verifier(),
		WorkerIngestHandler:    workerHandler,
	})

	return &e6T04Harness{
		ingestHTTPHarness: ih,
		defectRepo:        defRepo,
		defectSvc:         defSvc,
		secRepo:           secRepo,
		secSvc:            secSvc,
		saRepo:            saRepo,
		saSvc:             saSvc,
	}
}

func TestE6T04AutomatedDefectCreationIdempotencyAndSuppressionIntegration(t *testing.T) {
	eh := setupE6T04Harness(t)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	owner, cookie := seedAndLoginQAUser(t, eh.authTestHarness, "e6t04-auto@sentriq.local", "E6T04 Auto QA", true, "")
	proj := createTestProject(t, eh.authTestHarness, cookie, "E6-T04 Auto Defect Project")
	tgt := createWebTargetForPlanTest(t, eh.authTestHarness, cookie, proj.ID, "E6-T04 Target", "https://app.example.test")

	// Seed 2 approved test cases: TC-FAIL (Critical) and TC-PASS (Medium).
	ownerID := owner.ID

	var tcFailID, tcPassID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_cases (project_id, target_id, test_case_code, classification, title, source_type, review_status, priority, expected_result, steps, is_enabled, created_by)
VALUES ($1::uuid, $2::uuid, 'TC-FAIL-01', 'Negative', 'Reject locked login attempt', 'manual', 'approved', 'Critical', 'Displays locked account message', '[{"action":"click","target":"#submit"}]'::jsonb, TRUE, $3::uuid)
RETURNING id::text`, proj.ID, tgt.ID, ownerID).Scan(&tcFailID); err != nil {
		t.Fatalf("seed TC-FAIL: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_cases (project_id, target_id, test_case_code, classification, title, source_type, review_status, priority, expected_result, steps, is_enabled, created_by)
VALUES ($1::uuid, $2::uuid, 'TC-PASS-01', 'Positive', 'Render login page', 'manual', 'approved', 'Medium', 'Renders login heading', '[{"action":"goto","target":"/login"}]'::jsonb, TRUE, $3::uuid)
RETURNING id::text`, proj.ID, tgt.ID, ownerID).Scan(&tcPassID); err != nil {
		t.Fatalf("seed TC-PASS: %v", err)
	}

	// Create Ready plan via API, request approval, approve, execute.
	planRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans",
		fmt.Sprintf(`{"target_id":%q,"title":"Functional Failure Plan","scan_mode":"functional","parameters":{"timeout_seconds":600},"test_case_ids":[%q,%q],"status":"ready"}`, tgt.ID, tcFailID, tcPassID),
		cookie, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create plan status=%d body=%s", planRec.Code, planRec.Body.String())
	}
	var plDTO handlers.TestPlanDetailDTO
	_ = json.Unmarshal(planRec.Body.Bytes(), &plDTO)

	appReqRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/test-plans/"+plDTO.ID+"/approvals", `{}`, cookie, origin)
	if appReqRec.Code != http.StatusCreated {
		t.Fatalf("request approval status=%d body=%s", appReqRec.Code, appReqRec.Body.String())
	}
	var appDTO handlers.ApprovalDTO
	_ = json.Unmarshal(appReqRec.Body.Bytes(), &appDTO)

	approveRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/approve",
		fmt.Sprintf(`{"expected_plan_hash":%q,"decision_note":"Approved for E6-T04 automated defect check"}`, plDTO.PlanHash), cookie, origin)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", approveRec.Code, approveRec.Body.String())
	}

	execRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/execute",
		`{}`, cookie, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status=%d body=%s", execRec.Code, execRec.Body.String())
	}
	var execQueued handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &execQueued)

	// Claim and transition to Running, stage screenshot PNG, ingest FAIL + PASS.
	if _, ok, err := eh.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-e6t04-1"}); err != nil || !ok {
		t.Fatalf("claim job: ok=%v err=%v", ok, err)
	}
	ctr := "ctr-e6t04-1"
	if _, err := eh.execSvc.Transition(ctx, execQueued.ExecutionID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr}); err != nil {
		t.Fatalf("transition Running: %v", err)
	}
	tok, err := eh.execSvc.IssueWorkerTokenForActiveJob(ctx, execQueued.ExecutionID, "pw-e6t04-1")
	if err != nil {
		t.Fatalf("issue worker token: %v", err)
	}

	pngBytes := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00\x00\x04\x00\x01\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82")
	stageRec := doWorkerMultipartUpload(t, eh.router, execQueued.ExecutionID, tok.Token, "screenshot", "fail-step1.png", "image/png", sha256HexBytes(pngBytes), "fail-step1.png", pngBytes)
	if stageRec.Code != http.StatusCreated {
		t.Fatalf("stage png status=%d body=%s", stageRec.Code, stageRec.Body.String())
	}

	resultPayload := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Failed",
		"duration_ms": 1400,
		"metrics": {"total": 2, "passed": 1, "failed": 1},
		"artifacts": [{"evidence_type":"screenshot","relative_path":"fail-step1.png","mime_type":"image/png"}],
		"items": [
			{
				"test_case_id": %q,
				"scenario_code": "TC-FAIL-01",
				"status": "FAIL",
				"actual_result": "Displayed HTTP 500 error banner",
				"expected_result": "Displays locked account message",
				"assertion_summary": {"passed": 0, "failed": 1},
				"browser_version": "chromium-130",
				"os_environment": "linux",
				"duration_ms": 900,
				"steps": [
					{
						"step_index": 1,
						"action": "assert_text",
						"target_locator": "#flash",
						"status": "FAIL",
						"actual_output": "HTTP 500 error",
						"error_message": "expected locked message",
						"screenshot_relative_path": "fail-step1.png",
						"duration_ms": 400
					}
				]
			},
			{
				"test_case_id": %q,
				"scenario_code": "TC-PASS-01",
				"status": "PASS",
				"actual_result": "Heading present",
				"expected_result": "Renders login heading",
				"assertion_summary": {"passed": 1, "failed": 0},
				"duration_ms": 500,
				"steps": []
			}
		]
	}`, execQueued.ExecutionID, tcFailID, tcPassID)

	ingestRec := doWorkerJSONRequest(t, eh.router, "/api/v1/internal/executions/"+execQueued.ExecutionID+"/result", resultPayload, tok.Token)
	if ingestRec.Code != http.StatusOK {
		t.Fatalf("ingest result status=%d body=%s", ingestRec.Code, ingestRec.Body.String())
	}

	// Verify idempotent replay does NOT duplicate automated defect.
	replayRec := doWorkerJSONRequest(t, eh.router, "/api/v1/internal/executions/"+execQueued.ExecutionID+"/result", resultPayload, tok.Token)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("replay ingest status=%d body=%s", replayRec.Code, replayRec.Body.String())
	}

	listRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/projects/"+proj.ID+"/defects", "", cookie, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET defects status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	var listDTO handlers.PaginatedDefectsDTO
	_ = json.Unmarshal(listRec.Body.Bytes(), &listDTO)
	if len(listDTO.Items) != 1 || listDTO.Pagination.TotalItems != 1 {
		t.Fatalf("expected exactly 1 automated defect (idempotent), got len=%d total=%d", len(listDTO.Items), listDTO.Pagination.TotalItems)
	}
	def := listDTO.Items[0]
	if def.SourceType != defect.SourceAutomated || def.Priority != defect.PriorityBlocker || def.DefectType != defect.DefectTypeAssertion {
		t.Fatalf("unexpected auto defect fields: %+v", def)
	}
	if def.TestCaseID == nil || *def.TestCaseID != tcFailID || def.TestCaseExecutionID == nil || def.ExecutionResultID == nil {
		t.Fatalf("missing test case/execution links on defect: %+v", def)
	}

	// Verify defect detail includes linked evidence screenshot and zero storage_path leakage.
	detRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/defects/"+def.ID, "", cookie, "")
	if detRec.Code != http.StatusOK {
		t.Fatalf("GET /defects/{id} status=%d body=%s", detRec.Code, detRec.Body.String())
	}
	if strings.Contains(detRec.Body.String(), "storage_path") {
		t.Fatalf("defect detail leaked storage_path: %s", detRec.Body.String())
	}
	var detDTO handlers.DefectDetailDTO
	_ = json.Unmarshal(detRec.Body.Bytes(), &detDTO)
	if len(detDTO.Evidence) != 1 || detDTO.Evidence[0].EvidenceType != evidence.TypeScreenshot {
		t.Fatalf("expected 1 linked screenshot evidence on auto defect, got %+v", detDTO.Evidence)
	}

	// Negative test: ERROR functional execution (worker_crash) & exploration BLOCKED must NEVER auto-create defects!
	errExecID := seedReadyJobAndClaimForE6T04(t, eh, ownerID, proj.ID, tgt.ID, tcFailID, plan.ModuleAutomation, plan.ScanModeFunctional, "pw-e6t04-err", "a")
	errTok, _ := eh.execSvc.IssueWorkerTokenForActiveJob(ctx, errExecID, "pw-e6t04-err")
	errPayload := fmt.Sprintf(`{
		"schema_version":"1.0","execution_id":%q,"outcome":"Error","failure_classification":"worker_crash","error_detail":"browser crashed",
		"duration_ms":200,"metrics":{},"artifacts":[],
		"items":[{"test_case_id":%q,"scenario_code":"TC-FAIL-01","status":"ERROR","actual_result":"crashed","expected_result":"Displays locked account message","assertion_summary":{},"steps":[]}]
	}`, errExecID, tcFailID)
	errIngestRec := doWorkerJSONRequest(t, eh.router, "/api/v1/internal/executions/"+errExecID+"/result", errPayload, errTok.Token)
	if errIngestRec.Code != http.StatusOK {
		t.Fatalf("ingest Error payload status=%d body=%s", errIngestRec.Code, errIngestRec.Body.String())
	}

	expExecID := seedReadyJobAndClaimForE6T04(t, eh, ownerID, proj.ID, tgt.ID, "", plan.ModuleExploration, plan.ScanModeExploration, "pw-e6t04-exp", "b")
	expTok, _ := eh.execSvc.IssueWorkerTokenForActiveJob(ctx, expExecID, "pw-e6t04-exp")
	expPayload := fmt.Sprintf(`{
		"schema_version":"1.0","execution_id":%q,"outcome":"Failed","duration_ms":300,"metrics":{"pages_visited":1},"artifacts":[],
		"items":[{"status":"BLOCKED","pages_visited":1,"forms_detected":0,"summary":"blocked by captcha","blocked_reason":"CAPTCHA detected","observations":[]}]
	}`, expExecID)
	expIngestRec := doWorkerJSONRequest(t, eh.router, "/api/v1/internal/executions/"+expExecID+"/result", expPayload, expTok.Token)
	if expIngestRec.Code != http.StatusOK {
		t.Fatalf("ingest exploration BLOCKED payload status=%d body=%s", expIngestRec.Code, expIngestRec.Body.String())
	}

	var defectCountAfter int
	_ = eh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM defects WHERE project_id = $1::uuid`, proj.ID).Scan(&defectCountAfter)
	if defectCountAfter != 1 {
		t.Fatalf("expected defects count to remain 1 after ERROR & exploration runs, got %d", defectCountAfter)
	}

	// Regression: Playwright functional worker emits failure_classification="assertion_failure" on Failed outcome;
	// verify auto-defect is created, linked to screenshot evidence, and triaged cleanly via PATCH /defects/{id}.
	assertFailExecID := seedReadyJobAndClaimForE6T04(t, eh, ownerID, proj.ID, tgt.ID, tcFailID, plan.ModuleAutomation, plan.ScanModeFunctional, "pw-e6t04-assertfail", "c")
	assertFailTok, _ := eh.execSvc.IssueWorkerTokenForActiveJob(ctx, assertFailExecID, "pw-e6t04-assertfail")
	assertStageRec := doWorkerMultipartUpload(t, eh.router, assertFailExecID, assertFailTok.Token, "screenshot", "assert-fail-step1.png", "image/png", sha256HexBytes(pngBytes), "assert-fail-step1.png", pngBytes)
	if assertStageRec.Code != http.StatusCreated {
		t.Fatalf("stage assertFail png status=%d body=%s", assertStageRec.Code, assertStageRec.Body.String())
	}
	assertFailPayload := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Failed",
		"failure_classification": "assertion_failure",
		"duration_ms": 950,
		"metrics": {"passed": 0, "failed": 1},
		"artifacts": [{"evidence_type":"screenshot","relative_path":"assert-fail-step1.png","mime_type":"image/png"}],
		"items": [
			{
				"test_case_id": %q,
				"scenario_code": "TC-FAIL-01",
				"status": "FAIL",
				"actual_result": "Selector [data-testid=\"missing-fixture\"] not found within 8000ms",
				"expected_result": "Displays locked account message",
				"assertion_summary": {"passed": 0, "failed": 1},
				"browser_version": "chromium-159",
				"os_environment": "linux-x64",
				"duration_ms": 950,
				"steps": [
					{
						"step_index": 1,
						"action": "assert_visible",
						"target_locator": "[data-testid=\"missing-fixture\"]",
						"status": "FAIL",
						"actual_output": "Selector not found",
						"error_message": "Selector not found within 8000ms",
						"screenshot_relative_path": "assert-fail-step1.png",
						"duration_ms": 950
					}
				]
			}
		]
	}`, assertFailExecID, tcFailID)
	afIngestRec := doWorkerJSONRequest(t, eh.router, "/api/v1/internal/executions/"+assertFailExecID+"/result", assertFailPayload, assertFailTok.Token)
	if afIngestRec.Code != http.StatusOK {
		t.Fatalf("ingest assertion_failure payload status=%d body=%s", afIngestRec.Code, afIngestRec.Body.String())
	}

	listAfterAF := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/projects/"+proj.ID+"/defects?status=open", "", cookie, "")
	if listAfterAF.Code != http.StatusOK {
		t.Fatalf("GET defects after assertion_failure status=%d body=%s", listAfterAF.Code, listAfterAF.Body.String())
	}
	var listAFDTO handlers.PaginatedDefectsDTO
	_ = json.Unmarshal(listAfterAF.Body.Bytes(), &listAFDTO)
	if listAFDTO.Pagination.TotalItems != 2 {
		t.Fatalf("expected 2 total automated defects (including assertion_failure run), got %d", listAFDTO.Pagination.TotalItems)
	}

	var afDefectID string
	for _, item := range listAFDTO.Items {
		if item.ID != def.ID {
			afDefectID = item.ID
			break
		}
	}
	if afDefectID == "" {
		t.Fatal("expected distinct automated defect ID for assertion_failure execution")
	}
	triageRec := doAuthRequest(t, eh.authTestHarness, http.MethodPatch, "/api/v1/defects/"+afDefectID,
		`{"status":"triaged","triage_note":"Verified assertion_failure auto defect"}`, cookie, origin)
	if triageRec.Code != http.StatusOK {
		t.Fatalf("PATCH /defects/{id} triage status=%d body=%s", triageRec.Code, triageRec.Body.String())
	}
	var triagedDTO handlers.DefectDetailDTO
	_ = json.Unmarshal(triageRec.Body.Bytes(), &triagedDTO)
	if triagedDTO.Status != defect.StatusTriaged || len(triagedDTO.Evidence) != 1 {
		t.Fatalf("expected triaged defect with 1 linked screenshot, got status=%s evidence=%d", triagedDTO.Status, len(triagedDTO.Evidence))
	}
}

func TestE6T04FindingsTriageEvidenceLinkProjectCountsAndExportIntegration(t *testing.T) {
	eh := setupE6T04Harness(t)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, eh.authTestHarness, "e6t04-owner-a@sentriq.local", "Owner A", true, "")
	_, cookieB := seedAndLoginQAUser(t, eh.authTestHarness, "e6t04-owner-b@sentriq.local", "Owner B", false, userA.ID)

	projA := createTestProject(t, eh.authTestHarness, cookieA, "E6-T04 Owner A Project")
	projB := createTestProject(t, eh.authTestHarness, cookieB, "E6-T04 Owner B Project")
	tgtWeb := createWebTargetForPlanTest(t, eh.authTestHarness, cookieA, projA.ID, "Web Target A", "https://a.example.test")

	ownerAID := userA.ID

	// Seed a github_repo target, test_case, execution_result, and evidence artifact in projA.
	var repoTargetID, tcAID, tcBID, execJobID, execResID, evID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO project_targets (project_id, target_type, name, repo_url, default_branch, authorization_status)
VALUES ($1::uuid, 'github_repo', 'Repo Target A', 'https://github.com/org/app', 'main', 'declared_authorized')
RETURNING id::text`, projA.ID).Scan(&repoTargetID); err != nil {
		t.Fatalf("seed repo target: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_cases (project_id, target_id, test_case_code, classification, title, source_type, review_status, priority, expected_result, is_enabled, created_by)
VALUES ($1::uuid, $2::uuid, 'TC-EXP-01', 'Positive', '=CMD|'' /C calc''!A0 TestCase', 'manual', 'approved', 'High', 'Expected text', TRUE, $3::uuid)
RETURNING id::text`, projA.ID, tgtWeb.ID, ownerAID).Scan(&tcAID); err != nil {
		t.Fatalf("seed tcA: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_cases (project_id, target_id, test_case_code, classification, title, source_type, review_status, priority, expected_result, is_enabled, created_by)
VALUES ($1::uuid, $2::uuid, 'TC-PROJB-01', 'Positive', 'Other project case', 'manual', 'approved', 'Low', 'Expected', TRUE, (SELECT created_by FROM projects WHERE id = $1::uuid))
RETURNING id::text`, projB.ID, createWebTargetForPlanTest(t, eh.authTestHarness, cookieB, projB.ID, "Web B", "https://b.example.test").ID).Scan(&tcBID); err != nil {
		t.Fatalf("seed tcB: %v", err)
	}

	execJobID = seedExecutionJobForTarget(t, eh.authTestHarness, ownerAID, projA.ID, tgtWeb.ID, "c")
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, duration_ms)
VALUES ($1::uuid, $2::uuid, 'Failed', '{}'::jsonb, 450)
RETURNING id::text`, projA.ID, execJobID).Scan(&execResID); err != nil {
		t.Fatalf("seed exec_result: %v", err)
	}

	evDigest := sha256HexBytes([]byte(`{"report":"sample"}`))
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
VALUES ($1::uuid, $2::uuid, 'zap_report', 'zap.json', 'aa/bb/zap.json', 'application/json', 19, $3)
RETURNING id::text`, projA.ID, execResID, evDigest).Scan(&evID); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}

	// 1. Manual Defect creation + formula payload + cross-project TC rejection + triage lifecycle.
	badDefRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+projA.ID+"/defects",
		fmt.Sprintf(`{"title":"Cross project ref","defect_type":"ui","test_case_id":%q}`, tcBID), cookieA, origin)
	if badDefRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for cross-project test_case_id, got %d body=%s", badDefRec.Code, badDefRec.Body.String())
	}

	createDefRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+projA.ID+"/defects",
		fmt.Sprintf(`{"title":"=CMD|' /C calc'!A0 Submit hangs","defect_type":"ui","priority":"High","test_case_id":%q,"execution_result_id":%q,"description":"+1+1 desc"}`, tcAID, execResID),
		cookieA, origin)
	if createDefRec.Code != http.StatusCreated {
		t.Fatalf("create manual defect status=%d body=%s logs=%s", createDefRec.Code, createDefRec.Body.String(), eh.logBuf.String())
	}
	var manDef handlers.DefectDetailDTO
	_ = json.Unmarshal(createDefRec.Body.Bytes(), &manDef)

	// Create second defect and resolve it so OpenDefectsCount counts 1 open/triaged, not 2!
	createDef2Rec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+projA.ID+"/defects",
		`{"title":"Minor alignment issue","defect_type":"ui","priority":"Low"}`, cookieA, origin)
	if createDef2Rec.Code != http.StatusCreated {
		t.Fatalf("create second defect status=%d body=%s", createDef2Rec.Code, createDef2Rec.Body.String())
	}
	var def2 handlers.DefectDetailDTO
	_ = json.Unmarshal(createDef2Rec.Body.Bytes(), &def2)
	resPatchRec := doAuthRequest(t, eh.authTestHarness, http.MethodPatch, "/api/v1/defects/"+def2.ID,
		`{"status":"resolved","triage_note":"Fixed in PR #42"}`, cookieA, origin)
	if resPatchRec.Code != http.StatusOK {
		t.Fatalf("resolve defect2 status=%d body=%s", resPatchRec.Code, resPatchRec.Body.String())
	}

	// 2. Seed security findings (1 open High, 1 mitigated Medium) and source audit findings (1 confirmed, 1 needs_validation).
	var secOpenID, secMitID, saConfID string
	fpHash := hex.EncodeToString(sha256.New().Sum(nil))[:64]
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO security_findings (project_id, execution_result_id, tool_source, rule_or_template_id, title, severity, confidence, affected_url, status, evidence_snippet, fingerprint)
VALUES ($1::uuid, $2::uuid, 'zap', '40012', 'Reflected XSS in search', 'High', 'High', 'https://a.example.test/search', 'open', '<script>alert(1)</script>', $3)
RETURNING id::text`, projA.ID, execResID, fpHash).Scan(&secOpenID); err != nil {
		t.Fatalf("seed open sec finding: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO security_findings (project_id, execution_result_id, tool_source, rule_or_template_id, title, severity, confidence, affected_url, status)
VALUES ($1::uuid, $2::uuid, 'nuclei', 'tech-detect', 'Server header disclosed', 'Low', 'Confirmed', 'https://a.example.test/', 'mitigated')
RETURNING id::text`, projA.ID, execResID).Scan(&secMitID); err != nil {
		t.Fatalf("seed mitigated sec finding: %v", err)
	}

	commitSHA := strings.Repeat("d", 40)
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO source_audit_findings (project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category, verdict, severity, title, rationale, file_path, line_start, line_end, status)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'semgrep', 'risky_pattern', 'confirmed', 'Critical', 'Raw SQL concatenation', 'User input enters fmt.Sprintf SQL', 'apps/api/repo.go', 42, 48, 'open')
RETURNING id::text`, projA.ID, execResID, repoTargetID, commitSHA).Scan(&saConfID); err != nil {
		t.Fatalf("seed source audit finding: %v", err)
	}

	// Triage security finding -> confirmed + note; source audit -> triaged + note.
	patchSecRec := doAuthRequest(t, eh.authTestHarness, http.MethodPatch, "/api/v1/security-findings/"+secOpenID,
		`{"status":"confirmed","confidence":"Confirmed","triage_note":"Verified against staging"}`, cookieA, origin)
	if patchSecRec.Code != http.StatusOK {
		t.Fatalf("PATCH security-finding status=%d body=%s", patchSecRec.Code, patchSecRec.Body.String())
	}
	patchSARec := doAuthRequest(t, eh.authTestHarness, http.MethodPatch, "/api/v1/source-audit-findings/"+saConfID,
		`{"status":"triaged","triage_note":"Assigned to backend team"}`, cookieA, origin)
	if patchSARec.Code != http.StatusOK {
		t.Fatalf("PATCH source-audit-finding status=%d body=%s", patchSARec.Code, patchSARec.Body.String())
	}

	// 3. Link evidence to security finding and check Detail GET.
	linkRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/evidence/"+evID+"/link",
		fmt.Sprintf(`{"related_finding_type":"security_finding","related_finding_id":%q}`, secOpenID), cookieA, origin)
	if linkRec.Code != http.StatusOK {
		t.Fatalf("POST /evidence/{id}/link status=%d body=%s", linkRec.Code, linkRec.Body.String())
	}
	secDetRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/security-findings/"+secOpenID, "", cookieA, "")
	if secDetRec.Code != http.StatusOK || !strings.Contains(secDetRec.Body.String(), evID) || strings.Contains(secDetRec.Body.String(), "aa/bb/zap.json") {
		t.Fatalf("GET /security-findings/{id} unexpected: status=%d body=%s", secDetRec.Code, secDetRec.Body.String())
	}
	saDetRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/source-audit-findings/"+saConfID, "", cookieA, "")
	if saDetRec.Code != http.StatusOK || !strings.Contains(saDetRec.Body.String(), "https://github.com/org/app") {
		t.Fatalf("GET /source-audit-findings/{id} missing repo ref: status=%d body=%s", saDetRec.Code, saDetRec.Body.String())
	}

	// 4. Verify live project summary aggregation (TestPlansCount=1, OpenDefectsCount=1, OpenVulnerabilitiesCount=1).
	projDetRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/projects/"+projA.ID, "", cookieA, "")
	if projDetRec.Code != http.StatusOK {
		t.Fatalf("GET /projects/{id} status=%d body=%s", projDetRec.Code, projDetRec.Body.String())
	}
	var projDetail handlers.ProjectDetailDTO
	_ = json.Unmarshal(projDetRec.Body.Bytes(), &projDetail)
	if projDetail.TargetsCount != 2 || projDetail.TestPlansCount != 1 || projDetail.OpenDefectsCount != 1 || projDetail.OpenVulnerabilitiesCount != 1 {
		t.Fatalf("unexpected live project summary counts: %+v", projDetail)
	}

	// 5. Tenant isolation checks for ownerB on projA findings & exports.
	for _, ep := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/defects", ""},
		{http.MethodPost, "/api/v1/projects/" + projA.ID + "/defects", `{"title":"Unauthorized","defect_type":"ui"}`},
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/defects/export?format=csv", ""},
		{http.MethodGet, "/api/v1/defects/" + manDef.ID, ""},
		{http.MethodPatch, "/api/v1/defects/" + manDef.ID, `{"status":"resolved"}`},
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/security-findings", ""},
		{http.MethodGet, "/api/v1/security-findings/" + secOpenID, ""},
		{http.MethodPatch, "/api/v1/security-findings/" + secOpenID, `{"status":"mitigated"}`},
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/source-audit-findings", ""},
		{http.MethodGet, "/api/v1/source-audit-findings/" + saConfID, ""},
		{http.MethodPatch, "/api/v1/source-audit-findings/" + saConfID, `{"status":"resolved"}`},
		{http.MethodPost, "/api/v1/evidence/" + evID + "/link", fmt.Sprintf(`{"related_finding_type":"defect","related_finding_id":%q}`, manDef.ID)},
		{http.MethodGet, "/api/v1/projects/" + projA.ID + "/test-cases/export?format=xlsx", ""},
	} {
		rec := doAuthRequest(t, eh.authTestHarness, ep.method, ep.path, ep.body, cookieB, origin)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 FORBIDDEN for ownerB on %s %s, got %d body=%s", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// 6. Verify all 4 CSV/XLSX export endpoints + security headers + formula neutralization.
	badFmtRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/projects/"+projA.ID+"/defects/export?format=pdf", "", cookieA, "")
	if badFmtRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported export format pdf, got %d", badFmtRec.Code)
	}

	for _, ep := range []string{
		"/api/v1/projects/" + projA.ID + "/test-cases/export",
		"/api/v1/projects/" + projA.ID + "/defects/export",
		"/api/v1/projects/" + projA.ID + "/security-findings/export",
		"/api/v1/projects/" + projA.ID + "/source-audit-findings/export",
	} {
		csvRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, ep+"?format=csv", "", cookieA, "")
		if csvRec.Code != http.StatusOK {
			t.Fatalf("GET %s?format=csv status=%d body=%s", ep, csvRec.Code, csvRec.Body.String())
		}
		if !strings.HasPrefix(csvRec.Header().Get("Content-Type"), "text/csv") || csvRec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("unexpected CSV headers on %s: %v", ep, csvRec.Header())
		}
		if strings.Contains(csvRec.Body.String(), "aa/bb/zap.json") {
			t.Fatalf("CSV export leaked storage_path on %s", ep)
		}
		rows, err := csv.NewReader(bytes.NewReader(csvRec.Body.Bytes())).ReadAll()
		if err != nil || len(rows) < 2 {
			t.Fatalf("CSV parse failed on %s: err=%v rows=%d", ep, err, len(rows))
		}
		if strings.Contains(ep, "/defects/export") {
			// Ensure formula payload on manual defect title is prefixed with '
			foundNeutralized := false
			for _, row := range rows[1:] {
				if strings.HasPrefix(row[3], "'=CMD") {
					foundNeutralized = true
				}
			}
			if !foundNeutralized {
				t.Fatalf("expected CSV neutralized formula title in defects export, rows=%v", rows)
			}
		}

		xlsxRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, ep+"?format=xlsx", "", cookieA, "")
		if xlsxRec.Code != http.StatusOK {
			t.Fatalf("GET %s?format=xlsx status=%d body=%s", ep, xlsxRec.Code, xlsxRec.Body.String())
		}
		if xlsxRec.Header().Get("Content-Type") != "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" {
			t.Fatalf("unexpected XLSX Content-Type on %s: %s", ep, xlsxRec.Header().Get("Content-Type"))
		}
		xf, err := excelize.OpenReader(bytes.NewReader(xlsxRec.Body.Bytes()))
		if err != nil {
			t.Fatalf("excelize OpenReader failed on %s: %v", ep, err)
		}
		sheets := xf.GetSheetList()
		if len(sheets) != 1 {
			t.Fatalf("expected 1 sheet on %s, got %v", ep, sheets)
		}
		xRows, err := xf.GetRows(sheets[0])
		_ = xf.Close()
		if err != nil || len(xRows) < 2 {
			t.Fatalf("XLSX rows read failed on %s: err=%v rows=%d", ep, err, len(xRows))
		}
	}

	// 7. Archiving project blocks mutations cleanly with 409 CONFLICT.
	archRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+projA.ID+"/archive", `{}`, cookieA, origin)
	if archRec.Code != http.StatusOK {
		t.Fatalf("archive project status=%d body=%s", archRec.Code, archRec.Body.String())
	}
	for _, mut := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/projects/" + projA.ID + "/defects", `{"title":"Blocked archived","defect_type":"ui"}`},
		{http.MethodPatch, "/api/v1/defects/" + manDef.ID, `{"status":"resolved"}`},
		{http.MethodPatch, "/api/v1/security-findings/" + secOpenID, `{"status":"mitigated"}`},
		{http.MethodPatch, "/api/v1/source-audit-findings/" + saConfID, `{"status":"resolved"}`},
		{http.MethodPost, "/api/v1/evidence/" + evID + "/link", fmt.Sprintf(`{"related_finding_type":"defect","related_finding_id":%q}`, manDef.ID)},
	} {
		rec := doAuthRequest(t, eh.authTestHarness, mut.method, mut.path, mut.body, cookieA, origin)
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 CONFLICT on archived project for %s %s, got %d body=%s", mut.method, mut.path, rec.Code, rec.Body.String())
		}
	}
}

func seedReadyJobAndClaimForE6T04(
	t *testing.T,
	eh *e6T04Harness,
	ownerID, projectID, targetID, testCaseID, module, scanMode, workerID, hashChar string,
) string {
	t.Helper()
	ctx := context.Background()

	var tcSnaps []planhash.TestCaseSnapshot
	var tools []string
	var params map[string]any
	switch module {
	case plan.ModuleExploration:
		tools = []string{"playwright"}
		params = map[string]any{"scan_mode": scanMode}
	case plan.ModuleAutomation:
		tools = []string{"playwright"}
		params = map[string]any{"scan_mode": scanMode}
	}

	var planID string
	tgtState, err := eh.targetRepo.GetWithOwner(ctx, targetID)
	if err != nil {
		t.Fatalf("get target for seed job: %v", err)
	}
	sc, err := eh.scopeRepo.GetByTargetID(ctx, targetID)
	if err != nil {
		t.Fatalf("get scope for seed job: %v", err)
	}
	if module == plan.ModuleAutomation && testCaseID != "" {
		var code, title, cls, srcType, revStatus, pri, expRes string
		var dataRaw, stepsRaw, assertRaw []byte
		if err := eh.db.QueryRowContext(ctx, `
SELECT test_case_code, title, classification, source_type, review_status, priority, test_data, steps, expected_result, assertions
FROM test_cases WHERE id = $1::uuid`, testCaseID).Scan(
			&code, &title, &cls, &srcType, &revStatus, &pri, &dataRaw, &stepsRaw, &expRes, &assertRaw,
		); err != nil {
			t.Fatalf("query tc snapshot: %v", err)
		}
		var td map[string]any
		var st, as []any
		_ = json.Unmarshal(dataRaw, &td)
		_ = json.Unmarshal(stepsRaw, &st)
		_ = json.Unmarshal(assertRaw, &as)
		tcSnaps = []planhash.TestCaseSnapshot{{
			ID: testCaseID, TargetID: targetID, TestCaseCode: code, Classification: cls,
			Title: title, SourceType: srcType, ReviewStatus: revStatus, Priority: pri,
			TestData: td, Steps: st, ExpectedResult: expRes, Assertions: as, IsEnabled: true, OrderIndex: 0,
		}}
	}
	toolsBytes, _ := json.Marshal(tools)
	paramsBytes, _ := json.Marshal(params)
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7::jsonb, $8, 'ready', $9::uuid)
RETURNING id::text`, projectID, targetID, "Seed Job "+hashChar, module, scanMode, string(toolsBytes), string(paramsBytes), strings.Repeat(hashChar, 64), ownerID).Scan(&planID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	snapRes, snapStruct, err := plan.BuildCanonicalSnapshot(projectID, planID, 1, module, scanMode, tools, params, tgtState.Target, sc, tcSnaps)
	if err != nil {
		t.Fatalf("BuildCanonicalSnapshot exact: %v", err)
	}
	snapBytes, _ := json.Marshal(snapStruct)
	if _, err := eh.db.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $2 WHERE id = $1::uuid`, planID, snapRes.PlanHash); err != nil {
		t.Fatalf("update plan hash: %v", err)
	}
	var appID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
VALUES ($1::uuid, $2::uuid, 1, $3, $4::jsonb, 'Approved', $5::uuid, $5::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
RETURNING id::text`, projectID, planID, snapRes.PlanHash, string(snapBytes), ownerID).Scan(&appID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	frozenBytes, _ := json.Marshal(tcSnaps)
	if len(tcSnaps) == 0 {
		frozenBytes = []byte("[]")
	}
	var jobID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, frozen_test_cases, triggered_by)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, 'playwright', 'Queued', $6::jsonb, $7::uuid)
RETURNING id::text`, projectID, planID, appID, snapRes.PlanHash, module, string(frozenBytes), ownerID).Scan(&jobID); err != nil {
		t.Fatalf("seed execution_job: %v", err)
	}
	if _, ok, err := eh.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: workerID}); err != nil || !ok {
		t.Fatalf("claim seeded job %s: ok=%v err=%v", jobID, ok, err)
	}
	ctr := "ctr-" + hashChar
	if _, err := eh.execSvc.Transition(ctx, jobID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr}); err != nil {
		t.Fatalf("transition Running %s: %v", jobID, err)
	}
	return jobID
}
