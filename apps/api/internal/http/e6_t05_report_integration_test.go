package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/report"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
)

type stubPDFRenderer struct {
	payload []byte
	err     error
}

func (s stubPDFRenderer) RenderHTMLToPDF(_ context.Context, _ []byte) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.payload, nil
}

type e6T05Harness struct {
	*ingestHTTPHarness
	defectSvc *defect.Service
	secSvc    *securityfinding.Service
	saSvc     *sourceaudit.Service
	reportSvc *report.Service
}

func setupE6T05Harness(t *testing.T, opts ...report.ServiceOption) *e6T05Harness {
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
	repRepo, err := report.NewRepository(ih.db)
	if err != nil {
		t.Fatalf("report.NewRepository: %v", err)
	}
	repSvc, err := report.NewService(ih.db, repRepo, ih.auditSvc, opts...)
	if err != nil {
		t.Fatalf("report.NewService: %v", err)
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
		ReportHandler:          handlers.NewReportHandler(repSvc, ih.logger),
		WorkerTokenVerifier:    ih.workerIssuer.Verifier(),
		WorkerIngestHandler:    workerHandler,
	})

	return &e6T05Harness{
		ingestHTTPHarness: ih,
		defectSvc:         defSvc,
		secSvc:            secSvc,
		saSvc:             saSvc,
		reportSvc:         repSvc,
	}
}

func TestE6T05ConsolidatedReportsFullFlowAndSecurityIsolation(t *testing.T) {
	eh := setupE6T05Harness(t)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	userA, cookieA := seedAndLoginQAUser(t, eh.authTestHarness, "e6t05-a@sentriq.local", "E6T05 QA A", true, "")
	_, cookieB := seedAndLoginQAUser(t, eh.authTestHarness, "e6t05-b@sentriq.local", "E6T05 QA B", false, userA.ID)

	// 1. Project without any executions -> generates honest empty consolidated report (201, zero HTTP 500).
	projEmpty := createTestProject(t, eh.authTestHarness, cookieA, "E6-T05 Empty Exec Project")
	emptyCreateRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projEmpty.ID+"/reports",
		`{"title":"Zero Exec Baseline Report"}`, cookieA, origin)
	if emptyCreateRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for project without executions, got %d body=%s", emptyCreateRec.Code, emptyCreateRec.Body.String())
	}
	var emptyReport handlers.ReportDTO
	if err := json.Unmarshal(emptyCreateRec.Body.Bytes(), &emptyReport); err != nil {
		t.Fatalf("unmarshal empty report: %v", err)
	}
	if emptyReport.SummaryStats.Executions.JobsTotal != 0 || emptyReport.SummaryStats.Executions.PassRatePercent != 0 {
		t.Fatalf("expected zero execution stats, got %+v", emptyReport.SummaryStats.Executions)
	}
	if !strings.Contains(emptyReport.ExecutiveSummary, "no executions recorded yet") {
		t.Fatalf("expected empty execution message in summary, got %q", emptyReport.ExecutiveSummary)
	}

	// 2. Project with full multi-module data: plans, test cases, executions, defects, security findings, source audit findings, evidence.
	projFull := createTestProject(t, eh.authTestHarness, cookieA, "E6-T05 Consolidated Full Project")
	webTgt := createWebTargetForPlanTest(t, eh.authTestHarness, cookieA, projFull.ID, "E6-T05 Web", "https://target.example.test")

	var repoTgtID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO project_targets (project_id, name, target_type, repo_url, default_branch, authorization_status)
VALUES ($1::uuid, 'E6-T05 Repo', 'github_repo', 'https://github.com/sentriq/sample-app', 'main', 'declared_authorized')
RETURNING id::text`, projFull.ID).Scan(&repoTgtID); err != nil {
		t.Fatalf("seed github_repo target: %v", err)
	}

	// Seed 2 approved test cases (one PASS, one FAIL) -> pass rate 50.00%.
	var tcFailID, tcPassID string
	for _, item := range []struct {
		code  string
		title string
		prio  string
		dst   *string
	}{
		{"TC-RPT-001", "Checkout form rejects empty card", "Critical", &tcFailID},
		{"TC-RPT-002", "Dashboard loads metrics", "Medium", &tcPassID},
	} {
		if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_cases (
    project_id, target_id, test_case_code, classification, title, source_type,
    review_status, priority, expected_result, steps, assertions, is_enabled, created_by
)
VALUES ($1::uuid, $2::uuid, $3, 'Positive', $4, 'manual', 'approved', $5, 'Expected behavior', '[]'::jsonb, '[]'::jsonb, TRUE, $6::uuid)
RETURNING id::text`, projFull.ID, webTgt.ID, item.code, item.title, item.prio, userA.ID).Scan(item.dst); err != nil {
			t.Fatalf("seed test_case %s: %v", item.code, err)
		}
	}

	// Execution 1 (automation): creates plan -> approval -> execution_job via real HTTP endpoints.
	planRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/projects/"+projFull.ID+"/automation/plans",
		`{"target_id":"`+webTgt.ID+`","title":"Functional Checkout Plan","scan_mode":"functional","parameters":{"timeout_seconds":600},"test_case_ids":["`+tcFailID+`","`+tcPassID+`"],"status":"ready"}`,
		cookieA, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create automation plan = %d body=%s", planRec.Code, planRec.Body.String())
	}
	var plDTO handlers.TestPlanDetailDTO
	_ = json.Unmarshal(planRec.Body.Bytes(), &plDTO)

	appReqRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/test-plans/"+plDTO.ID+"/approvals", `{}`, cookieA, origin)
	if appReqRec.Code != http.StatusCreated {
		t.Fatalf("request approval = %d body=%s", appReqRec.Code, appReqRec.Body.String())
	}
	var appDTO handlers.ApprovalDTO
	_ = json.Unmarshal(appReqRec.Body.Bytes(), &appDTO)

	approveRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/approve",
		`{"expected_plan_hash":"`+plDTO.PlanHash+`","decision_note":"Approved for E6-T05"}`, cookieA, origin)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("approve = %d body=%s", approveRec.Code, approveRec.Body.String())
	}

	execRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/execute", `{}`, cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute = %d body=%s", execRec.Code, execRec.Body.String())
	}
	var jobAuto handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &jobAuto)

	var execResAutoID, tcExecFailID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, raw_output_ref, duration_ms)
VALUES ($1::uuid, $2::uuid, 'Failed', '{"passed":1,"failed":1}'::jsonb, 'internal/secret/raw/path.json', 2400)
RETURNING id::text`, projFull.ID, jobAuto.ExecutionID).Scan(&execResAutoID); err != nil {
		t.Fatalf("seed automation execution_result: %v", err)
	}
	if _, err := eh.db.ExecContext(ctx, `UPDATE execution_jobs SET status = 'Completed' WHERE id = $1::uuid`, jobAuto.ExecutionID); err != nil {
		t.Fatalf("complete auto job: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, duration_ms, triggered_by)
VALUES ($1::uuid, $2::uuid, $3::uuid, 'FAIL', 'Timeout on submit', 'Order created', 1500, $4::uuid)
RETURNING id::text`, projFull.ID, jobAuto.ExecutionID, tcFailID, userA.ID).Scan(&tcExecFailID); err != nil {
		t.Fatalf("seed failed tc execution: %v", err)
	}
	if _, err := eh.db.ExecContext(ctx, `
INSERT INTO test_case_executions (project_id, execution_job_id, test_case_id, status, actual_result, expected_result, duration_ms, triggered_by)
VALUES ($1::uuid, $2::uuid, $3::uuid, 'PASS', 'Rendered cleanly', 'Rendered cleanly', 900, $4::uuid)`,
		projFull.ID, jobAuto.ExecutionID, tcPassID, userA.ID); err != nil {
		t.Fatalf("seed passed tc execution: %v", err)
	}

	autoSecret := "ghp_AutoDefectSecret" + "Token1234567890"
	if _, err := eh.db.ExecContext(ctx, `
INSERT INTO defects (
    project_id, execution_result_id, test_case_id, test_case_execution_id,
    source_type, title, defect_type, priority, status, step_index, created_by, updated_by
)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, 'automated', $5, 'assertion', 'Blocker', 'open', 2, $6::uuid, $6::uuid)`,
		projFull.ID, execResAutoID, tcFailID, tcExecFailID,
		"Checkout submit leaked "+autoSecret, userA.ID,
	); err != nil {
		t.Fatalf("seed automated defect: %v", err)
	}
	// Also seed one manual defect without execution_result_id.
	if _, err := eh.db.ExecContext(ctx, `
INSERT INTO defects (project_id, source_type, title, defect_type, priority, status, resolved_at, created_by, updated_by)
VALUES ($1::uuid, 'manual', 'Manual UI misalignment <script>alert(9)</script>', 'ui', 'Medium', 'resolved', NOW(), $2::uuid, $2::uuid)`,
		projFull.ID, userA.ID); err != nil {
		t.Fatalf("seed manual defect: %v", err)
	}

	// Evidence linked to execResAutoID (must NOT expose storage_path).
	sum := sha256.Sum256([]byte("png-bytes"))
	evDigest := hex.EncodeToString(sum[:])
	secretPath := "jobs/" + jobAuto.ExecutionID + "/secret_internal_storage_blob.png"
	if _, err := eh.db.ExecContext(ctx, `
INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
VALUES ($1::uuid, $2::uuid, 'screenshot', 'failure-step-2.png', $3, 'image/png', 1024, $4)`,
		projFull.ID, execResAutoID, secretPath, evDigest); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}

	// Execution 2 (security): seeds ZAP & Nuclei findings.
	secPlanHash := strings.Repeat("a", 64)
	var planSecID, appSecID, jobSecID, execResSecID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, status, created_by)
VALUES ($1::uuid, $2::uuid, 'DAST Passive Plan', 'security', 'passive', $3, 'ready', $4::uuid)
RETURNING id::text`, projFull.ID, webTgt.ID, secPlanHash, userA.ID).Scan(&planSecID); err != nil {
		t.Fatalf("seed security plan: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
RETURNING id::text`, projFull.ID, planSecID, secPlanHash, userA.ID).Scan(&appSecID); err != nil {
		t.Fatalf("seed security approval: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'security', 'zap', 'Completed', $5::uuid)
RETURNING id::text`, projFull.ID, planSecID, appSecID, secPlanHash, userA.ID).Scan(&jobSecID); err != nil {
		t.Fatalf("seed security job: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome, duration_ms)
VALUES ($1::uuid, $2::uuid, 'Passed', 600)
RETURNING id::text`, projFull.ID, jobSecID).Scan(&execResSecID); err != nil {
		t.Fatalf("seed security result: %v", err)
	}
	if _, err := eh.db.ExecContext(ctx, `
INSERT INTO security_findings (project_id, execution_result_id, tool_source, rule_or_template_id, title, severity, confidence, affected_url, status)
VALUES
  ($1::uuid, $2::uuid, 'zap', '10038', 'Missing CSP Header', 'High', 'High', 'https://target.example.test/?api_key=sk-live-secret123456', 'open'),
  ($1::uuid, $2::uuid, 'nuclei', 'tech-detect', 'Server Banner', 'Informational', 'Confirmed', 'https://target.example.test/', 'mitigated')`,
		projFull.ID, execResSecID); err != nil {
		t.Fatalf("seed security findings: %v", err)
	}

	// Execution 3 (source_audit): seeds confirmed + needs_validation (NULL severity).
	saPlanHash := strings.Repeat("b", 64)
	var planSAID, appSAID, jobSAID, execResSAID string
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, plan_hash, status, created_by)
VALUES ($1::uuid, $2::uuid, 'SAST Audit Plan', 'source_audit', 'static_ai', $3, 'ready', $4::uuid)
RETURNING id::text`, projFull.ID, repoTgtID, saPlanHash, userA.ID).Scan(&planSAID); err != nil {
		t.Fatalf("seed source_audit plan: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '24 hours', 1)
RETURNING id::text`, projFull.ID, planSAID, saPlanHash, userA.ID).Scan(&appSAID); err != nil {
		t.Fatalf("seed source_audit approval: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, triggered_by)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'source_audit', 'source_audit', 'Completed', $5::uuid)
RETURNING id::text`, projFull.ID, planSAID, appSAID, saPlanHash, userA.ID).Scan(&jobSAID); err != nil {
		t.Fatalf("seed source_audit job: %v", err)
	}
	if err := eh.db.QueryRowContext(ctx, `
INSERT INTO execution_results (project_id, execution_job_id, outcome, duration_ms)
VALUES ($1::uuid, $2::uuid, 'Passed', 300)
RETURNING id::text`, projFull.ID, jobSAID).Scan(&execResSAID); err != nil {
		t.Fatalf("seed source_audit result: %v", err)
	}
	commitSHA := "abcdef0123456789abcdef0123456789abcdef01"
	if _, err := eh.db.ExecContext(ctx, `
INSERT INTO source_audit_findings (project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category, verdict, severity, title, file_path, line_start, status)
VALUES
  ($1::uuid, $2::uuid, $3::uuid, $4, 'gitleaks', 'hardcoded_secret', 'confirmed', 'Critical', 'Committed API token', 'config/dev.env', 12, 'open'),
  ($1::uuid, $2::uuid, $3::uuid, $4, 'ai_reviewer', 'boundary_violation', 'needs_validation', NULL, 'Potential auth bypass', 'handlers/auth.go', 88, 'triaged')`,
		projFull.ID, execResSAID, repoTgtID, commitSHA); err != nil {
		t.Fatalf("seed source_audit findings: %v", err)
	}

	// 3. Create project-wide consolidated report (all 3 modules combined, strict separation).
	createFullRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projFull.ID+"/reports",
		`{"title":"Q4 Full Security & QA Consolidation","included_execution_ids":[]}`, cookieA, origin)
	if createFullRec.Code != http.StatusCreated {
		t.Fatalf("POST /reports full = %d body=%s", createFullRec.Code, createFullRec.Body.String())
	}
	var fullReport handlers.ReportDTO
	if err := json.Unmarshal(createFullRec.Body.Bytes(), &fullReport); err != nil {
		t.Fatalf("unmarshal full report: %v", err)
	}

	// Verify exact aggregation math.
	st := fullReport.SummaryStats
	if st.TestPlans.Total != 3 || st.TestCases.Total != 2 {
		t.Fatalf("unexpected plans/cases totals: plans=%+v cases=%+v", st.TestPlans, st.TestCases)
	}
	if st.Executions.JobsTotal != 3 || st.Executions.ResultsTotal != 3 || st.Executions.TotalDurationMs != 3300 {
		t.Fatalf("unexpected execution totals: %+v", st.Executions)
	}
	if st.Executions.AutomationCasesTotal != 2 || st.Executions.PassRatePercent != 50.0 {
		t.Fatalf("expected 2 automation cases & 50.00%% pass rate, got %+v", st.Executions)
	}
	if st.Defects.Total != 2 || st.Defects.OpenCount != 1 {
		t.Fatalf("expected 2 defects (1 open), got %+v", st.Defects)
	}
	if st.SecurityFindings.Total != 2 || st.SecurityFindings.OpenCount != 1 {
		t.Fatalf("expected 2 security findings (1 open), got %+v", st.SecurityFindings)
	}
	if st.SourceAuditFindings.Total != 2 || st.SourceAuditFindings.OpenCount != 2 || st.SourceAuditFindings.BySeverity["unspecified"] != 1 {
		t.Fatalf("expected 2 source audit findings (2 open, 1 unspecified severity), got %+v", st.SourceAuditFindings)
	}
	if st.Evidence.TotalCount != 1 || st.Evidence.TotalSizeBytes != 1024 {
		t.Fatalf("expected 1 evidence (1024 bytes), got %+v", st.Evidence)
	}

	// Zero secrets & zero internal storage_path/raw_output_ref leakage!
	fullBody := createFullRec.Body.String()
	for _, forbidden := range []string{autoSecret, "sk-live-secret123456", secretPath, "raw_output_ref", "internal/secret/raw/path.json"} {
		if strings.Contains(fullBody, forbidden) {
			t.Fatalf("SECURITY VIOLATION: sensitive string %q leaked in report response", forbidden)
		}
	}

	// 4. Execution-scoped report: select ONLY jobAuto -> excludes ZAP/SAST findings & manual defect!
	scopedPayload := `{"title":"Automation Execution Only","included_execution_ids":["` + jobAuto.ExecutionID + `"]}`
	scopedRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projFull.ID+"/reports", scopedPayload, cookieA, origin)
	if scopedRec.Code != http.StatusCreated {
		t.Fatalf("POST /reports scoped = %d body=%s", scopedRec.Code, scopedRec.Body.String())
	}
	var scopedReport handlers.ReportDTO
	_ = json.Unmarshal(scopedRec.Body.Bytes(), &scopedReport)
	if scopedReport.SummaryStats.Executions.JobsTotal != 1 ||
		scopedReport.SummaryStats.Defects.Total != 1 ||
		scopedReport.SummaryStats.SecurityFindings.Total != 0 ||
		scopedReport.SummaryStats.SourceAuditFindings.Total != 0 {
		t.Fatalf("expected scoped report isolated to automation run only, got %+v", scopedReport.SummaryStats)
	}

	// Also verify single-domain projects (Defects-only, Security-only via scoped exec, SourceAudit-only via scoped exec).
	scopedSecRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projFull.ID+"/reports",
		`{"title":"Security Only Scope","included_execution_ids":["`+jobSecID+`"]}`, cookieA, origin)
	if scopedSecRec.Code != http.StatusCreated {
		t.Fatalf("POST /reports security scope = %d body=%s", scopedSecRec.Code, scopedSecRec.Body.String())
	}
	var secOnly handlers.ReportDTO
	_ = json.Unmarshal(scopedSecRec.Body.Bytes(), &secOnly)
	if secOnly.SummaryStats.Defects.Total != 0 || secOnly.SummaryStats.SecurityFindings.Total != 2 || secOnly.SummaryStats.SourceAuditFindings.Total != 0 {
		t.Fatalf("expected security-only scoped report, got defects=%d sec=%d sa=%d",
			secOnly.SummaryStats.Defects.Total, secOnly.SummaryStats.SecurityFindings.Total, secOnly.SummaryStats.SourceAuditFindings.Total)
	}

	scopedSARec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projFull.ID+"/reports",
		`{"title":"Source Audit Only Scope","included_execution_ids":["`+jobSAID+`"]}`, cookieA, origin)
	if scopedSARec.Code != http.StatusCreated {
		t.Fatalf("POST /reports source_audit scope = %d body=%s", scopedSARec.Code, scopedSARec.Body.String())
	}
	var saOnly handlers.ReportDTO
	_ = json.Unmarshal(scopedSARec.Body.Bytes(), &saOnly)
	if saOnly.SummaryStats.Defects.Total != 0 || saOnly.SummaryStats.SecurityFindings.Total != 0 || saOnly.SummaryStats.SourceAuditFindings.Total != 2 {
		t.Fatalf("expected source-audit-only scoped report, got defects=%d sec=%d sa=%d",
			saOnly.SummaryStats.Defects.Total, saOnly.SummaryStats.SecurityFindings.Total, saOnly.SummaryStats.SourceAuditFindings.Total)
	}

	// Project with manual defects only (zero executions).
	projDefOnly := createTestProject(t, eh.authTestHarness, cookieA, "Defects Only Project")
	if _, err := eh.db.ExecContext(ctx, `
INSERT INTO defects (project_id, source_type, title, defect_type, priority, status, created_by, updated_by)
VALUES ($1::uuid, 'manual', 'Broken signup button', 'ui', 'High', 'open', $2::uuid, $2::uuid)`,
		projDefOnly.ID, userA.ID); err != nil {
		t.Fatalf("seed defects-only project defect: %v", err)
	}
	defOnlyRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projDefOnly.ID+"/reports", `{"title":"Defects Only Report"}`, cookieA, origin)
	if defOnlyRec.Code != http.StatusCreated {
		t.Fatalf("POST /reports defects-only = %d body=%s", defOnlyRec.Code, defOnlyRec.Body.String())
	}
	var defOnly handlers.ReportDTO
	_ = json.Unmarshal(defOnlyRec.Body.Bytes(), &defOnly)
	if defOnly.SummaryStats.Defects.Total != 1 || defOnly.SummaryStats.SecurityFindings.Total != 0 || defOnly.SummaryStats.SourceAuditFindings.Total != 0 {
		t.Fatalf("expected defects-only stats, got def=%d sec=%d sa=%d",
			defOnly.SummaryStats.Defects.Total, defOnly.SummaryStats.SecurityFindings.Total, defOnly.SummaryStats.SourceAuditFindings.Total)
	}

	// 5. List pagination (now 4 reports in projFull, limit=1 returns 1 item and total_pages=4).
	listRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet,
		"/api/v1/projects/"+projFull.ID+"/reports?page=1&limit=1", "", cookieA, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /reports list = %d body=%s", listRec.Code, listRec.Body.String())
	}
	var listed handlers.PaginatedReportsDTO
	_ = json.Unmarshal(listRec.Body.Bytes(), &listed)
	if len(listed.Items) != 1 || listed.Pagination.TotalItems != 4 || listed.Pagination.TotalPages != 4 {
		t.Fatalf("unexpected paginated list: %+v", listed.Pagination)
	}
	if listed.Items[0].ID != saOnly.ID {
		t.Fatalf("expected newest report first (%s), got %s", saOnly.ID, listed.Items[0].ID)
	}

	// 6. Get detail + Export markdown, json, html (XSS-safe), and pdf (503 when unconfigured).
	detRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID, "", cookieA, "")
	if detRec.Code != http.StatusOK {
		t.Fatalf("GET /reports/{id} = %d body=%s", detRec.Code, detRec.Body.String())
	}

	mdRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID+"/export?format=markdown", "", cookieA, "")
	if mdRec.Code != http.StatusOK || !strings.Contains(mdRec.Header().Get("Content-Type"), "text/markdown") {
		t.Fatalf("export markdown failed: code=%d ct=%s", mdRec.Code, mdRec.Header().Get("Content-Type"))
	}
	if !strings.Contains(mdRec.Body.String(), "## Functional Defects") ||
		!strings.Contains(mdRec.Body.String(), "## Security Findings (DAST)") ||
		!strings.Contains(mdRec.Body.String(), "## Source Code Audit Findings (SAST)") {
		t.Fatalf("expected separated sections in markdown export")
	}

	jsonRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID+"/export?format=json", "", cookieA, "")
	if jsonRec.Code != http.StatusOK || !strings.Contains(jsonRec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("export json failed: code=%d ct=%s", jsonRec.Code, jsonRec.Header().Get("Content-Type"))
	}
	var exportedJSON handlers.ReportDTO
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &exportedJSON); err != nil || exportedJSON.ID != fullReport.ID {
		t.Fatalf("exported JSON did not conform to ReportDTO: %v", err)
	}

	htmlRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID+"/export?format=html", "", cookieA, "")
	if htmlRec.Code != http.StatusOK || !strings.Contains(htmlRec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("export html failed: code=%d ct=%s", htmlRec.Code, htmlRec.Header().Get("Content-Type"))
	}
	if strings.Contains(htmlRec.Body.String(), "<script>alert(9)</script>") {
		t.Fatalf("expected XSS payload escaped in HTML export")
	}

	pdfRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID+"/export?format=pdf", "", cookieA, "")
	if pdfRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 PDF_RENDERER_UNAVAILABLE without worker, got %d body=%s", pdfRec.Code, pdfRec.Body.String())
	}

	badFmtRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID+"/export?format=exe", "", cookieA, "")
	if badFmtRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid export format, got %d", badFmtRec.Code)
	}

	// 7. Cross-user / Cross-project isolation & unauthorized checks.
	unauthRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID, "", nil, "")
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauthRec.Code)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/projects/" + projFull.ID + "/reports", ""},
		{http.MethodPost, "/api/v1/projects/" + projFull.ID + "/reports", `{"title":"Steal Report"}`},
		{http.MethodGet, "/api/v1/reports/" + fullReport.ID, ""},
		{http.MethodGet, "/api/v1/reports/" + fullReport.ID + "/export?format=json", ""},
	} {
		forbRec := doAuthRequest(t, eh.authTestHarness, tc.method, tc.path, tc.body, cookieB, origin)
		if forbRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 cross-user on %s %s, got %d body=%s", tc.method, tc.path, forbRec.Code, forbRec.Body.String())
		}
	}

	// Cross-project execution ID injection rejected (422).
	projB := createTestProject(t, eh.authTestHarness, cookieB, "User B Separate Project")
	_ = projB
	projOther := createTestProject(t, eh.authTestHarness, cookieA, "User A Other Project")
	crossExecRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projOther.ID+"/reports",
		`{"title":"Cross Project Attempt","included_execution_ids":["`+jobAuto.ExecutionID+`"]}`, cookieA, origin)
	if crossExecRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 INVALID_EXECUTION_REF for cross-project execution ID, got %d body=%s", crossExecRec.Code, crossExecRec.Body.String())
	}

	// 8. Archived project policy: POST blocked (409), GET detail/list/export remain readable (200).
	archRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projFull.ID+"/archive", "", cookieA, origin)
	if archRec.Code != http.StatusOK {
		t.Fatalf("archive project = %d body=%s", archRec.Code, archRec.Body.String())
	}
	postArchRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+projFull.ID+"/reports", `{"title":"Blocked After Archive"}`, cookieA, origin)
	if postArchRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 PROJECT_ARCHIVED on POST /reports, got %d body=%s", postArchRec.Code, postArchRec.Body.String())
	}
	getArchList := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/projects/"+projFull.ID+"/reports", "", cookieA, "")
	getArchDetail := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID, "", cookieA, "")
	getArchExport := doAuthRequest(t, eh.authTestHarness, http.MethodGet, "/api/v1/reports/"+fullReport.ID+"/export?format=json", "", cookieA, "")
	if getArchList.Code != http.StatusOK || getArchDetail.Code != http.StatusOK || getArchExport.Code != http.StatusOK {
		t.Fatalf("expected archived project reports to remain readable: list=%d detail=%d export=%d",
			getArchList.Code, getArchDetail.Code, getArchExport.Code)
	}

	// 9. Verify original evidence and findings counts were not altered by report generation/export, and audit logs exist.
	var evCount, defCount, sfCount, saCount int
	_ = eh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE project_id = $1::uuid`, projFull.ID).Scan(&evCount)
	_ = eh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM defects WHERE project_id = $1::uuid`, projFull.ID).Scan(&defCount)
	_ = eh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid`, projFull.ID).Scan(&sfCount)
	_ = eh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE project_id = $1::uuid`, projFull.ID).Scan(&saCount)
	if evCount != 1 || defCount != 2 || sfCount != 2 || saCount != 2 {
		t.Fatalf("report operations mutated underlying data: ev=%d def=%d sf=%d sa=%d", evCount, defCount, sfCount, saCount)
	}

	var auditCreated, auditExported int
	_ = eh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND event_type = 'report.created'`, projFull.ID).Scan(&auditCreated)
	_ = eh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND event_type = 'report.exported'`, projFull.ID).Scan(&auditExported)
	if auditCreated < 4 || auditExported < 4 {
		t.Fatalf("expected report audit logs (created>=2, exported>=4), got created=%d exported=%d", auditCreated, auditExported)
	}
}

func TestE6T05ReportPDFRendererSuccessAndFailure(t *testing.T) {
	// Verify configured PDFRenderer path returns 200 application/pdf, and renderer error returns 503.
	eh := setupE6T05Harness(t, report.WithPDFRenderer(stubPDFRenderer{payload: []byte("%PDF-1.4\n%stub\n")}))
	origin := "http://127.0.0.1:5173"
	_, cookie := seedAndLoginQAUser(t, eh.authTestHarness, "e6t05-pdf@sentriq.local", "PDF QA", true, "")
	proj := createTestProject(t, eh.authTestHarness, cookie, "PDF Export Project")

	createRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost,
		"/api/v1/projects/"+proj.ID+"/reports", `{"title":"PDF Report"}`, cookie, origin)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create report = %d body=%s", createRec.Code, createRec.Body.String())
	}
	var rep handlers.ReportDTO
	_ = json.Unmarshal(createRec.Body.Bytes(), &rep)

	pdfRec := doAuthRequest(t, eh.authTestHarness, http.MethodGet,
		"/api/v1/reports/"+rep.ID+"/export?format=pdf", "", cookie, "")
	if pdfRec.Code != http.StatusOK || pdfRec.Header().Get("Content-Type") != "application/pdf" || !strings.HasPrefix(pdfRec.Body.String(), "%PDF-1.4") {
		t.Fatalf("expected valid PDF response, got code=%d ct=%s body=%q", pdfRec.Code, pdfRec.Header().Get("Content-Type"), pdfRec.Body.String())
	}

	// Failing renderer cleanly maps to 503.
	repRepo, _ := report.NewRepository(eh.db)
	failSvc, _ := report.NewService(eh.db, repRepo, eh.auditSvc, report.WithPDFRenderer(stubPDFRenderer{err: errors.New("container crashed")}))
	res, err := failSvc.Export(context.Background(), report.ActorContext{UserID: rep.GeneratedBy}, rep.ID, report.FormatPDF)
	if !errors.Is(err, report.ErrPDFRendererUnavailable) {
		t.Fatalf("expected ErrPDFRendererUnavailable on renderer failure, got res=%+v err=%v", res, err)
	}
}
