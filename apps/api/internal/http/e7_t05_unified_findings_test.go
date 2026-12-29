package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
)

func TestUnifiedSecurityFindingsAPI_AuthFiltersAndNoAutoConfirmed(t *testing.T) {
	ih := setupIngestHTTPTest(t, 1<<20)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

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
		SecurityFindingHandler: handlers.NewSecurityFindingHandler(secSvc, ih.logger),
		SourceAuditHandler:     handlers.NewSourceAuditHandler(saSvc, ih.logger),
		UnifiedFindingsHandler: handlers.NewUnifiedFindingsHandler(secSvc, saSvc, ih.logger).WithDB(ih.db),
		WorkerTokenVerifier:    ih.workerIssuer.Verifier(),
		WorkerIngestHandler:    handlers.NewWorkerIngestHandler(ih.execSvc, ih.logger, execution.DefaultMaxResultPayloadBytes, 1<<20),
	})

	owner, cookieOwner := seedAndLoginQAUser(t, ih.authTestHarness, "owner-uf@sentriq.local", "Owner UF", true, "")
	_, cookieOther := seedAndLoginQAUser(t, ih.authTestHarness, "other-uf@sentriq.local", "Other UF", false, owner.ID)
	proj := createTestProject(t, ih.authTestHarness, cookieOwner, "E7-T05 Unified Project")

	// Seed target, plan, approval, job, and execution_result.
	var tgtID, planID, appID, jobID, erID string
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		VALUES ($1::uuid, 'Demo', 'web_url', 'http://dummy-shop.lab:3000/', 'declared_authorized')
		RETURNING id::text`, proj.ID).Scan(&tgtID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	pHash := strings.Repeat("e", 64)
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, version, status, created_by)
		VALUES ($1::uuid, $2::uuid, 'Sec Plan', 'security', 'passive', '["zap","nuclei"]'::jsonb, '{}'::jsonb, $3, 1, 'ready', $4::uuid)
		RETURNING id::text`, proj.ID, tgtID, pHash, owner.ID).Scan(&planID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
		VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '1 hour', 1)
		RETURNING id::text`, proj.ID, planID, pHash, owner.ID).Scan(&appID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, timeout_seconds, attempt_number, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'security', 'zap', 'Completed', 120, 1, $5::uuid)
		RETURNING id::text`, proj.ID, planID, appID, pHash, owner.ID).Scan(&jobID); err != nil {
		t.Fatalf("seed job: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, duration_ms)
		VALUES ($1::uuid, $2::uuid, 'Passed', '{}'::jsonb, 500)
		RETURNING id::text`, proj.ID, jobID).Scan(&erID); err != nil {
		t.Fatalf("seed exec result: %v", err)
	}

	// Persist ZAP + Nuclei findings via real E7-T02/E7-T03 ingestion helpers.
	if _, err := execution.PersistZAPFindingsFromResult(ctx, ih.db, ih.auditSvc,
		execution.Job{ID: jobID, ProjectID: proj.ID, Module: execution.ModuleSecurity, WorkerType: execution.WorkerZAP},
		erID,
		[]byte(`{"items":[{"tool":"zap","pluginid":"10021","name":"Missing XCTO","riskcode":"1","confidence":"2","cweid":"693","instances":[{"uri":"http://dummy-shop.lab:3000/","method":"GET","evidence":"Authorization: Bearer rawsecret123"}]}]}`),
	); err != nil {
		t.Fatalf("PersistZAPFindingsFromResult: %v", err)
	}
	if _, err := execution.PersistNucleiFindingsFromResult(ctx, ih.db, ih.auditSvc,
		execution.Job{ID: jobID, ProjectID: proj.ID, Module: execution.ModuleSecurity, WorkerType: execution.WorkerNuclei},
		erID,
		[]byte(`{"items":[{"tool":"nuclei","template_id":"sentriq-missing-csp","name":"Missing CSP","severity":"low","matched_at":"http://dummy-shop.lab:3000/","method":"GET"}]}`),
	); err != nil {
		t.Fatalf("PersistNucleiFindingsFromResult: %v", err)
	}
	// Persist Gitleaks + Semgrep findings via real E7-T04 ingestion helper.
	if _, err := execution.PersistSourceAuditFindingsFromResult(ctx, ih.db, ih.auditSvc,
		execution.Job{ID: jobID, ProjectID: proj.ID, Module: execution.ModuleSourceAudit, WorkerType: execution.WorkerSourceAudit},
		erID, &tgtID,
		[]byte(`{"items":[{"tool":"gitleaks","rule_id":"sentriq-aws-access-key-id","category":"hardcoded_secret","severity":"High","title":"Fake Key","file_path":"cfg.py","line_start":1,"line_end":1,"snippet_redacted":"AKIAIOSFODNN7EXAMPLE"},{"tool":"semgrep","rule_id":"sentriq-py-eval-exec","category":"risky_pattern","severity":"High","title":"Eval Usage","file_path":"app.py","line_start":2,"line_end":2,"snippet_redacted":"eval(x)"}]}`),
	); err != nil {
		t.Fatalf("PersistSourceAuditFindingsFromResult: %v", err)
	}

	path := "/api/v1/projects/" + proj.ID + "/unified-security-findings"

	// 1. Unauthenticated -> 401.
	recUnauth := doAuthRequest(t, ih.authTestHarness, http.MethodGet, path, "", nil, origin)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d body=%s", recUnauth.Code, recUnauth.Body.String())
	}

	// 2. Cross-tenant -> 403.
	recOther := doAuthRequest(t, ih.authTestHarness, http.MethodGet, path, "", cookieOther, origin)
	if recOther.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant, got %d body=%s", recOther.Code, recOther.Body.String())
	}

	// 3. Owner gets all 4 tools unified, 0 auto-confirmed, 0 leaked secrets.
	recOwner := doAuthRequest(t, ih.authTestHarness, http.MethodGet, path, "", cookieOwner, origin)
	if recOwner.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d body=%s", recOwner.Code, recOwner.Body.String())
	}
	bodyStr := recOwner.Body.String()
	if strings.Contains(bodyStr, "rawsecret123") || strings.Contains(bodyStr, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("raw secret leaked in unified findings API response: %s", bodyStr)
	}

	var parsed struct {
		Items   []handlers.UnifiedFindingDTO      `json:"items"`
		Summary handlers.UnifiedFindingsSummaryDTO `json:"summary"`
	}
	if err := json.Unmarshal(recOwner.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if parsed.Summary.Total != 4 || parsed.Summary.UnverifiedCount != 4 {
		t.Fatalf("expected total=4 unverified=4, got %+v", parsed.Summary)
	}
	if parsed.Summary.ByVerificationStatus["CONFIRMED"] != 0 || parsed.Summary.ByVerificationStatus["POTENTIAL"] != 4 {
		t.Fatalf("expected all 4 passive/source findings POTENTIAL (0 CONFIRMED), got %+v", parsed.Summary.ByVerificationStatus)
	}
	for _, tool := range []string{"zap", "nuclei", "gitleaks", "semgrep"} {
		if parsed.Summary.ByTool[tool] != 1 {
			t.Fatalf("expected 1 finding for tool %s, got %+v", tool, parsed.Summary.ByTool)
		}
	}

	// 4. Filter by ?tool=gitleaks returns only 1 row.
	recFilt := doAuthRequest(t, ih.authTestHarness, http.MethodGet, path+"?tool=gitleaks", "", cookieOwner, origin)
	var filtResp struct {
		Items []handlers.UnifiedFindingDTO `json:"items"`
	}
	if err := json.Unmarshal(recFilt.Body.Bytes(), &filtResp); err != nil {
		t.Fatalf("decode filtered response: %v", err)
	}
	if recFilt.Code != http.StatusOK || len(filtResp.Items) != 1 || filtResp.Items[0].Tool != "gitleaks" {
		t.Fatalf("tool filter failed: code=%d items=%+v", recFilt.Code, filtResp.Items)
	}

	// 5. Filter by ?verification_status=CONFIRMED returns empty.
	recConf := doAuthRequest(t, ih.authTestHarness, http.MethodGet, path+"?verification_status=CONFIRMED", "", cookieOwner, origin)
	var confResp struct {
		Items []handlers.UnifiedFindingDTO `json:"items"`
	}
	if err := json.Unmarshal(recConf.Body.Bytes(), &confResp); err != nil {
		t.Fatalf("decode confirmed filter response: %v", err)
	}
	if recConf.Code != http.StatusOK || len(confResp.Items) != 0 {
		t.Fatalf("expected 0 CONFIRMED findings, got code=%d items=%+v", recConf.Code, confResp.Items)
	}
}
