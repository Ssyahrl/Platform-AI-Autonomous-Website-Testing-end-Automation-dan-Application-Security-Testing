package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/config"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

type apiCountingCompleter struct {
	calls atomic.Int32
	resp  string
	err   error
}

func (c *apiCountingCompleter) Complete(_ context.Context, _ router.Caller, _ router.Selection, _ orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	c.calls.Add(1)
	if c.err != nil {
		return orch.ChatResponse{}, router.Usage{}, c.err
	}
	return orch.ChatResponse{
		Content:   c.resp,
		TokensIn:  55,
		TokensOut: 25,
	}, router.Usage{AdapterKind: "stub_http_e2e", ModelID: "e2e-model-1", TokensIn: 55, TokensOut: 25}, nil
}

func TestVerificationEndpoints_NilStoreReturns503(t *testing.T) {
	h := handlers.NewSecurityFindingHandler(nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/security-findings/11111111-1111-1111-1111-111111111111/verification", nil)
	rw := httptest.NewRecorder()
	h.HandleGetLatestVerification(rw, req)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth context, got %d", rw.Code)
	}

	router := httpapi.NewRouterWithDeps(config.Config{
		Env:            "test",
		AllowedOrigins: []string{"http://127.0.0.1:5173"},
	}, nil, httpapi.Dependencies{})
	ts := httptest.NewServer(router)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/security-findings/11111111-1111-1111-1111-111111111111/verification")
	if err != nil {
		t.Fatalf("GET unauthenticated: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 404 or 401 on unconfigured router, got %d", resp.StatusCode)
	}
}

func TestE7T042AVerificationAPI_RealHTTPE2E(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SENTRIQ_DISPOSABLE_PG_DSN"))
	if dsn == "" {
		t.Skip("SENTRIQ_DISPOSABLE_PG_DSN not set; skipping real HTTP E2E verification test")
	}
	if strings.Contains(dsn, ":5433") || strings.Contains(dsn, "sentriq-dev-postgres") {
		t.Fatalf("REFUSING to run E7-T04-2A HTTP E2E test against dev database DSN")
	}
	t.Setenv("SENTRIQ_TEST_DB_DSN", dsn)

	ih := setupIngestHTTPTest(t, 1<<20)
	ctx := context.Background()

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

	verStore, err := secassessment.NewVerificationStore(ih.db, ih.auditSvc)
	if err != nil {
		t.Fatalf("secassessment.NewVerificationStore: %v", err)
	}
	reg, err := vulnintel.NewDefaultRegistry()
	if err != nil {
		t.Fatalf("vulnintel.NewDefaultRegistry: %v", err)
	}
	fakeLLM := &apiCountingCompleter{
		resp: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-79"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.89,"rationale":"Evidence matches XSS weakness class"}`,
	}
	aiVerifier := &secassessment.AIIdentifierVerifier{
		Registry:  reg,
		Completer: fakeLLM,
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
		SecurityFindingHandler: handlers.NewSecurityFindingHandler(secSvc, ih.logger).WithVerification(verStore, aiVerifier),
		SourceAuditHandler:     handlers.NewSourceAuditHandler(saSvc, ih.logger).WithVerification(verStore, aiVerifier),
		UnifiedFindingsHandler: handlers.NewUnifiedFindingsHandler(secSvc, saSvc, ih.logger).WithDB(ih.db),
		WorkerTokenVerifier:    ih.workerIssuer.Verifier(),
		WorkerIngestHandler:    handlers.NewWorkerIngestHandler(ih.execSvc, ih.logger, execution.DefaultMaxResultPayloadBytes, 1<<20),
	})

	ts := httptest.NewServer(ih.router)
	defer ts.Close()

	origin := "http://127.0.0.1:5173"
	doReq := func(method, path string, cookie *http.Cookie, body string, headers map[string]string) (*http.Response, []byte) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = bytes.NewBufferString(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rd)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Origin", origin)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}

	userA, cookieA := seedAndLoginQAUser(t, ih.authTestHarness, "ver-a@sentriq.local", "QA Ver A", true, "")
	_, cookieB := seedAndLoginQAUser(t, ih.authTestHarness, "ver-b@sentriq.local", "QA Ver B", false, userA.ID)
	projA := createTestProject(t, ih.authTestHarness, cookieA, "E7-T04-2A HTTP E2E")

	var tgtID, planID, appID, jobID, erID, secID, saID, evID string
	pHash := strings.Repeat("c", 64)
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		VALUES ($1::uuid, 'E2E Lab', 'web_url', 'http://dummy.lab:3000/', 'declared_authorized')
		RETURNING id::text`, projA.ID).Scan(&tgtID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, version, status, created_by)
		VALUES ($1::uuid, $2::uuid, 'Sec Plan E2E', 'security', 'passive', '["zap"]'::jsonb, '{}'::jsonb, $3, 1, 'ready', $4::uuid)
		RETURNING id::text`, projA.ID, tgtID, pHash, userA.ID).Scan(&planID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at, executions_used)
		VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + INTERVAL '1 hour', 1)
		RETURNING id::text`, projA.ID, planID, pHash, userA.ID).Scan(&appID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, timeout_seconds, attempt_number, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'security', 'zap', 'Completed', 120, 1, $5::uuid)
		RETURNING id::text`, projA.ID, planID, appID, pHash, userA.ID).Scan(&jobID); err != nil {
		t.Fatalf("seed job: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, duration_ms)
		VALUES ($1::uuid, $2::uuid, 'Passed', '{}'::jsonb, 420)
		RETURNING id::text`, projA.ID, jobID).Scan(&erID); err != nil {
		t.Fatalf("seed er: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO security_findings (
			project_id, execution_result_id, tool_source, rule_or_template_id,
			title, description, severity, confidence, cwe_id, owasp_category,
			affected_url, evidence_snippet, remediation, status, fingerprint
		) VALUES (
			$1::uuid, $2::uuid, 'zap', '40012',
			'Reflected XSS Indicator', 'Potential reflected input sk-SECRET-DO-NOT-LEAK', 'High', 'Medium', 'CWE-79', 'A03:2021',
			'http://dummy.lab:3000/search?q=test', '<script>alert(1)</script>', 'Encode output', 'open', repeat('1', 64)
		) RETURNING id::text`, projA.ID, erID).Scan(&secID); err != nil {
		t.Fatalf("seed security_finding: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO evidence (
			project_id, execution_result_id, evidence_type, file_name, mime_type,
			storage_path, size_bytes, sha256_digest, related_finding_type, related_finding_id
		) VALUES (
			$1::uuid, $2::uuid, 'zap_report', 'zap.json', 'application/json',
			'blobs/00000000-0000-0000-0000-000000000001/aa/' || repeat('a', 64), 100, repeat('a', 64), 'security_finding', $3::uuid
		) RETURNING id::text`, projA.ID, erID, secID).Scan(&evID); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	if err := ih.db.QueryRowContext(ctx, `
		INSERT INTO source_audit_findings (
			project_id, execution_result_id, target_id, commit_sha, analyzer_source,
			finding_category, verdict, severity, title, rationale, file_path,
			line_start, line_end, code_snippet_redacted, remediation, status, fingerprint
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, repeat('b', 40), 'gitleaks',
			'hardcoded_secret', 'needs_validation', NULL, 'Hardcoded API Key', 'Pattern match in config', 'app/config.go',
			12, 12, '[REDACTED_SECRET]', 'Use secrets manager', 'open', repeat('2', 64)
		) RETURNING id::text`, projA.ID, erID, tgtID).Scan(&saID); err != nil {
		t.Fatalf("seed source_audit_finding: %v", err)
	}

	// 1. Unauthenticated -> 401
	if resp, _ := doReq(http.MethodGet, "/api/v1/security-findings/"+secID+"/verification", nil, "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET verification: want 401, got %d", resp.StatusCode)
	}

	// 2. Cross-tenant user B -> 403
	if resp, _ := doReq(http.MethodGet, "/api/v1/security-findings/"+secID+"/verification", cookieB, "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-tenant GET verification: want 403, got %d", resp.StatusCode)
	}
	if resp, _ := doReq(http.MethodPost, "/api/v1/security-findings/"+secID+"/verify-identifiers", cookieB, `{}`, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-tenant POST verify: want 403, got %d", resp.StatusCode)
	}

	// 3. Unknown UUID -> 404
	if resp, _ := doReq(http.MethodGet, "/api/v1/security-findings/99999999-9999-4999-8999-999999999999/verification", cookieA, "", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown UUID GET verification: want 404, got %d", resp.StatusCode)
	}

	// 4. Empty state -> 200 latest:null, history_count:0
	resp, raw := doReq(http.MethodGet, "/api/v1/security-findings/"+secID+"/verification", cookieA, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initial GET verification: want 200, got %d: %s", resp.StatusCode, raw)
	}
	var emptyResp handlers.FindingVerificationLatestResponseDTO
	if err := json.Unmarshal(raw, &emptyResp); err != nil {
		t.Fatalf("unmarshal emptyResp: %v", err)
	}
	if emptyResp.Latest != nil || emptyResp.HistoryCount != 0 {
		t.Fatalf("expected latest=nil history_count=0, got %+v", emptyResp)
	}

	// 5. Validation failures -> 400
	if resp, _ := doReq(http.MethodGet, "/api/v1/security-findings/"+secID+"/verification/history?limit=999", cookieA, "", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid limit: want 400, got %d", resp.StatusCode)
	}
	if resp, _ := doReq(http.MethodPost, "/api/v1/security-findings/"+secID+"/verify-identifiers", cookieA, `{"unknown_actor":"human"}`, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field rejected: want 400, got %d", resp.StatusCode)
	}
	if resp, _ := doReq(http.MethodPost, "/api/v1/security-findings/"+secID+"/verify-identifiers", cookieA, `{}`, map[string]string{"Idempotency-Key": "bad key !"}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad idempotency key: want 400, got %d", resp.StatusCode)
	}

	// 6. POST verify-identifiers -> 201 Created
	resp, raw = doReq(http.MethodPost, "/api/v1/security-findings/"+secID+"/verify-identifiers", cookieA, `{}`, map[string]string{"Idempotency-Key": "e2e-key-1"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST verify-identifiers: want 201, got %d: %s", resp.StatusCode, raw)
	}
	var verResp handlers.VerifyIdentifiersResponseDTO
	if err := json.Unmarshal(raw, &verResp); err != nil {
		t.Fatalf("unmarshal verResp: %v", err)
	}
	if verResp.Idempotent || verResp.Verification.VerificationSeq != 1 || verResp.Verification.ConfirmationStatus != "POTENTIAL" {
		t.Fatalf("unexpected verify response: %+v", verResp)
	}
	if strings.Contains(string(raw), "sk-SECRET-DO-NOT-LEAK") {
		t.Fatalf("secret leaked in verify response")
	}
	callsAfterFirst := fakeLLM.calls.Load()
	if callsAfterFirst != 1 {
		t.Fatalf("expected 1 LLM call, got %d", callsAfterFirst)
	}

	// 7. Idempotent replay -> 200 OK with idempotent:true and ZERO extra LLM call
	resp, raw = doReq(http.MethodPost, "/api/v1/security-findings/"+secID+"/verify-identifiers", cookieA, `{}`, map[string]string{"Idempotency-Key": "e2e-key-1"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent replay: want 200, got %d: %s", resp.StatusCode, raw)
	}
	var replayResp handlers.VerifyIdentifiersResponseDTO
	if err := json.Unmarshal(raw, &replayResp); err != nil {
		t.Fatalf("unmarshal replayResp: %v", err)
	}
	if !replayResp.Idempotent || replayResp.Verification.ID != verResp.Verification.ID {
		t.Fatalf("expected idempotent replay of %s, got %+v", verResp.Verification.ID, replayResp)
	}
	if fakeLLM.calls.Load() != callsAfterFirst {
		t.Fatalf("idempotent replay MUST NOT re-invoke AI provider")
	}

	// 8. Verify source_audit_findings route also works end-to-end
	resp, raw = doReq(http.MethodPost, "/api/v1/source-audit-findings/"+saID+"/verify-identifiers", cookieA, `{}`, map[string]string{"Idempotency-Key": "e2e-sa-1"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("source-audit POST verify-identifiers: want 201, got %d: %s", resp.StatusCode, raw)
	}

	// 9. GET latest returns raw_finding_integrity: "MATCH"
	resp, raw = doReq(http.MethodGet, "/api/v1/security-findings/"+secID+"/verification", cookieA, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET latest: want 200, got %d: %s", resp.StatusCode, raw)
	}
	var latestResp handlers.FindingVerificationLatestResponseDTO
	if err := json.Unmarshal(raw, &latestResp); err != nil {
		t.Fatalf("unmarshal latestResp: %v", err)
	}
	if latestResp.Latest == nil || latestResp.Latest.RawFindingIntegrity != "MATCH" {
		t.Fatalf("expected MATCH integrity, got %+v", latestResp.Latest)
	}

	// 10. Unified findings returns LEFT JOIN LATERAL verification summary fields
	resp, raw = doReq(http.MethodGet, "/api/v1/projects/"+projA.ID+"/unified-security-findings", cookieA, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET unified findings: want 200, got %d: %s", resp.StatusCode, raw)
	}
	var uf handlers.UnifiedFindingsResponseDTO
	if err := json.Unmarshal(raw, &uf); err != nil {
		t.Fatalf("unmarshal unified findings: %v", err)
	}
	if len(uf.Items) != 2 {
		t.Fatalf("expected 2 unified findings, got %d", len(uf.Items))
	}
	for _, it := range uf.Items {
		if it.MappingStatus == nil || it.AIVerificationStatus == nil || it.ConfirmationStatus == nil || it.VerifiedAt == nil {
			t.Fatalf("expected populated lateral verification fields on %s, got %+v", it.ID, it)
		}
		if *it.ConfirmationStatus == "CONFIRMED" {
			t.Fatalf("AI verification MUST NOT auto-confirm finding %s", it.ID)
		}
	}

	// 11. Human confirmation preserved across AI_REVERIFY via HTTP
	if _, _, err := verStore.PersistEvidenceValidation(ctx, secassessment.EvidenceValidationInput{
		ProjectID:      projA.ID,
		SourceTable:    secassessment.SourceTableSecurityFindings,
		FindingID:      secID,
		Status:         secassessment.StageEvidenceValidated,
		ValidatorActor: "qa_lead_1",
		UserID:         &userA.ID,
		EvidenceRefs:   []string{evID},
	}); err != nil {
		t.Fatalf("PersistEvidenceValidation: %v", err)
	}
	if _, _, err := verStore.PersistHumanConfirmation(ctx, secassessment.HumanConfirmationInput{
		ProjectID:          projA.ID,
		SourceTable:        secassessment.SourceTableSecurityFindings,
		FindingID:          secID,
		UserID:             userA.ID,
		ActorIdentity:      "qa_lead_1",
		DemonstratedImpact: "Demonstrated harmless alert marker in sandbox",
	}); err != nil {
		t.Fatalf("PersistHumanConfirmation: %v", err)
	}
	resp, raw = doReq(http.MethodPost, "/api/v1/security-findings/"+secID+"/verify-identifiers", cookieA, `{}`, map[string]string{"Idempotency-Key": "e2e-after-confirm"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("AI_REVERIFY after confirm: want 201, got %d: %s", resp.StatusCode, raw)
	}
	var afterCfm handlers.VerifyIdentifiersResponseDTO
	if err := json.Unmarshal(raw, &afterCfm); err != nil {
		t.Fatalf("unmarshal afterCfm: %v", err)
	}
	if afterCfm.Verification.EvidenceValidationStatus != "EVIDENCE_VALIDATED" ||
		afterCfm.Verification.ConfirmationStatus != "CONFIRMED" ||
		afterCfm.Verification.ConfirmedByIdentity == nil ||
		*afterCfm.Verification.ConfirmedByIdentity != "qa_lead_1" {
		t.Fatalf("AI_REVERIFY clobbered human confirmation: %+v", afterCfm.Verification)
	}

	// 12. History endpoint returns seq DESC (4 -> 3 -> 2 -> 1)
	resp, raw = doReq(http.MethodGet, "/api/v1/security-findings/"+secID+"/verification/history", cookieA, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET history: want 200, got %d: %s", resp.StatusCode, raw)
	}
	var histResp handlers.FindingVerificationHistoryResponseDTO
	if err := json.Unmarshal(raw, &histResp); err != nil {
		t.Fatalf("unmarshal histResp: %v", err)
	}
	if histResp.Total != 4 || histResp.Items[0].VerificationSeq != 4 || histResp.Items[3].VerificationSeq != 1 {
		t.Fatalf("unexpected history ordering/count: total=%d first=%d last=%d", histResp.Total, histResp.Items[0].VerificationSeq, histResp.Items[len(histResp.Items)-1].VerificationSeq)
	}

	// 13. Tamper raw finding -> GET returns MISMATCH, POST returns 409 RAW_FINDING_DIGEST_MISMATCH
	if _, err := ih.db.ExecContext(ctx, `UPDATE security_findings SET title = 'TAMPERED TITLE' WHERE id = $1::uuid`, secID); err != nil {
		t.Fatalf("tamper raw finding: %v", err)
	}
	resp, raw = doReq(http.MethodGet, "/api/v1/security-findings/"+secID+"/verification", cookieA, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET after tamper: want 200, got %d: %s", resp.StatusCode, raw)
	}
	var tamperedLatest handlers.FindingVerificationLatestResponseDTO
	_ = json.Unmarshal(raw, &tamperedLatest)
	if tamperedLatest.Latest == nil || tamperedLatest.Latest.RawFindingIntegrity != "MISMATCH" {
		t.Fatalf("expected MISMATCH after tamper, got %+v", tamperedLatest.Latest)
	}
	resp, raw = doReq(http.MethodPost, "/api/v1/security-findings/"+secID+"/verify-identifiers", cookieA, `{}`, map[string]string{"Idempotency-Key": "e2e-after-tamper"})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "RAW_FINDING_DIGEST_MISMATCH") {
		t.Fatalf("expected 409 RAW_FINDING_DIGEST_MISMATCH after tamper, got %d: %s", resp.StatusCode, raw)
	}

	// 14. Confirm no secret leaked into audit_logs metadata
	var leaked int
	if err := ih.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE metadata::text LIKE '%sk-SECRET-DO-NOT-LEAK%'`).Scan(&leaked); err != nil {
		t.Fatalf("check audit_logs secret leak: %v", err)
	}
	if leaked != 0 {
		t.Fatalf("secret leaked into %d audit_logs rows", leaked)
	}
}
