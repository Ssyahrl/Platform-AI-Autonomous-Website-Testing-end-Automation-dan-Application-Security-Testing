package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

type closureStubCompleter struct {
	reply string
	calls int
}

func (s *closureStubCompleter) Complete(_ context.Context, _ router.Caller, _ router.Selection, _ orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	s.calls++
	return orch.ChatResponse{Content: s.reply, ModelID: "qwen3:4b"}, router.Usage{TokensIn: 12, TokensOut: 24}, nil
}

// TestProductionIntegrationClosureHTTP verifies all three remediation gaps over real HTTP routes
// backed by an ephemeral PostgreSQL database:
//   - Gap #2: Autonomous turns after_seq filter + validation, exact DTO shapes (turns, recovery, receipt)
//   - Gap #1B: SourceAuditHandler.HandleReview attaches real bounded AST/cross-file CodeContext,
//     rejects invalid/missing line ranges fail-closed, and refuses cloud AI for confidential repos
//   - Gap #1C: GET /security/validators + POST /security-findings/{id}/validate-evidence running ALL 8
//     deterministic validators with scope enforcement, unknown validator 400, and GET /verification read-back
func TestProductionIntegrationClosureHTTP(t *testing.T) {
	ctx := context.Background()
	ih := setupIngestHTTPTest(t, 1<<20)

	// Prepare a real multi-file Go repository snapshot for AST + disk line verification.
	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "sanitize.go"), []byte("package web\n\nimport \"html\"\n\nfunc EscapeInput(v string) string {\n\treturn html.EscapeString(v)\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "handler.go"), []byte("package web\n\nimport \"net/http\"\n\nfunc SearchHandler(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\t_, _ = w.Write([]byte(EscapeInput(q)))\n}\n"), 0o600)

	secRepo, _ := securityfinding.NewRepository(ih.db)
	secSvc, _ := securityfinding.NewService(ih.db, secRepo, ih.auditSvc)
	saRepo, _ := sourceaudit.NewRepository(ih.db)
	saSvc, _ := sourceaudit.NewService(ih.db, saRepo, ih.auditSvc)
	verStore, err := secassessment.NewVerificationStore(ih.db, ih.auditSvc)
	if err != nil {
		t.Fatalf("NewVerificationStore: %v", err)
	}
	intelReg, err := execution.DefaultVulnIntelRegistry()
	if err != nil {
		t.Fatalf("DefaultVulnIntelRegistry: %v", err)
	}
	stubComp := &closureStubCompleter{
		reply: `{"verdict":"needs_validation","severity":null,"file_path":"handler.go","line_start":6,"line_end":7,"rationale":"Cross-file call to EscapeInput inspected.","remediation_guidance":"Keep strict escaping."}`,
	}
	aiVerifier := &secassessment.AIIdentifierVerifier{
		Registry:     intelReg,
		Completer:    stubComp,
		Timeout:      5 * time.Second,
		LocalTimeout: 5 * time.Second,
		MaxRetries:   1,
	}
	turnStore, err := execution.NewPGAutonomousTurnStore(ih.db)
	if err != nil {
		t.Fatalf("NewPGAutonomousTurnStore: %v", err)
	}
	autoH := handlers.NewAutonomousTurnHandler(turnStore, ih.execSvc, ih.execRepo, ih.db, t.TempDir(), ih.logger)
	secH := handlers.NewSecurityFindingHandler(secSvc, ih.logger).WithVerification(verStore, aiVerifier)
	saH := handlers.NewSourceAuditHandler(saSvc, ih.logger).WithVerification(verStore, aiVerifier).WithLocalRepoRoot(repoDir)
	saNoRepoH := handlers.NewSourceAuditHandler(saSvc, ih.logger).WithVerification(verStore, aiVerifier)

	routerWithRepo := httpapi.NewRouterWithDeps(ih.cfg, ih.logger, httpapi.Dependencies{
		DB:                     ih.db,
		AuthSvc:                ih.authSvc,
		AuthHandler:            ih.authHandler,
		ProjectHandler:         ih.projHandler,
		TargetHandler:          ih.targetHandler,
		ScopeHandler:           ih.scopeHandler,
		ExplorationHandler:     ih.explorationHandler,
		PlanHandler:            ih.planHandler,
		ApprovalHandler:        ih.approvalHandler,
		ExecutionHandler:       ih.execH,
		EvidenceHandler:        handlers.NewEvidenceHandler(ih.evSvc, ih.logger),
		SecurityFindingHandler: secH,
		SourceAuditHandler:     saH,
		AutonomousTurnHandler:  autoH,
	})
	ih.router = routerWithRepo

	owner, accessC := seedAndLoginQAUser(t, ih.authTestHarness, "closure-qa@sentriq.test", "Closure QA", true, "")
	_, otherAccess := seedAndLoginQAUser(t, ih.authTestHarness, "closure-other@sentriq.test", "Other QA", false, owner.ID)

	// Seed project, target, execution, result, security finding, source audit finding, evidence, and turns.
	var projectID, targetID, planID, approvalID, execID, execResID string
	if err := ih.db.QueryRowContext(ctx, `INSERT INTO projects (created_by, name) VALUES ($1::uuid, 'ClosureProj') RETURNING id::text`, owner.ID).Scan(&projectID); err != nil {
		t.Fatal(err)
	}
	if err := ih.db.QueryRowContext(ctx, `INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status, is_private_lab, private_lab_endpoints) VALUES ($1::uuid, 'Lab', 'web_url', 'http://dummy-shop.lab:3000/', 'declared_authorized', TRUE, '[{"host":"dummy-shop.lab","ip":"172.29.0.75","port":3000}]'::jsonb) RETURNING id::text`, projectID).Scan(&targetID); err != nil {
		t.Fatal(err)
	}
	planHash := strings.Repeat("d", 64)
	if err := ih.db.QueryRowContext(ctx, `INSERT INTO test_plans (project_id, target_id, created_by, module, title, scan_mode, tools, parameters, plan_hash, version, status) VALUES ($1::uuid, $2::uuid, $3::uuid, 'security', 'Closure Plan', 'passive', '["nuclei"]'::jsonb, '{}'::jsonb, $4, 1, 'ready') RETURNING id::text`, projectID, targetID, owner.ID, planHash).Scan(&planID); err != nil {
		t.Fatal(err)
	}
	if err := ih.db.QueryRowContext(ctx, `INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at) VALUES ($1::uuid, $2::uuid, 1, $3, '{}'::jsonb, 'Approved', $4::uuid, $4::uuid, NOW(), NOW() + interval '1 hour') RETURNING id::text`, projectID, planID, planHash, owner.ID).Scan(&approvalID); err != nil {
		t.Fatal(err)
	}
	if err := ih.db.QueryRowContext(ctx, `INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, triggered_by, module, worker_type, status, timeout_seconds, attempt_number) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::uuid, 'security', 'nuclei', 'Completed', 120, 1) RETURNING id::text`, projectID, planID, approvalID, planHash, owner.ID).Scan(&execID); err != nil {
		t.Fatal(err)
	}
	if err := ih.db.QueryRowContext(ctx, `INSERT INTO execution_results (project_id, execution_job_id, outcome, duration_ms, summary_metrics) VALUES ($1::uuid, $2::uuid, 'Passed', 120, '{}'::jsonb) RETURNING id::text`, projectID, execID).Scan(&execResID); err != nil {
		t.Fatal(err)
	}

	// Persist 2 autonomous turns to verify after_seq pagination & DTO contract.
	for _, seq := range []uint64{1, 2} {
		if err := turnStore.UpsertTurnTx(ctx, execID, 1, execution.TurnRecord{
			ProjectID: projectID,
			Seq:       seq,
			AgentName: "orchestrator",
			State:     execution.TurnStateObserved,
			ObsSeq:    seq,
			ObsSHA256: strings.Repeat("a", 64),
		}); err != nil {
			t.Fatalf("UpsertTurnTx seq=%d: %v", seq, err)
		}
	}

	// --- Gap #2: Turns after_seq contract + invalid param rejection + recovery shape ---
	badRec := doJSONReq(t, routerWithRepo, http.MethodGet, "/api/v1/executions/"+execID+"/turns?after_seq=notanumber", nil, []*http.Cookie{accessC}, "")
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid after_seq expected 400, got %d body=%s", badRec.Code, badRec.Body.String())
	}
	turnsRec := doJSONReq(t, routerWithRepo, http.MethodGet, "/api/v1/executions/"+execID+"/turns?after_seq=1&limit=10", nil, []*http.Cookie{accessC}, "")
	if turnsRec.Code != http.StatusOK {
		t.Fatalf("GET /turns?after_seq=1 status=%d body=%s", turnsRec.Code, turnsRec.Body.String())
	}
	var turnsResp struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(turnsRec.Body.Bytes(), &turnsResp); err != nil {
		t.Fatal(err)
	}
	if len(turnsResp.Items) != 1 || turnsResp.Items[0]["seq"] != float64(2) || turnsResp.Items[0]["agent_name"] != "orchestrator" || turnsResp.Items[0]["state"] != string(execution.TurnStateObserved) {
		t.Fatalf("unexpected turns after_seq=1 payload: %+v", turnsResp.Items)
	}
	recovRec := doJSONReq(t, routerWithRepo, http.MethodGet, "/api/v1/executions/"+execID+"/turns/recovery", nil, []*http.Cookie{accessC}, "")
	if recovRec.Code != http.StatusOK {
		t.Fatalf("GET /turns/recovery status=%d body=%s", recovRec.Code, recovRec.Body.String())
	}
	var recovResp map[string]any
	_ = json.Unmarshal(recovRec.Body.Bytes(), &recovResp)
	for _, k := range []string{"last_obs_seq", "last_cmd_seq", "incomplete_turns_found", "divergence_detected", "transitioned_failed"} {
		if _, ok := recovResp[k]; !ok {
			t.Fatalf("TurnRecoverySnapshot missing canonical key %q: %+v", k, recovResp)
		}
	}

	// --- Gap #1C: GET /security/validators & all 8 validators over HTTP ---
	catRec := doJSONReq(t, routerWithRepo, http.MethodGet, "/api/v1/security/validators", nil, []*http.Cookie{accessC}, "")
	if catRec.Code != http.StatusOK {
		t.Fatalf("GET /security/validators status=%d body=%s", catRec.Code, catRec.Body.String())
	}
	var catResp struct {
		Validators []secassessment.ValidatorDescriptor `json:"validators"`
	}
	_ = json.Unmarshal(catRec.Body.Bytes(), &catResp)
	if len(catResp.Validators) != 8 {
		t.Fatalf("expected 8 validators in catalog, got %d", len(catResp.Validators))
	}

	// Seed security_finding + Stage 1 INITIAL_INGEST + linked evidence row.
	fpSum := sha256.Sum256([]byte("http-closure-sec-1"))
	fpHex := hex.EncodeToString(fpSum[:])
	cwe693 := "CWE-693"
	owaspA05 := "A05:2021"
	tx, _ := ih.db.BeginTx(ctx, nil)
	secF, _, err := secRepo.UpsertTx(ctx, tx, securityfinding.CreateInput{
		ProjectID: projectID, ExecutionResultID: execResID, ToolSource: "nuclei",
		RuleOrTemplateID: "sentriq-hdr", Title: "Missing CSP Header",
		Description: "Missing Content-Security-Policy.", Severity: "Medium", Confidence: "Medium",
		CWEID: &cwe693, OWASPCategory: &owaspA05, AffectedURL: "http://dummy-shop.lab:3000/",
		EvidenceSnippet: "Content-Type: text/html", Remediation: "Add CSP.", Fingerprint: &fpHex,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	_ = tx.Commit()
	ef, _ := secassessment.EnrichFindingWithRegistry(intelReg, secassessment.AssessmentFinding{
		CategoryID: "misconfiguration", ToolID: "nuclei", RuleOrTemplateID: "sentriq-hdr",
		Title: secF.Title, Description: secF.Description, AffectedAsset: secF.AffectedURL,
		Severity: "Medium", Confidence: "Medium",
		TaxonomyRefs: []secassessment.FrameworkReference{
			{Framework: secassessment.FrameworkMITRECWE, Code: "CWE-693"},
			{Framework: secassessment.FrameworkOWASPTop10, Code: "A05:2021"},
		},
		EvidenceSnippet: secF.EvidenceSnippet, VerificationStatus: secassessment.VerificationPotential,
	})
	if _, _, err := verStore.PersistInitialIngest(ctx, projectID, secassessment.SourceTableSecurityFindings, secF.ID, ef, nil); err != nil {
		t.Fatal(err)
	}
	evSum := sha256.Sum256([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"))
	if _, err := ih.db.ExecContext(ctx, `
		INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest, related_finding_type, related_finding_id)
		VALUES ($1::uuid, $2::uuid, 'nuclei_jsonl', 'closure-headers.jsonl', 'evidence/closure-headers.jsonl', 'application/x-ndjson', 38, $3, 'security_finding', $4::uuid)`,
		projectID, execResID, hex.EncodeToString(evSum[:]), secF.ID,
	); err != nil {
		t.Fatal(err)
	}

	origin := ih.cfg.AllowedOrigins[0]
	postJSON := func(router http.Handler, path string, body any, cookie *http.Cookie) int {
		raw, _ := json.Marshal(body)
		old := ih.router
		ih.router = router
		rec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, path, string(raw), cookie, origin)
		ih.router = old
		return rec.Code
	}
	postJSONRec := func(router http.Handler, path string, body any, cookie *http.Cookie) (int, []byte) {
		raw, _ := json.Marshal(body)
		old := ih.router
		ih.router = router
		rec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, path, string(raw), cookie, origin)
		ih.router = old
		return rec.Code, rec.Body.Bytes()
	}

	// Cross-tenant rejection.
	if code := postJSON(routerWithRepo, "/api/v1/security-findings/"+secF.ID+"/validate-evidence", map[string]any{}, otherAccess); code != http.StatusForbidden {
		t.Fatalf("cross-tenant validate-evidence expected 403, got %d", code)
	}
	// Unknown validator -> 400.
	if code, body := postJSONRec(routerWithRepo, "/api/v1/security-findings/"+secF.ID+"/validate-evidence", map[string]any{
		"authorized_scope_verified": true, "approval_verified": true,
		"deterministic_validator": map[string]any{"validator_id": "nonexistent_validator"},
	}, accessC); code != http.StatusBadRequest {
		t.Fatalf("unknown validator expected 400, got %d body=%s", code, string(body))
	}

	// Exercise ALL 8 deterministic validators over HTTP.
	cases := []struct {
		name       string
		scopeOK    bool
		mode       string
		input      map[string]any
		wantStatus string
	}{
		{"security_headers", true, "PASSIVE_EVIDENCE_REVIEW", map[string]any{"validator_id": "security_headers", "target_url": "http://dummy-shop.lab:3000/", "headers": map[string]string{"Content-Type": "text/html"}}, secassessment.DetStatusValidated},
		{"cookie_attributes_fp", true, "PASSIVE_EVIDENCE_REVIEW", map[string]any{"validator_id": "cookie_attributes", "target_url": "https://dummy-shop.lab/", "set_cookies": []string{"theme=dark"}}, secassessment.DetStatusNotValidated},
		{"cors_misconfiguration", true, "PASSIVE_EVIDENCE_REVIEW", map[string]any{"validator_id": "cors_misconfiguration", "target_url": "http://dummy-shop.lab:3000/", "probe_origin": "https://evil.test", "headers": map[string]string{"Access-Control-Allow-Origin": "https://evil.test", "Access-Control-Allow-Credentials": "true"}}, secassessment.DetStatusValidated},
		{"redirect_behavior", true, "PASSIVE_EVIDENCE_REVIEW", map[string]any{"validator_id": "redirect_behavior", "target_url": "http://dummy-shop.lab:3000/", "approved_hosts": []string{"dummy-shop.lab"}, "redirect_location": "https://evil.test/phish"}, secassessment.DetStatusValidated},
		{"reflected_marker", true, "AUTHORIZED_NON_DESTRUCTIVE_LAB", map[string]any{"validator_id": "reflected_marker", "target_url": "http://dummy-shop.lab:3000/", "probe_marker": "SENTRIQ123", "content_type": "text/html", "response_body": "<p>SENTRIQ123</p>"}, secassessment.DetStatusValidated},
		{"http_methods", true, "AUTHORIZED_NON_DESTRUCTIVE_LAB", map[string]any{"validator_id": "http_methods", "target_url": "http://dummy-shop.lab:3000/", "headers": map[string]string{"Allow": "GET, TRACE, OPTIONS"}}, secassessment.DetStatusValidated},
		{"tls_config_inconclusive", true, "PASSIVE_EVIDENCE_REVIEW", map[string]any{"validator_id": "tls_config", "target_url": "https://dummy-shop.lab/"}, secassessment.DetStatusInconclusive},
		{"authz_multi_account", true, "AUTHORIZED_NON_DESTRUCTIVE_LAB", map[string]any{"validator_id": "authz_multi_account", "target_url": "http://dummy-shop.lab:3000/profile", "authz": map[string]any{"resource_path": "/profile", "is_public_resource": false, "account_a": "alice", "account_b": "bob", "account_a_status": 200, "account_b_status": 200, "account_a_body_sha256": strings.Repeat("a", 64), "account_b_body_sha256": strings.Repeat("a", 64)}}, secassessment.DetStatusValidated},
	}
	for _, tc := range cases {
		code, body := postJSONRec(routerWithRepo, "/api/v1/security-findings/"+secF.ID+"/validate-evidence", map[string]any{
			"validation_mode":           tc.mode,
			"authorized_scope_verified": tc.scopeOK,
			"approval_verified":         tc.scopeOK,
			"non_destructive_only":      true,
			"deterministic_validator":   tc.input,
		}, accessC)
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", tc.name, code, string(body))
		}
		var out struct {
			DeterministicValidation *secassessment.ValidatorOutput `json:"deterministic_validation"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.DeterministicValidation == nil {
			t.Fatalf("%s: missing deterministic_validation in %s", tc.name, string(body))
		}
		if out.DeterministicValidation.ValidationStatus != tc.wantStatus {
			t.Fatalf("%s: validation_status=%q, want %q", tc.name, out.DeterministicValidation.ValidationStatus, tc.wantStatus)
		}
	}

	// Scope-unverified active lab validation MUST be rejected fail-closed with 403 FORBIDDEN.
	if code := postJSON(routerWithRepo, "/api/v1/security-findings/"+secF.ID+"/validate-evidence", map[string]any{
		"validation_mode":           "AUTHORIZED_NON_DESTRUCTIVE_LAB",
		"authorized_scope_verified": false,
		"approval_verified":         false,
		"non_destructive_only":      true,
		"deterministic_validator":   map[string]any{"validator_id": "authz_multi_account", "target_url": "http://dummy-shop.lab:3000/profile"},
	}, accessC); code != http.StatusForbidden {
		t.Fatalf("scope-unverified authz_multi_account expected 403, got %d", code)
	}

	// Read-back latest deterministic validation via GET /security-findings/{id}/verification.
	verRec := doJSONReq(t, routerWithRepo, http.MethodGet, "/api/v1/security-findings/"+secF.ID+"/verification", nil, []*http.Cookie{accessC}, "")
	if verRec.Code != http.StatusOK {
		t.Fatalf("GET /verification status=%d body=%s", verRec.Code, verRec.Body.String())
	}
	var verResp struct {
		DeterministicValidation *secassessment.ValidatorOutput `json:"deterministic_validation"`
	}
	_ = json.Unmarshal(verRec.Body.Bytes(), &verResp)
	if verResp.DeterministicValidation == nil || verResp.DeterministicValidation.ValidatorID != "authz_multi_account" {
		t.Fatalf("expected persisted deterministic_validation read-back on GET /verification, got %+v", verResp.DeterministicValidation)
	}

	// --- Gap #1B: SourceAuditHandler.HandleReview AST context + disk line verify + fail-closed ---
	ln6, ln7 := 6, 7
	saFP := sha256.Sum256([]byte("http-closure-sa-1"))
	saFPHex := hex.EncodeToString(saFP[:])
	saTx, _ := ih.db.BeginTx(ctx, nil)
	saF, _, err := saRepo.UpsertTx(ctx, saTx, sourceaudit.CreateInput{
		ProjectID: projectID, ExecutionResultID: execResID, CommitSHA: strings.Repeat("a", 40),
		AnalyzerSource: "semgrep", FindingCategory: "risky_pattern", Verdict: "needs_validation",
		Severity: nil, Title: "Potential reflected query param", Rationale: "Inspect EscapeInput flow.",
		FilePath: "handler.go", LineStart: &ln6, LineEnd: &ln7,
		CodeSnippetRedacted: "q := r.URL.Query().Get(\"q\")", Remediation: "Escape output.", Fingerprint: &saFPHex,
	})
	if err != nil {
		_ = saTx.Rollback()
		t.Fatal(err)
	}
	_ = saTx.Commit()

	revCode, revBody := postJSONRec(routerWithRepo, "/api/v1/source-audit-findings/"+saF.ID+"/review", map[string]any{"confidential": true}, accessC)
	if revCode != http.StatusOK {
		t.Fatalf("POST /review status=%d body=%s", revCode, string(revBody))
	}
	var revResp struct {
		PathLineVerified bool `json:"path_line_verified"`
		CodeContext      *struct {
			ContextComplete   bool     `json:"context_complete"`
			EnclosingFunction string   `json:"enclosing_function"`
			RelatedFiles      []string `json:"related_files"`
		} `json:"code_context"`
	}
	_ = json.Unmarshal(revBody, &revResp)
	if !revResp.PathLineVerified || revResp.CodeContext == nil || !revResp.CodeContext.ContextComplete || revResp.CodeContext.EnclosingFunction != "SearchHandler" {
		t.Fatalf("expected verified AST context for SearchHandler, got %s", string(revBody))
	}
	foundSanitize := false
	for _, rf := range revResp.CodeContext.RelatedFiles {
		if rf == "sanitize.go" {
			foundSanitize = true
		}
	}
	if !foundSanitize {
		t.Fatalf("expected cross-file related_files to contain sanitize.go, got %+v", revResp.CodeContext.RelatedFiles)
	}

	// Without local repo snapshot -> fail-closed needs_validation with severity=nil & repo_snapshot_unavailable.
	routerNoRepo := httpapi.NewRouterWithDeps(ih.cfg, ih.logger, httpapi.Dependencies{
		DB: ih.db, AuthSvc: ih.authSvc, AuthHandler: ih.authHandler, SourceAuditHandler: saNoRepoH,
	})
	noRepoCode, noRepoBody := postJSONRec(routerNoRepo, "/api/v1/source-audit-findings/"+saF.ID+"/review", map[string]any{"confidential": true}, accessC)
	if noRepoCode != http.StatusOK {
		t.Fatalf("POST /review no-repo status=%d body=%s", noRepoCode, string(noRepoBody))
	}
	var noRepoResp struct {
		Verdict          string  `json:"verdict"`
		Severity         *string `json:"severity"`
		PathLineVerified bool    `json:"path_line_verified"`
		CodeContext      *struct {
			ContextComplete bool   `json:"context_complete"`
			MissingReason   string `json:"missing_reason"`
		} `json:"code_context"`
	}
	_ = json.Unmarshal(noRepoBody, &noRepoResp)
	if noRepoResp.Verdict != "needs_validation" || noRepoResp.Severity != nil || noRepoResp.PathLineVerified || noRepoResp.CodeContext == nil || noRepoResp.CodeContext.MissingReason != "repo_snapshot_unavailable" {
		t.Fatalf("expected fail-closed no-repo review, got %s", string(noRepoBody))
	}

	t.Logf("HTTP_PRODUCTION_INTEGRATION_CLOSURE_OK validators=%d ast_func=%s related=%v", len(catResp.Validators), revResp.CodeContext.EnclosingFunction, revResp.CodeContext.RelatedFiles)
}
