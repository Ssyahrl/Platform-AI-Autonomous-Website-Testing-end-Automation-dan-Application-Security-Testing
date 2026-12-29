package execution_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auth"
	"github.com/sentriq/sentriq/apps/api/internal/config"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/report"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	"github.com/sentriq/sentriq/apps/api/internal/user"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

type realE2EStubCompleter struct{}

func (realE2EStubCompleter) Complete(_ context.Context, _ router.Caller, _ router.Selection, _ orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	return orch.ChatResponse{
		Content: `{"verdict":"needs_validation","severity":null,"file_path":"handler.go","line_start":6,"line_end":7,"rationale":"Cross-file call to EscapeInput inspected.","remediation_guidance":"Maintain strict HTML escaping."}`,
		ModelID: "qwen3:4b",
	}, router.Usage{TokensIn: 10, TokensOut: 20}, nil
}

// TestSENTRIQRealProductionMultiModuleE2E exercises the ACTUAL pinned SENTRIQ Docker worker images
// (dummy-web-app, automation-playwright, security-nuclei, source-audit, egress-proxy) together with
// the REAL HTTP API router (auth cookies, CSRF Origin, ownership middleware), REAL ingestion pipelines
// (zero manual finding/evidence inserts, zero synthetic shell scripts), host-side offline SCA,
// bounded AST cross-file context, deterministic Stage 3 validation over HTTP, autonomous turns API,
// DB-grounded reporting, failure preservation, and audit hash-chain verification.
func TestSENTRIQRealProductionMultiModuleE2E(t *testing.T) {
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}

	h := setupExecutionHarness(t)
	realRT := requireOrchestratorDockerSetupForDB(t, h.db)
	_, _, blobStore, evRepo := setupIngestionService(t, h)
	evSvc, err := evidence.NewService(evRepo, blobStore, h.auditSvc)
	if err != nil {
		t.Fatalf("evidence.NewService: %v", err)
	}

	labIP := allocateUnusedLabIP(t)
	_ = startRealDummyWebAppContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 360*time.Second)
	defer cancel()

	// Prepare real multi-file Go+Python fixture repository for Source Audit worker + SCA + AST review.
	fixtureRepo := t.TempDir()
	commitSHA := strings.Repeat("e", 40)
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	repoFiles := map[string]string{
		"go.mod":      "module example.com/reale2e\n\ngo 1.23\n\nrequire golang.org/x/crypto v0.25.0\n",
		"sanitize.go": "package web\n\nimport \"html\"\n\nfunc EscapeInput(v string) string {\n\treturn html.EscapeString(v)\n}\n",
		"handler.go":  "package web\n\nimport \"net/http\"\n\nfunc SearchHandler(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\t_, _ = w.Write([]byte(EscapeInput(q)))\n}\n",
		"config.py":   "AWS_ACCESS_KEY_ID = \"" + fakeAWSKey + "\"\n",
		"app.py":      "def run(x):\n    return eval(x)\n",
	}
	for name, content := range repoFiles {
		if err := os.WriteFile(filepath.Join(fixtureRepo, name), []byte(content), 0o640); err != nil {
			t.Fatalf("write fixture %s: %v", name, err)
		}
	}

	// 1. Real Playwright v1.2 DOM/AX discovery worker -> real inventory + receipt (no synthetic script).
	expBundle := seedApprovedExplorationPlan(t, ctx, h, "real-e2e-pw")
	expBundle = configureReadOnlyV12Plan(
		t, ctx, h, expBundle,
		"http://dummy-shop.lab:3000/",
		[]map[string]any{{"host": "dummy-shop.lab", "ip": labIP, "port": 3000}},
		[]string{"dummy-shop.lab:3000"},
		2, 25,
		map[string]any{
			"timeout_seconds": float64(120),
			"discovery_mode":  "comprehensive_dom_ax",
			"auth_context":    "public",
			"discovery_budget": map[string]any{
				"max_pages":                  float64(8),
				"max_elements_per_page":      float64(100),
				"max_total_elements":         float64(500),
				"max_ui_expansions_per_page": float64(3),
			},
		},
	)
	pwJob, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: expBundle.UserID}, expBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval playwright: %v", err)
	}
	mgrPW := newV12DockerManager(t, realRT, h)
	if n, err := mgrPW.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce playwright = (%d, %v)", n, err)
	}
	donePW := waitForJobStatus(t, h.execSvc, pwJob.ID, execution.StatusCompleted, execution.StatusFailed, execution.StatusTimedOut)
	mgrPW.Wait()
	if donePW.Status != execution.StatusCompleted || !donePW.TargetContacted {
		t.Fatalf("real Playwright discovery failed: %+v", donePW)
	}

	var expID string
	if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM explorations WHERE execution_job_id = $1::uuid`, pwJob.ID).Scan(&expID); err != nil {
		t.Fatalf("lookup exploration row: %v", err)
	}

	// 2. Real Nuclei passive DAST worker -> real security_findings + nuclei_jsonl evidence.
	seedURLs := execution.BuildZAPSeedURLsFromInventory([]exploration.DiscoveredPage{
		{CanonicalURL: "http://dummy-shop.lab:3000/", ScopeStatus: "IN_SCOPE"},
		{CanonicalURL: "http://dummy-shop.lab:3000/login", ScopeStatus: "IN_SCOPE"},
	}, 20)
	nucBundle, nucJob := seedPassiveNucleiJob(t, ctx, h, "real-e2e-nuc", labIP, map[string]any{
		"timeout_seconds": float64(120),
		"scan_mode":       plan.ScanModePassive,
		"seed_urls":       seedURLs,
		"concurrency":     float64(2),
	})
	mgrNuc := newNucleiDockerManager(t, realRT, h)
	if n, err := mgrNuc.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce nuclei = (%d, %v)", n, err)
	}
	doneNuc := waitForJobStatus(t, h.execSvc, nucJob.ID, execution.StatusCompleted, execution.StatusFailed, execution.StatusTimedOut)
	mgrNuc.Wait()
	if doneNuc.Status != execution.StatusCompleted || !doneNuc.TargetContacted {
		t.Fatalf("real Nuclei passive worker failed: %+v", doneNuc)
	}

	// 3. Real Source Audit worker (NetworkNone, /work/repo:ro) -> real Gitleaks + Semgrep + host SCA + host AST!
	populateRepo := func(_ context.Context, req execution.GitHubAcquireRequest, _ *execution.JobSpecRepoLimits) (execution.GitHubAcquireResult, error) {
		if err := os.MkdirAll(req.DestDir, 0o750); err != nil {
			return execution.GitHubAcquireResult{}, err
		}
		var totalBytes int64
		for name, content := range repoFiles {
			if err := os.WriteFile(filepath.Join(req.DestDir, name), []byte(content), 0o640); err != nil {
				return execution.GitHubAcquireResult{}, err
			}
			totalBytes += int64(len(content))
		}
		return execution.GitHubAcquireResult{
			Owner: "sentriq-lab", Repo: "real-e2e-repo", CommitOrRef: commitSHA,
			ArchiveSHA256: strings.Repeat("b", 64), ArchiveBytes: totalBytes,
			ExtractedFiles: len(repoFiles), ExtractedBytes: totalBytes, RepoDir: req.DestDir,
		}, nil
	}
	saBundle, saJob := seedApprovedSourceAuditJob(t, ctx, h, "real-e2e-sa", commitSHA, 120)
	spySA := &spyExecRuntime{ExecIsolationRuntime: realRT}
	mgrSA, _ := newSourceAuditDockerManager(t, spySA, h, e2eSourceAuditImage, populateRepo, nil)
	if n, err := mgrSA.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce source-audit = (%d, %v)", n, err)
	}
	doneSA := waitForJobStatus(t, h.execSvc, saJob.ID, execution.StatusCompleted, execution.StatusFailed, execution.StatusTimedOut)
	mgrSA.Wait()
	if doneSA.Status != execution.StatusCompleted {
		t.Fatalf("real source-audit worker failed: %+v", doneSA)
	}
	if spySA.proxyLaunches.Load() != 0 || spySA.lastWorkerSpec.Security.NetworkMode != runtime.NetworkNone {
		t.Fatalf("source-audit isolation violated: proxy=%d net=%s", spySA.proxyLaunches.Load(), spySA.lastWorkerSpec.Security.NetworkMode)
	}

	// 4. Real failure preservation via digest mismatch (never masked as Completed).
	_, badJob := seedApprovedSourceAuditJob(t, ctx, h, "real-e2e-fail", commitSHA, 60)
	spyBad := &spyExecRuntime{ExecIsolationRuntime: realRT}
	mgrBad, _ := newSourceAuditDockerManager(t, spyBad, h, "sentriq/source-audit:0.1.0@sha256:"+strings.Repeat("0", 64), populateRepo, nil)
	_, _ = mgrBad.StepOnce(ctx)
	doneBad := waitForJobStatus(t, h.execSvc, badJob.ID, execution.StatusFailed, execution.StatusCompleted)
	mgrBad.Wait()
	if doneBad.Status != execution.StatusFailed || spyBad.sawCreate {
		t.Fatalf("expected failed digest mismatch preserved, got status=%s sawCreate=%v", doneBad.Status, spyBad.sawCreate)
	}

	// 5. Boot REAL HTTP API server with auth cookies, CSRF Origin, ownership middleware, and test all API paths!
	userRepo, _ := user.NewRepository(h.db)
	tm, _ := auth.NewTokenManager([]byte(strings.Repeat("s", 40)))
	authSvc, _ := auth.NewService(h.db, userRepo, h.auditSvc, tm)
	secRepo, _ := securityfinding.NewRepository(h.db)
	secSvc, _ := securityfinding.NewService(h.db, secRepo, h.auditSvc)
	saRepo, _ := sourceaudit.NewRepository(h.db)
	saSvc, _ := sourceaudit.NewService(h.db, saRepo, h.auditSvc)
	projRepo, _ := project.NewRepository(h.db)
	projSvc, _ := project.NewService(h.db, projRepo, h.auditSvc)
	repRepo, _ := report.NewRepository(h.db)
	repSvc, _ := report.NewService(h.db, repRepo, h.auditSvc)
	expRepo, _ := exploration.NewRepository(h.db)
	expSvc, _ := exploration.NewService(expRepo)
	verStore, _ := secassessment.NewVerificationStore(h.db, h.auditSvc)
	intelReg, _ := execution.DefaultVulnIntelRegistry()
	aiVerifier := &secassessment.AIIdentifierVerifier{
		Registry: intelReg, Completer: realE2EStubCompleter{},
		Timeout: 5 * time.Second, LocalTimeout: 5 * time.Second, MaxRetries: 1,
	}
	turnStore, _ := execution.NewPGAutonomousTurnStore(h.db)
	origin := "http://127.0.0.1:5173"
	cfg := config.Config{
		Env:            "test",
		AllowedOrigins: []string{origin},
		RequestTimeout: 15 * time.Second,
	}
	r := httpapi.NewRouterWithDeps(cfg, nil, httpapi.Dependencies{
		DB:                     h.db,
		AuthSvc:                authSvc,
		ProjectHandler:         handlers.NewProjectHandler(projSvc, nil),
		ExplorationHandler:     handlers.NewExplorationHandler(expSvc, nil),
		ExecutionHandler:       handlers.NewExecutionHandler(h.execSvc, nil),
		EvidenceHandler:        handlers.NewEvidenceHandler(evSvc, nil),
		SecurityFindingHandler: handlers.NewSecurityFindingHandler(secSvc, nil).WithVerification(verStore, aiVerifier),
		SourceAuditHandler:     handlers.NewSourceAuditHandler(saSvc, nil).WithVerification(verStore, aiVerifier).WithLocalRepoRoot(fixtureRepo),
		ReportHandler:          handlers.NewReportHandler(repSvc, nil),
		AutonomousTurnHandler:  handlers.NewAutonomousTurnHandler(turnStore, h.execSvc, h.execRepo, h.db, t.TempDir(), nil),
	})
	ts := httptest.NewServer(r)
	defer ts.Close()

	mintCookie := func(userID string) *http.Cookie {
		tok, err := tm.MintAccessToken(userID, "qa_engineer", 1, time.Now().UTC())
		if err != nil {
			t.Fatalf("MintAccessToken(%s): %v", userID, err)
		}
		return &http.Cookie{Name: httpx.AccessTokenCookieName, Value: tok}
	}
	httpCall := func(method, path string, cookie *http.Cookie, body any) (int, []byte) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, rd)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	expCookie := mintCookie(expBundle.UserID)
	nucCookie := mintCookie(nucBundle.UserID)
	saCookie := mintCookie(saBundle.UserID)

	// 5a. Inventory receipt (sha256_digest) + links over HTTP.
	rcptCode, rcptBody := httpCall(http.MethodGet, "/api/v1/explorations/"+expID+"/inventory/receipt", expCookie, nil)
	if rcptCode != http.StatusOK || !strings.Contains(string(rcptBody), `"sha256_digest"`) {
		t.Fatalf("GET /inventory/receipt expected 200 with sha256_digest, got %d %s", rcptCode, string(rcptBody))
	}
	if code, _ := httpCall(http.MethodGet, "/api/v1/explorations/"+expID+"/inventory/links", expCookie, nil); code != http.StatusOK {
		t.Fatalf("GET /inventory/links expected 200, got %d", code)
	}

	// 5b. Autonomous turns & recovery contract over HTTP.
	if code, body := httpCall(http.MethodGet, "/api/v1/executions/"+pwJob.ID+"/turns?after_seq=0", expCookie, nil); code != http.StatusOK {
		t.Fatalf("GET /turns?after_seq=0 expected 200, got %d %s", code, string(body))
	}
	if code, body := httpCall(http.MethodGet, "/api/v1/executions/"+pwJob.ID+"/turns/recovery", expCookie, nil); code != http.StatusOK || !strings.Contains(string(body), `"last_obs_seq"`) {
		t.Fatalf("GET /turns/recovery expected 200 with last_obs_seq, got %d %s", code, string(body))
	}

	// 5c. Fetch real Nuclei finding & real evidence, link via HTTP, validate deterministically via HTTP, and read back!
	var nucResID, nucEvID, nucFindingID string
	_ = h.db.QueryRowContext(ctx, `SELECT id::text FROM execution_results WHERE execution_job_id = $1::uuid`, nucJob.ID).Scan(&nucResID)
	_ = h.db.QueryRowContext(ctx, `SELECT id::text FROM evidence WHERE execution_result_id = $1::uuid AND evidence_type = 'nuclei_jsonl' LIMIT 1`, nucResID).Scan(&nucEvID)
	if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM security_findings WHERE execution_result_id = $1::uuid LIMIT 1`, nucResID).Scan(&nucFindingID); err != nil {
		t.Fatalf("expected real Nuclei security_finding in DB: %v", err)
	}
	if code, body := httpCall(http.MethodPost, "/api/v1/evidence/"+nucEvID+"/link", nucCookie, map[string]any{
		"related_finding_type": "security_finding", "related_finding_id": nucFindingID,
	}); code != http.StatusOK {
		t.Fatalf("POST /evidence/{id}/link expected 200, got %d %s", code, string(body))
	}
	// Ensure Stage 1 exists (idempotent) before Stage 3 HTTP deterministic validation.
	secDet, err := secSvc.GetDetail(ctx, nucBundle.UserID, nucFindingID)
	if err != nil {
		t.Fatalf("secSvc.GetDetail: %v", err)
	}
	if _, err := verStore.GetLatestVerification(ctx, nucBundle.ProjectID, secassessment.SourceTableSecurityFindings, nucFindingID); err != nil {
		ef, _ := secassessment.EnrichFindingWithRegistry(intelReg, secassessment.AssessmentFinding{
			CategoryID: "misconfiguration", ToolID: "nuclei", RuleOrTemplateID: secDet.RuleOrTemplateID,
			Title: secDet.Title, Description: secDet.Description, AffectedAsset: secDet.AffectedURL,
			Severity: secDet.Severity, Confidence: secDet.Confidence,
			EvidenceSnippet: secDet.EvidenceSnippet, VerificationStatus: secassessment.VerificationPotential,
		})
		_, _, _ = verStore.PersistInitialIngest(ctx, nucBundle.ProjectID, secassessment.SourceTableSecurityFindings, nucFindingID, ef, nil)
	}
	if code, body := httpCall(http.MethodGet, "/api/v1/security/validators", nucCookie, nil); code != http.StatusOK || !strings.Contains(string(body), "security_headers") {
		t.Fatalf("GET /security/validators expected 200, got %d %s", code, string(body))
	}
	valCode, valBody := httpCall(http.MethodPost, "/api/v1/security-findings/"+nucFindingID+"/validate-evidence", nucCookie, map[string]any{
		"validation_mode":           "PASSIVE_EVIDENCE_REVIEW",
		"authorized_scope_verified": true,
		"approval_verified":         true,
		"non_destructive_only":      true,
		"deterministic_validator": map[string]any{
			"validator_id": "security_headers",
			"target_url":   secDet.AffectedURL,
			"headers":      map[string]string{"Content-Type": "text/html"},
		},
	})
	if valCode != http.StatusCreated && valCode != http.StatusOK {
		t.Fatalf("POST /validate-evidence status=%d body=%s", valCode, string(valBody))
	}
	if verCode, verBody := httpCall(http.MethodGet, "/api/v1/security-findings/"+nucFindingID+"/verification", nucCookie, nil); verCode != http.StatusOK || !strings.Contains(string(verBody), `"deterministic_validation"`) {
		t.Fatalf("GET /verification read-back expected deterministic_validation, got %d %s", verCode, string(verBody))
	}

	// 5d. Real Source Audit + SCA findings over HTTP + real /review with bounded AST context!
	var saResID, saFindingID string
	var saSCACount int
	_ = h.db.QueryRowContext(ctx, `SELECT id::text FROM execution_results WHERE execution_job_id = $1::uuid`, saJob.ID).Scan(&saResID)
	_ = h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM source_audit_findings WHERE execution_result_id = $1::uuid AND analyzer_source = 'sca_offline'`, saResID).Scan(&saSCACount)
	if saSCACount < 1 {
		t.Fatalf("expected >=1 real sca_offline finding from Source Audit Manager path, got %d", saSCACount)
	}
	if err := h.db.QueryRowContext(ctx, `SELECT id::text FROM source_audit_findings WHERE execution_result_id = $1::uuid AND analyzer_source = 'semgrep' LIMIT 1`, saResID).Scan(&saFindingID); err != nil {
		t.Fatalf("expected real semgrep finding: %v", err)
	}
	revCode, revBody := httpCall(http.MethodPost, "/api/v1/source-audit-findings/"+saFindingID+"/review", saCookie, map[string]any{"confidential": true})
	if revCode != http.StatusOK || !strings.Contains(string(revBody), `"code_context"`) {
		t.Fatalf("POST /source-audit-findings/{id}/review expected 200 with code_context, got %d %s", revCode, string(revBody))
	}

	// 5e. Generate real DB-grounded Report via HTTP API for Source Audit project & verify audit chain!
	repCode, repBody := httpCall(http.MethodPost, "/api/v1/projects/"+saBundle.ProjectID+"/reports", saCookie, map[string]any{
		"title": "SENTRIQ Real Production Multi-Module E2E Report",
	})
	if repCode != http.StatusCreated && repCode != http.StatusOK {
		t.Fatalf("POST /reports expected 201/200, got %d %s", repCode, string(repBody))
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit VerifyChain failed: %v", err)
	}

	t.Logf("REAL_PROD_MULTIMODULE_E2E_OK pw=%s nuc=%s sa=%s fail=%s sca_findings=%d exp_id=%s nuc_finding=%s sa_finding=%s",
		donePW.Status, doneNuc.Status, doneSA.Status, doneBad.Status, saSCACount, expID, nucFindingID, saFindingID)
}
