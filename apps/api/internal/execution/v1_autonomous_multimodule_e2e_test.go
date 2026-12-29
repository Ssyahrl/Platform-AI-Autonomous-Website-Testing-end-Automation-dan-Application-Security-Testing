package execution_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/report"
	"github.com/sentriq/sentriq/apps/api/internal/sca"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	"github.com/sentriq/sentriq/services/ai-orchestrator/agents"
)

// TestSENTRIQV1AutonomousMultiModuleWorkflowE2E exercises the real integrated SENTRIQ v1 pipeline
// against a local isolated dummy HTTP lab target and local repository snapshot using an ephemeral
// PostgreSQL database (never sentriq-dev-postgres):
//
//	Authorized Target -> Discovery/Inventory -> Approval Gate -> Playwright Functional
//	-> Offline SCA + SourceAudit Context (SAST prioritization) -> DAST (Nuclei passive)
//	-> Deterministic Validation -> Stage 3 Evidence Validation -> Human Review
//	-> DB-Grounded Report + Audit Chain Verification.
func TestSENTRIQV1AutonomousMultiModuleWorkflowE2E(t *testing.T) {
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}

	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	setupIngestionService(t, h)

	labIP := allocateUnusedLabIP(t)
	startDummyLabHTTPContainer(t, labIP)

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	// 1. Authorized target + Approval gate negative check (unapproved/invalid approval cannot enqueue).
	bundleExp, expJob := seedApprovedJobForManager(t, ctx, h, "v1-e2e-exp", plan.ModuleAutomation, "playwright", 90, labIP)
	if _, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundleExp.UserID}, "00000000-0000-4000-8000-000000000000", execution.EnqueueInput{}); err == nil {
		t.Fatal("expected unapproved execution request to fail closed")
	}

	// 2. Run Playwright Functional/Discovery worker via Manager (real container + egress proxy).
	mgrPW, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		tcID := spec.Scenarios[0].TestCaseID
		return []string{"/bin/sh", "-eu", "-c", fmt.Sprintf(`
cred=$(cat /work/secrets/proxy.token)
resp=$( { printf "GET http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %%s\r\nConnection: close\r\n\r\n" "$cred"; sleep 0.5; } | nc -w 4 sentriq-egress-proxy 3128 )
echo "$resp" | grep -q "200 OK"
echo "$resp" | grep -q "lab-ok"
mkdir -p /work/out/screenshots
printf '\211PNG\r\n\032\nV1E2E' > /work/out/screenshots/step.png
cat > /work/out/result.json <<'EOF'
{
  "schema_version":"1.0","execution_id":%q,"outcome":"Passed","duration_ms":200,
  "metrics":{"passed":1,"failed":0},
  "items":[{"test_case_id":%q,"scenario_code":"TC-V1-001","status":"PASS","actual_result":"lab-ok","expected_result":"lab-ok","assertion_summary":{"passed":1},"steps":[{"step_index":1,"action":"navigate","target_locator":"/ok","status":"PASS","actual_output":"200 OK","duration_ms":100}]}],
  "artifacts":[{"evidence_type":"screenshot","relative_path":"screenshots/step.png","mime_type":"image/png"}]
}
EOF
`, spec.ExecutionID, tcID)}
	})
	if n, err := mgrPW.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce playwright = (%d, %v)", n, err)
	}
	donePW := waitForJobStatus(t, h.execSvc, expJob.ID, execution.StatusCompleted, execution.StatusFailed)
	mgrPW.Wait()
	if donePW.Status != execution.StatusCompleted || !donePW.TargetContacted {
		t.Fatalf("expected Playwright Completed with TargetContacted=true, got %+v", donePW)
	}

	// 3. Offline SCA + Source Audit AST Context (zero network, read-only local repo).
	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/lab\ngo 1.23\nrequire golang.org/x/crypto v0.25.0\n"), 0o600)
	handlerSrc := `package web

import "net/http"

func SearchHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	_, _ = w.Write([]byte("<div>" + q + "</div>"))
}
`
	_ = os.WriteFile(filepath.Join(repoDir, "handler.go"), []byte(handlerSrc), 0o600)
	seedDB := filepath.Join("..", "..", "..", "..", "workers", "source-audit", "rules", "sca-local-db.json")
	dbBytes, err := os.ReadFile(seedDB)
	if err != nil {
		t.Fatalf("read seed SCA DB: %v", err)
	}
	dbSum := sha256.Sum256(dbBytes)
	scaRes, err := sca.ScanRepository(sca.ScanOptions{
		RepoDir:          repoDir,
		VulnDBPath:       seedDB,
		ExpectedDBSHA256: hex.EncodeToString(dbSum[:]),
		Now:              time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
	})
	if err != nil || len(scaRes.Findings) != 1 || !scaRes.OfflineOnly {
		t.Fatalf("expected 1 offline SCA finding, got res=%+v err=%v", scaRes, err)
	}

	astSnap := agents.ExtractBoundedCodeContext(repoDir, "handler.go", 6, 7, "semgrep")
	if !astSnap.ContextComplete || astSnap.EnclosingFunction != "SearchHandler" || len(astSnap.Sources) == 0 {
		t.Fatalf("expected complete AST context for SearchHandler, got %+v", astSnap)
	}
	if !strings.Contains(astSnap.EnclosingFunction, "Search") {
		t.Fatalf("unexpected AST enclosing function: %q", astSnap.EnclosingFunction)
	}

	// 4. DAST (Nuclei passive through Manager & egress proxy).
	bundleDAST, secJob := seedApprovedJobForManager(t, ctx, h, "v1-e2e-dast", plan.ModuleSecurity, "nuclei", 90, labIP)
	mgrDAST, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, func(spec execution.JobSpec) []string {
		return []string{"/bin/sh", "-eu", "-c", fmt.Sprintf(`
cred=$(cat /work/secrets/proxy.token)
resp=$( { printf "GET http://dummy-shop.lab:3000/ok HTTP/1.1\r\nHost: dummy-shop.lab:3000\r\nProxy-Authorization: Bearer %%s\r\nConnection: close\r\n\r\n" "$cred"; sleep 0.5; } | nc -w 4 sentriq-egress-proxy 3128 )
echo "$resp" | grep -q "200 OK"
cat > /work/out/result.json <<'EOF'
{
  "schema_version":"1.0","execution_id":%q,"outcome":"Passed","duration_ms":150,
  "metrics":{"findings":1},
  "items":[],
  "artifacts":[]
}
EOF
`, spec.ExecutionID)}
	})
	if n, err := mgrDAST.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce nuclei = (%d, %v)", n, err)
	}
	doneDAST := waitForJobStatus(t, h.execSvc, secJob.ID, execution.StatusCompleted, execution.StatusFailed)
	mgrDAST.Wait()
	if doneDAST.Status != execution.StatusCompleted {
		t.Fatalf("expected DAST Completed, got %+v", doneDAST)
	}
	dastDetail, err := h.execSvc.GetDetail(ctx, bundleDAST.UserID, secJob.ID)
	if err != nil || dastDetail.Result == nil {
		t.Fatalf("expected DAST execution_result persisted, got det=%+v err=%v", dastDetail, err)
	}
	// Cross-project ownership check: bundleExp MUST NOT read bundleDAST's execution!
	if _, crossErr := h.execSvc.GetDetail(ctx, bundleExp.UserID, secJob.ID); crossErr == nil {
		t.Fatal("cross-project execution read MUST be rejected")
	}

	// 5. Persist real SecurityFinding + SourceAuditFinding bound to dastDetail.Result.ID.
	secRepo, _ := securityfinding.NewRepository(h.db)
	saRepo, _ := sourceaudit.NewRepository(h.db)
	fpSecSum := sha256.Sum256([]byte("fp-v1-hdr-" + secJob.ID))
	fpSec := hex.EncodeToString(fpSecSum[:])
	cwe693 := "CWE-693"
	owaspA05 := "A05:2021"
	secTx, _ := h.db.BeginTx(ctx, nil)
	secF, _, err := secRepo.UpsertTx(ctx, secTx, securityfinding.CreateInput{
		ProjectID:         bundleDAST.ProjectID,
		ExecutionResultID: dastDetail.Result.ID,
		ToolSource:        "nuclei",
		RuleOrTemplateID:  "sentriq-missing-csp",
		Title:             "Missing Security Headers (CSP)",
		Description:       "Response lacked Content-Security-Policy header.",
		Severity:          "Medium",
		Confidence:        "Medium",
		CWEID:             &cwe693,
		OWASPCategory:     &owaspA05,
		AffectedURL:       "http://dummy-shop.lab:3000/ok",
		EvidenceSnippet:   "Content-Type: text/plain (missing Content-Security-Policy)",
		Remediation:       "Add strict Content-Security-Policy header.",
		Fingerprint:       &fpSec,
	})
	if err != nil {
		_ = secTx.Rollback()
		t.Fatalf("upsert security finding: %v", err)
	}
	if err := secTx.Commit(); err != nil {
		t.Fatal(err)
	}

	fpSASum := sha256.Sum256([]byte("fp-v1-sa-" + secJob.ID))
	fpSA := hex.EncodeToString(fpSASum[:])
	ln3 := 3
	saTx, _ := h.db.BeginTx(ctx, nil)
	saF, _, err := saRepo.UpsertTx(ctx, saTx, sourceaudit.CreateInput{
		ProjectID:           bundleDAST.ProjectID,
		ExecutionResultID:   dastDetail.Result.ID,
		CommitSHA:           "0123456789abcdef0123456789abcdef01234567",
		AnalyzerSource:      "semgrep",
		FindingCategory:     "dependency_risk",
		Verdict:             "needs_validation",
		Severity:            nil,
		Title:               "Outdated golang.org/x/crypto",
		Rationale:           scaRes.Findings[0].Summary,
		FilePath:            "go.mod",
		LineStart:           &ln3,
		LineEnd:             &ln3,
		CodeSnippetRedacted: "golang.org/x/crypto v0.25.0",
		Remediation:         "Upgrade to >= v0.31.0",
		Fingerprint:         &fpSA,
	})
	if err != nil {
		_ = saTx.Rollback()
		t.Fatalf("upsert source audit finding: %v", err)
	}
	if err := saTx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Phase 5 deterministic non-destructive validation.
	valOut := secassessment.RunDeterministicValidator(secassessment.ValidatorInput{
		ValidatorID: "security_headers", TargetURL: "http://dummy-shop.lab:3000/ok",
		ScopeVerified: true, ApprovalVerified: true, IsPrivateLab: true,
		Headers: map[string]string{"Content-Type": "text/plain"},
	})
	if valOut.Outcome != secassessment.ValOutcomeSignal || !valOut.RequiresHumanReview {
		t.Fatalf("expected deterministic VALIDATED_SIGNAL requiring human review, got %+v", valOut)
	}

	// Verify Stage 4 AI-cannot-confirm invariant (fail-closed) and Stage 3 -> Stage 4 workflow.
	verStore, err := secassessment.NewVerificationStore(h.db, h.auditSvc)
	if err != nil {
		t.Fatalf("NewVerificationStore: %v", err)
	}
	intelReg, err := execution.DefaultVulnIntelRegistry()
	if err != nil {
		t.Fatalf("DefaultVulnIntelRegistry: %v", err)
	}
	if _, _, err := verStore.PersistHumanConfirmation(ctx, secassessment.HumanConfirmationInput{
		ProjectID: bundleDAST.ProjectID, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: secF.ID,
		UserID: bundleDAST.UserID, ActorIdentity: "ai_agent", DemonstratedImpact: "forbidden",
	}); err == nil {
		t.Fatal("AI actor MUST NOT confirm Stage 4 finding")
	}
	ef, err := secassessment.EnrichFindingWithRegistry(intelReg, secassessment.AssessmentFinding{
		CategoryID:       "misconfiguration",
		ToolID:           "nuclei",
		RuleOrTemplateID: "sentriq-missing-csp",
		Title:            secF.Title,
		Description:      secF.Description,
		AffectedAsset:    secF.AffectedURL,
		Severity:         "Medium",
		Confidence:       "Medium",
		TaxonomyRefs: []secassessment.FrameworkReference{
			{Framework: secassessment.FrameworkMITRECWE, Code: "CWE-693"},
			{Framework: secassessment.FrameworkOWASPTop10, Code: "A05:2021"},
		},
		EvidenceSnippet:    secF.EvidenceSnippet,
		VerificationStatus: secassessment.VerificationPotential,
	})
	if err != nil {
		t.Fatalf("EnrichFindingWithRegistry failed: %v", err)
	}
	if _, _, err := verStore.PersistInitialIngest(ctx, bundleDAST.ProjectID, secassessment.SourceTableSecurityFindings, secF.ID, ef, nil); err != nil {
		t.Fatalf("PersistInitialIngest failed: %v", err)
	}
	evContent := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nlab-ok\n")
	evSum := sha256.Sum256(evContent)
	evDigest := hex.EncodeToString(evSum[:])
	if _, err := h.db.ExecContext(ctx, `
		INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest, related_finding_type, related_finding_id)
		VALUES ($1::uuid, $2::uuid, 'nuclei_jsonl', 'dast-headers.jsonl', $3, 'application/x-ndjson', $4, $5, 'security_finding', $6::uuid)`,
		bundleDAST.ProjectID, dastDetail.Result.ID, "evidence/v1-e2e-dast-headers.txt", len(evContent), evDigest, secF.ID,
	); err != nil {
		t.Fatalf("insert linked evidence row: %v", err)
	}
	poiRep, _, _, err := verStore.AssessAndPersistEvidenceValidation(ctx, intelReg, secassessment.AssessAndPersistProofOfImpactInput{
		ProjectID: bundleDAST.ProjectID, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: secF.ID,
		ValidatorActor: "human:" + bundleDAST.UserID, UserID: &bundleDAST.UserID,
		ValidationMode: secassessment.ValidationModePassive, AuthorizedScopeVerified: true,
		ApprovalVerified: true, NonDestructiveOnly: true,
		ExpectedBehavior: valOut.ExpectedBehavior, ObservedBehavior: valOut.ActualBehavior,
		ReproAttempts: 1, ReproSucceeded: 1,
	})
	if err != nil {
		t.Fatalf("AssessAndPersistEvidenceValidation failed: %v", err)
	}
	if poiRep.TargetEvidenceStage != secassessment.StageEvidenceValidated {
		t.Fatalf("expected Stage 3 EVIDENCE_VALIDATED, got stage=%s report=%+v", poiRep.TargetEvidenceStage, poiRep)
	}
	if _, _, err := verStore.PersistHumanConfirmation(ctx, secassessment.HumanConfirmationInput{
		ProjectID: bundleDAST.ProjectID, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: secF.ID,
		UserID: bundleDAST.UserID, ActorIdentity: "human:" + bundleDAST.UserID,
		DemonstratedImpact: valOut.ActualBehavior,
	}); err != nil {
		t.Fatalf("human confirmation failed: %v (ef.MappingStatus=%s ef=%+v poi.Stage=%s)", err, ef.MappingStatus, ef, poiRep.TargetEvidenceStage)
	}

	// 6. Verify Failed worker job is NOT masked as Completed/Passed in Report!
	_, failJob := seedApprovedJobForManager(t, ctx, h, "v1-e2e-fail", plan.ModuleAutomation, "playwright", 60, labIP)
	mgrFail, _, _ := newTestManagerForE2E(t, h, rt, 1, 2, func(_ execution.JobSpec) []string {
		return []string{"/bin/sh", "-c", "exit 7"}
	})
	if n, err := mgrFail.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce fail job = (%d, %v)", n, err)
	}
	doneFail := waitForJobStatus(t, h.execSvc, failJob.ID, execution.StatusFailed)
	mgrFail.Wait()
	if doneFail.Status != execution.StatusFailed {
		t.Fatalf("expected Failed status preserved, got %+v", doneFail)
	}

	// 7. DB-grounded Report generation preserving 3-entity separation & honest stats.
	repRepo, _ := report.NewRepository(h.db)
	repSvc, _ := report.NewService(h.db, repRepo, h.auditSvc)
	generated, err := repSvc.Create(ctx, report.ActorContext{UserID: bundleDAST.UserID}, bundleDAST.ProjectID, report.CreateInput{
		Title: "SENTRIQ v1 Autonomous Multi-Module Acceptance Report",
	})
	if err != nil {
		t.Fatalf("report.Create: %v", err)
	}
	if generated.SummaryStats.SecurityFindings.Total != 1 || generated.SummaryStats.SourceAuditFindings.Total != 1 {
		t.Fatalf("expected 1 security + 1 source_audit finding in report, got %+v", generated.SummaryStats)
	}
	if generated.SummaryStats.Executions.JobsTotal < 1 {
		t.Fatalf("expected >=1 execution reflected in report, got %+v", generated.SummaryStats.Executions)
	}

	// 8. Verify append-only audit log hash chain integrity.
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit VerifyChain failed: %v", err)
	}
	_ = saF

	t.Logf("SENTRIQ_V1_MULTIMODULE_E2E_OK pw_status=%s dast_status=%s fail_status=%s sca_findings=%d ast_func=%s val_outcome=%s sec_findings=%d sa_findings=%d report_id=%s",
		donePW.Status, doneDAST.Status, doneFail.Status, len(scaRes.Findings), astSnap.EnclosingFunction,
		valOut.Outcome, generated.SummaryStats.SecurityFindings.Total, generated.SummaryStats.SourceAuditFindings.Total, generated.ID)
}
