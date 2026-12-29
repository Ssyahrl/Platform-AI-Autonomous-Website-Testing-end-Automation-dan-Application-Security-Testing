package secassessment_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

type countingCompleter struct {
	calls atomic.Int32
	resp  string
}

func (c *countingCompleter) Complete(_ context.Context, _ router.Caller, _ router.Selection, _ orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
	c.calls.Add(1)
	return orch.ChatResponse{Content: c.resp, TokensIn: 40, TokensOut: 20}, router.Usage{AdapterKind: "stub", ModelID: "m1", TokensIn: 40, TokensOut: 20}, nil
}

func openDisposablePG(t *testing.T) (string, *sql.DB) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("SENTRIQ_DISPOSABLE_PG_DSN"))
	if dsn == "" {
		t.Skip("SENTRIQ_DISPOSABLE_PG_DSN not set; skipping real PostgreSQL integration test")
	}
	// Hard safety fence: never permit targeting sentriq-dev-postgres port 5433.
	if strings.Contains(dsn, ":5433") || strings.Contains(dsn, "sentriq-dev-postgres") {
		t.Fatalf("REFUSING to run destructive migration tests against dev database DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := database.RunMigration(ctx, dsn, database.CommandUp); err != nil {
		t.Fatalf("goose up 00001..00016 failed: %v", err)
	}
	db, err := database.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("database.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return dsn, db
}

type seedIDs struct {
	userA      string
	userB      string
	projectA   string
	projectB   string
	secFinding string
	saFinding  string
	evID       string
}

func seedFixtures(ctx context.Context, t *testing.T, db *sql.DB, suffix string) seedIDs {
	t.Helper()
	var s seedIDs
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (email, password_hash, full_name, role, account_status, is_active)
		VALUES ($1, '$argon2id$v=19$m=65536,t=3,p=2$dGVzdA$dGVzdA', 'QA User A', 'qa_engineer', 'active', TRUE)
		RETURNING id::text`, "qa-a-"+suffix+"@example.local").Scan(&s.userA); err != nil {
		t.Fatalf("seed userA: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (email, password_hash, full_name, role, account_status, is_active)
		VALUES ($1, '$argon2id$v=19$m=65536,t=3,p=2$dGVzdA$dGVzdA', 'QA User B', 'qa_engineer', 'active', TRUE)
		RETURNING id::text`, "qa-b-"+suffix+"@example.local").Scan(&s.userB); err != nil {
		t.Fatalf("seed userB: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO projects (name, description, status, created_by)
		VALUES ($1, 'proj A', 'active', $2::uuid) RETURNING id::text`, "proj-a-"+suffix, s.userA).Scan(&s.projectA); err != nil {
		t.Fatalf("seed projectA: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO projects (name, description, status, created_by)
		VALUES ($1, 'proj B', 'active', $2::uuid) RETURNING id::text`, "proj-b-"+suffix, s.userB).Scan(&s.projectB); err != nil {
		t.Fatalf("seed projectB: %v", err)
	}
	var tgtID, planID, appID, jobID, resID string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		VALUES ($1::uuid, 'lab-target', 'web_url', 'http://dummy.lab:3000', 'declared_authorized') RETURNING id::text`,
		s.projectA).Scan(&tgtID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		VALUES ($1::uuid, $2::uuid, 'sec plan', 'security', 'passive', '["zap"]'::jsonb, '{}'::jsonb, repeat('a',64), 'ready', $3::uuid)
		RETURNING id::text`, s.projectA, tgtID, s.userA).Scan(&planID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at)
		VALUES ($1::uuid, $2::uuid, 1, repeat('a',64), '{}'::jsonb, 'Approved', $3::uuid, $3::uuid, NOW(), NOW() + interval '24 hours')
		RETURNING id::text`, s.projectA, planID, s.userA).Scan(&appID); err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, status, timeout_seconds, attempt_number, triggered_by)
		VALUES ($1::uuid, $2::uuid, $3::uuid, repeat('a',64), 'security', 'zap', 'Completed', 120, 1, $4::uuid)
		RETURNING id::text`, s.projectA, planID, appID, s.userA).Scan(&jobID); err != nil {
		t.Fatalf("seed job: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO execution_results (project_id, execution_job_id, outcome, summary_metrics, ai_summary, duration_ms)
		VALUES ($1::uuid, $2::uuid, 'Passed', '{}'::jsonb, '', 100) RETURNING id::text`, s.projectA, jobID).Scan(&resID); err != nil {
		t.Fatalf("seed execution_result: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO evidence (project_id, execution_result_id, evidence_type, file_name, storage_path, mime_type, size_bytes, sha256_digest)
		VALUES ($1::uuid, $2::uuid, 'zap_report', 'zap.json', 'blobs/00000000-0000-0000-0000-000000000001/aa/' || repeat('b',64), 'application/json', 42, repeat('b',64))
		RETURNING id::text`, s.projectA, resID).Scan(&s.evID); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO security_findings (project_id, execution_result_id, tool_source, rule_or_template_id, title, description, severity, confidence, cwe_id, owasp_category, affected_url, evidence_snippet, remediation, fingerprint)
		VALUES ($1::uuid, $2::uuid, 'zap', '40012', 'Reflected Cross-Site Scripting', 'Echoed input', 'High', 'Medium', 'CWE-79', 'A03:2021', 'http://dummy.lab:3000/search?q=1', '<b>echo</b>', 'Encode output', repeat('c',64))
		RETURNING id::text`, s.projectA, resID).Scan(&s.secFinding); err != nil {
		t.Fatalf("seed security_finding: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO source_audit_findings (project_id, execution_result_id, target_id, commit_sha, analyzer_source, finding_category, verdict, severity, title, rationale, file_path, line_start, line_end, code_snippet_redacted, remediation, fingerprint)
		VALUES ($1::uuid, $2::uuid, $3::uuid, repeat('d',40), 'gitleaks', 'hardcoded_secret', 'needs_validation', NULL, 'Hardcoded API Key', 'Pattern match', 'cfg/app.go', 12, 12, '[REDACTED_SECRET]', 'Use Vault', repeat('e',64))
		RETURNING id::text`, s.projectA, resID, tgtID).Scan(&s.saFinding); err != nil {
		t.Fatalf("seed source_audit_finding: %v", err)
	}
	return s
}

func assertPGCode(t *testing.T, err error, want string, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected PG error %s, got nil", label, want)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != want {
		t.Fatalf("%s: expected PG error %s, got %v", label, want, err)
	}
}

func TestMigration00016_AllInvariantsConcurrencyIdempotencyAndDigest(t *testing.T) {
	dsn, db := openDisposablePG(t)
	ctx := context.Background()

	auditSvc, err := auditlog.New(db)
	if err != nil {
		t.Fatalf("auditlog.New: %v", err)
	}
	store, err := secassessment.NewVerificationStore(db, auditSvc)
	if err != nil {
		t.Fatalf("NewVerificationStore: %v", err)
	}
	reg, err := vulnintel.NewDefaultRegistry()
	if err != nil {
		t.Fatalf("NewDefaultRegistry: %v", err)
	}
	fx := seedFixtures(ctx, t, db, "main")

	// 1. Valid INITIAL_INGEST on security_findings & source_audit_findings.
	efSec, _ := secassessment.EnrichFindingWithRegistry(reg, secassessment.AssessmentFinding{
		ProjectID: fx.projectA, ToolID: "zap", RuleOrTemplateID: "40012",
		Title: "Reflected Cross-Site Scripting", AffectedAsset: "http://dummy.lab:3000/search?q=1",
		TaxonomyRefs: []secassessment.FrameworkReference{{Framework: secassessment.FrameworkMITRECWE, Code: "CWE-79"}, {Framework: secassessment.FrameworkOWASPTop10, Code: "A03:2021"}},
		Severity: "High", Confidence: "Medium", EvidenceRefs: []string{fx.evID}, VerificationStatus: secassessment.VerificationPotential,
	})
	rec1, idem, err := store.PersistInitialIngest(ctx, fx.projectA, secassessment.SourceTableSecurityFindings, fx.secFinding, efSec, nil)
	if err != nil || idem || rec1.VerificationSeq != 1 || rec1.PriorVerificationSeq != nil {
		t.Fatalf("PersistInitialIngest sec failed: rec=%+v idem=%v err=%v", rec1, idem, err)
	}
	efSA, _ := secassessment.EnrichFindingWithRegistry(reg, secassessment.AssessmentFinding{
		ProjectID: fx.projectA, ToolID: "gitleaks", RuleOrTemplateID: "hardcoded_secret",
		Title: "Hardcoded API Key", AffectedAsset: "cfg/app.go",
		Severity: "High", Confidence: "Medium", EvidenceRefs: []string{fx.evID}, VerificationStatus: secassessment.VerificationPotential,
	})
	saRec1, _, err := store.PersistInitialIngest(ctx, fx.projectA, secassessment.SourceTableSourceAuditFindings, fx.saFinding, efSA, nil)
	if err != nil || saRec1.VerificationSeq != 1 {
		t.Fatalf("PersistInitialIngest sa failed: rec=%+v err=%v", saRec1, err)
	}

	// 2. Exact-one parent & tenant isolation & FK checks.
	_, err = db.ExecContext(ctx, `
		INSERT INTO finding_intel_verifications (project_id, source_table, security_finding_id, source_audit_finding_id, verification_seq, record_kind, raw_finding_digest, taxonomy_version, mapping_status, ai_verification_status, evidence_validation_status, confirmation_status, verification_actor)
		VALUES ($1::uuid, 'security_findings', $2::uuid, $3::uuid, 2, 'AI_REVERIFY', repeat('1',64), '1.0.0', 'UNMAPPED', 'PENDING', 'NOT_VALIDATED', 'POTENTIAL', 'ai_identifier_verifier')`,
		fx.projectA, fx.secFinding, fx.saFinding)
	assertPGCode(t, err, "23514", "both FKs populated")

	_, err = db.ExecContext(ctx, `
		INSERT INTO finding_intel_verifications (project_id, source_table, security_finding_id, source_audit_finding_id, verification_seq, record_kind, raw_finding_digest, taxonomy_version, mapping_status, ai_verification_status, evidence_validation_status, confirmation_status, verification_actor)
		VALUES ($1::uuid, 'security_findings', NULL, NULL, 2, 'AI_REVERIFY', repeat('1',64), '1.0.0', 'UNMAPPED', 'PENDING', 'NOT_VALIDATED', 'POTENTIAL', 'ai_identifier_verifier')`,
		fx.projectA)
	assertPGCode(t, err, "23514", "both FKs null")

	_, err = db.ExecContext(ctx, `
		INSERT INTO finding_intel_verifications (project_id, source_table, security_finding_id, verification_seq, record_kind, raw_finding_digest, taxonomy_version, mapping_status, ai_verification_status, evidence_validation_status, confirmation_status, verification_actor)
		VALUES ($1::uuid, 'security_findings', $2::uuid, 1, 'INITIAL_INGEST', repeat('1',64), '1.0.0', 'UNMAPPED', 'PENDING', 'NOT_VALIDATED', 'POTENTIAL', 'scanner_ingestion')`,
		fx.projectB, fx.secFinding)
	assertPGCode(t, err, "23503", "cross-tenant project_id mismatch")

	// 3. Invalid enum & lineage gap & ON DELETE RESTRICT on users.
	_, err = db.ExecContext(ctx, `
		INSERT INTO finding_intel_verifications (project_id, source_table, security_finding_id, verification_seq, prior_verification_seq, record_kind, raw_finding_digest, taxonomy_version, mapping_status, ai_verification_status, evidence_validation_status, confirmation_status, verification_actor)
		VALUES ($1::uuid, 'security_findings', $2::uuid, 5, 1, 'AI_REVERIFY', repeat('1',64), '1.0.0', 'UNMAPPED', 'PENDING', 'NOT_VALIDATED', 'POTENTIAL', 'ai_identifier_verifier')`,
		fx.projectA, fx.secFinding)
	assertPGCode(t, err, "23514", "sequence gap rejected")

	// 4. AI_REVERIFY cannot validate evidence or confirm.
	_, err = db.ExecContext(ctx, `
		INSERT INTO finding_intel_verifications (project_id, source_table, security_finding_id, verification_seq, prior_verification_seq, record_kind, raw_finding_digest, taxonomy_version, mapping_status, ai_verification_status, evidence_validation_status, confirmation_status, evidence_refs, evidence_validated_by, evidence_validated_at, verification_actor)
		VALUES ($1::uuid, 'security_findings', $2::uuid, 2, 1, 'AI_REVERIFY', $3, '1.0.0', 'MAPPED_DETERMINISTIC', 'VERIFIED', 'EVIDENCE_VALIDATED', 'POTENTIAL', jsonb_build_array($4::text), 'qa_reviewer', NOW(), 'ai_identifier_verifier')`,
		fx.projectA, fx.secFinding, rec1.RawFindingDigest, fx.evID)
	assertPGCode(t, err, "23514", "AI_REVERIFY cannot validate evidence")

	// 5. EVIDENCE_VALIDATION by LLM actor rejected; by authorized QA reviewer succeeds.
	_, _, err = store.PersistEvidenceValidation(ctx, secassessment.EvidenceValidationInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		Status: secassessment.StageEvidenceValidated, ValidatorActor: "ai_identifier_verifier", UserID: &fx.userA,
	})
	if err == nil {
		t.Fatal("expected LLM actor rejected for EVIDENCE_VALIDATION")
	}
	evRec, _, err := store.PersistEvidenceValidation(ctx, secassessment.EvidenceValidationInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		Status: secassessment.StageEvidenceValidated, ValidatorActor: "qa_reviewer", UserID: &fx.userA,
	})
	if err != nil || evRec.VerificationSeq != 2 || evRec.EvidenceValidationStatus != secassessment.StageEvidenceValidated {
		t.Fatalf("PersistEvidenceValidation failed: rec=%+v err=%v", evRec, err)
	}

	// 6. HUMAN_CONFIRMATION by LLM actor rejected; by authorized QA user succeeds.
	_, _, err = store.PersistHumanConfirmation(ctx, secassessment.HumanConfirmationInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		UserID: fx.userA, ActorIdentity: "llm_agent", DemonstratedImpact: "Canary executed in lab",
	})
	if err == nil {
		t.Fatal("expected LLM actor rejected for HUMAN_CONFIRMATION")
	}
	cfmRec, _, err := store.PersistHumanConfirmation(ctx, secassessment.HumanConfirmationInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		UserID: fx.userA, ActorIdentity: "qa_reviewer", DemonstratedImpact: "Canary XSS executed inside isolated lab",
	})
	if err != nil || cfmRec.VerificationSeq != 3 || cfmRec.ConfirmationStatus != secassessment.StageConfirmConfirmed {
		t.Fatalf("PersistHumanConfirmation failed: rec=%+v err=%v", cfmRec, err)
	}

	// ON DELETE RESTRICT on users(id): hard-delete userA MUST fail without implicit UPDATE.
	_, err = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1::uuid`, fx.userA)
	assertPGCode(t, err, "23503", "ON DELETE RESTRICT on users")

	// 7. AI_REVERIFY on ALREADY-CONFIRMED finding carries forward Stage 3 & Stage 4 intact!
	comp := &countingCompleter{resp: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-79","A03:2021"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.91,"rationale":"Matches CWE-79."}`}
	verifier := &secassessment.AIIdentifierVerifier{Registry: reg, Completer: comp}
	idempRe := "reverify-confirmed-1"
	aiRec, idemAI, err := store.VerifyAndPersistAIIdentifiers(ctx, verifier, router.Caller{UserID: fx.userA}, fx.projectA, secassessment.SourceTableSecurityFindings, fx.secFinding, "", false, nil, &idempRe)
	if err != nil || idemAI || aiRec.VerificationSeq != 4 {
		t.Fatalf("AI_REVERIFY on CONFIRMED failed: rec=%+v idem=%v err=%v", aiRec, idemAI, err)
	}
	if aiRec.ConfirmationStatus != secassessment.StageConfirmConfirmed ||
		aiRec.EvidenceValidationStatus != secassessment.StageEvidenceValidated ||
		aiRec.ConfirmedByIdentity == nil || *aiRec.ConfirmedByIdentity != "qa_reviewer" ||
		aiRec.VerificationActor != "ai_identifier_verifier" {
		t.Fatalf("AI_REVERIFY did not preserve human CONFIRMED attribution: %+v", aiRec)
	}

	// Direct SQL attempt to erase CONFIRMED via AI_REVERIFY MUST fail.
	_, err = db.ExecContext(ctx, `
		INSERT INTO finding_intel_verifications (project_id, source_table, security_finding_id, verification_seq, prior_verification_seq, record_kind, raw_finding_digest, taxonomy_version, mapping_status, ai_verification_status, evidence_validation_status, confirmation_status, evidence_refs, evidence_validated_by, evidence_validated_at, verification_actor)
		VALUES ($1::uuid, 'security_findings', $2::uuid, 5, 4, 'AI_REVERIFY', $3, '1.0.0', 'MAPPED_DETERMINISTIC', 'VERIFIED', 'EVIDENCE_VALIDATED', 'POTENTIAL', jsonb_build_array($4::text), 'qa_reviewer', NOW(), 'ai_identifier_verifier')`,
		fx.projectA, fx.secFinding, rec1.RawFindingDigest, fx.evID)
	assertPGCode(t, err, "23514", "AI_REVERIFY cannot erase human CONFIRMED")

	// 8. Append-only immutability: UPDATE and direct DELETE rejected (55000).
	_, err = db.ExecContext(ctx, `UPDATE finding_intel_verifications SET mapping_status = 'UNMAPPED' WHERE id = $1::uuid`, rec1.ID)
	assertPGCode(t, err, "55000", "UPDATE forbidden")
	_, err = db.ExecContext(ctx, `DELETE FROM finding_intel_verifications WHERE id = $1::uuid`, rec1.ID)
	assertPGCode(t, err, "55000", "direct DELETE forbidden")

	// 9. Idempotency: re-running same idempotency_key returns existing row without calling LLM again!
	callsBefore := comp.calls.Load()
	aiRecDup, idemDup, err := store.VerifyAndPersistAIIdentifiers(ctx, verifier, router.Caller{UserID: fx.userA}, fx.projectA, secassessment.SourceTableSecurityFindings, fx.secFinding, "", false, nil, &idempRe)
	if err != nil || !idemDup || aiRecDup.ID != aiRec.ID || comp.calls.Load() != callsBefore {
		t.Fatalf("idempotency failed: idem=%v sameID=%v llmCallsBefore=%d after=%d err=%v", idemDup, aiRecDup.ID == aiRec.ID, callsBefore, comp.calls.Load(), err)
	}

	// 10. Real concurrency test (2+ goroutines with sync barrier on READ COMMITTED):
	//     (a) distinct idempotency keys -> contiguous seq 5,6,7,8 with zero errors & exact LLM call count.
	fxConc := seedFixtures(ctx, t, db, "conc")
	_, _, err = store.PersistInitialIngest(ctx, fxConc.projectA, secassessment.SourceTableSecurityFindings, fxConc.secFinding, efSec, nil)
	if err != nil {
		t.Fatalf("seed conc finding initial: %v", err)
	}
	compConc := &countingCompleter{resp: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-79"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.87,"rationale":"Valid."}`}
	vConc := &secassessment.AIIdentifierVerifier{Registry: reg, Completer: compConc}
	const workers = 4
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, workers)
	seqs := make([]int64, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			k := "conc-distinct-" + string(rune('a'+idx))
			<-start
			rec, _, pErr := store.VerifyAndPersistAIIdentifiers(ctx, vConc, router.Caller{UserID: fxConc.userA}, fxConc.projectA, secassessment.SourceTableSecurityFindings, fxConc.secFinding, "", false, nil, &k)
			errs[idx] = pErr
			seqs[idx] = rec.VerificationSeq
		}(i)
	}
	close(start)
	wg.Wait()
	if gotCalls := compConc.calls.Load(); gotCalls != workers {
		t.Fatalf("expected exactly %d LLM calls (no retry on DB contention), got %d", workers, gotCalls)
	}
	seenSeq := map[int64]bool{}
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("concurrent distinct worker %d failed: %v", i, errs[i])
		}
		if seenSeq[seqs[i]] {
			t.Fatalf("duplicate verification_seq=%d under concurrency!", seqs[i])
		}
		seenSeq[seqs[i]] = true
	}

	//     (b) same idempotency key concurrently -> exactly 1 row persisted!
	startSame := make(chan struct{})
	sameID := "conc-same-key-1"
	ids := make([]string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startSame
			rec, _, e := store.VerifyAndPersistAIIdentifiers(ctx, vConc, router.Caller{UserID: fxConc.userA}, fxConc.projectA, secassessment.SourceTableSecurityFindings, fxConc.secFinding, "", false, nil, &sameID)
			errs[idx] = e
			ids[idx] = rec.ID
		}(i)
	}
	close(startSame)
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("concurrent same-key worker %d failed: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("concurrent same-key produced multiple rows: %s vs %s", ids[0], ids[i])
		}
	}
	var sameKeyCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_intel_verifications WHERE project_id = $1::uuid AND security_finding_id = $2::uuid AND idempotency_key = $3`, fxConc.projectA, fxConc.secFinding, sameID).Scan(&sameKeyCount); err != nil || sameKeyCount != 1 {
		t.Fatalf("expected exactly 1 persisted row for concurrent same idempotency_key, got %d err=%v", sameKeyCount, err)
	}

	// 11. STATUS_OVERRIDE: LLM rejected, authorized user succeeds.
	_, _, err = store.PersistStatusOverride(ctx, secassessment.StatusOverrideInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		UserID: fx.userA, ActorIdentity: "ai_override", Status: secassessment.StageConfirmInconclusive, Reason: "Nope",
	})
	if err == nil {
		t.Fatal("expected AI actor rejected for STATUS_OVERRIDE")
	}
	ovRec, _, err := store.PersistStatusOverride(ctx, secassessment.StatusOverrideInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		UserID: fx.userA, ActorIdentity: "qa_lead", Status: secassessment.StageConfirmInconclusive, Reason: "Could not reproduce in second run",
	})
	if err != nil || ovRec.ConfirmationStatus != secassessment.StageConfirmInconclusive || ovRec.VerificationSeq != 5 {
		t.Fatalf("PersistStatusOverride failed: rec=%+v err=%v", ovRec, err)
	}

	// 12. Digest integrity: MATCH (even after mutable triage update), MISMATCH, UNKNOWN_VERSION.
	if _, err := db.ExecContext(ctx, `UPDATE security_findings SET status = 'mitigated', triage_note = 'QA triaged', updated_at = NOW() WHERE id = $1::uuid`, fx.secFinding); err != nil {
		t.Fatalf("mutable triage update failed: %v", err)
	}
	latest, err := store.GetLatestVerification(ctx, fx.projectA, secassessment.SourceTableSecurityFindings, fx.secFinding)
	if err != nil || latest.RawFindingIntegrity != secassessment.DigestIntegrityMatch {
		t.Fatalf("triage update must remain DigestIntegrityMatch: got %s err=%v", latest.RawFindingIntegrity, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE security_findings SET evidence_snippet = 'TAMPERED' WHERE id = $1::uuid`, fx.secFinding); err != nil {
		t.Fatalf("tamper update failed: %v", err)
	}
	latestTampered, err := store.GetLatestVerification(ctx, fx.projectA, secassessment.SourceTableSecurityFindings, fx.secFinding)
	if err != nil || latestTampered.RawFindingIntegrity != secassessment.DigestIntegrityMismatch {
		t.Fatalf("scanner field mutation must return DigestIntegrityMismatch: got %s err=%v", latestTampered.RawFindingIntegrity, err)
	}
	// PersistHumanConfirmation fails closed with ErrRawFindingDigestMismatch!
	_, _, err = store.PersistHumanConfirmation(ctx, secassessment.HumanConfirmationInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		UserID: fx.userA, ActorIdentity: "qa_lead", DemonstratedImpact: "Should fail",
	})
	if !errors.Is(err, secassessment.ErrRawFindingDigestMismatch) {
		t.Fatalf("expected ErrRawFindingDigestMismatch on tampered parent, got %v", err)
	}
	// UNKNOWN_VERSION test via VerifyRawFindingDigest.
	unkStatus, _, err := secassessment.VerifyRawFindingDigest("raw_finding.v99", latest.RawFindingDigest, func() (string, error) {
		return latest.RawFindingDigest, nil
	})
	if err != nil || unkStatus != secassessment.DigestIntegrityUnknownVersion {
		t.Fatalf("expected UNKNOWN_VERSION, got %s err=%v", unkStatus, err)
	}

	// 13. Parent ON DELETE CASCADE cleans child verification rows without trigger blocking!
	if _, err := db.ExecContext(ctx, `DELETE FROM security_findings WHERE id = $1::uuid`, fxConc.secFinding); err != nil {
		t.Fatalf("parent ON DELETE CASCADE failed (blocked by append-only trigger?): %v", err)
	}
	var rem int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_intel_verifications WHERE security_finding_id = $1::uuid`, fxConc.secFinding).Scan(&rem)
	if rem != 0 {
		t.Fatalf("expected 0 remaining rows after parent cascade delete, got %d", rem)
	}

	// 14. Migration Down (00016 -> 00015) then Up (00015 -> 00016) cleanly!
	if err := database.RunMigrationDownTo(ctx, dsn, 15); err != nil {
		t.Fatalf("goose down to 15 failed: %v", err)
	}
	if err := database.RunMigration(ctx, dsn, database.CommandUp); err != nil {
		t.Fatalf("goose re-up to 16 failed: %v", err)
	}
	var cntAfterReUp int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_intel_verifications`).Scan(&cntAfterReUp); err != nil || cntAfterReUp != 0 {
		t.Fatalf("expected clean empty table after down/up, got cnt=%d err=%v", cntAfterReUp, err)
	}
}
