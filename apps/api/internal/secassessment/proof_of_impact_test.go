package secassessment_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

func validArtifact(id string) secassessment.EvidenceArtifact {
	d := strings.Repeat("a", 64)
	return secassessment.EvidenceArtifact{
		EvidenceID:     id,
		EvidenceType:   "zap_report",
		Source:         "evidence_table:zap_report",
		FileName:       "report.json",
		MimeType:       "application/json",
		SizeBytes:      256,
		DigestSHA256:   d,
		ExpectedDigest: d,
	}
}

func enrichForClass(t *testing.T, reg *vulnintel.Registry, projID, cwe, title, desc, snippet string, evRefs []string) secassessment.EnrichedFinding {
	t.Helper()
	ef, err := secassessment.EnrichFindingWithRegistry(reg, secassessment.AssessmentFinding{
		ProjectID:        projID,
		ToolID:           "zap",
		RuleOrTemplateID: "rule-1",
		Title:            title,
		Description:      desc,
		Severity:         "High",
		Confidence:       "Medium",
		AffectedAsset:    "http://dummy.lab:3000/app",
		EvidenceSnippet:  snippet,
		EvidenceRefs:     evRefs,
		TaxonomyRefs:     []secassessment.FrameworkReference{{Framework: secassessment.FrameworkMITRECWE, Code: cwe}},
	})
	if err != nil {
		t.Fatalf("EnrichFindingWithRegistry(%s): %v", cwe, err)
	}
	return ef
}

func TestProofOfImpact_AllSevenClassesPositiveAndContradictory(t *testing.T) {
	reg, err := vulnintel.NewDefaultRegistry()
	if err != nil {
		t.Fatalf("NewDefaultRegistry: %v", err)
	}
	projID := "00000000-0000-0000-0000-000000000030"
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)

	cases := []struct {
		name        string
		cwe         string
		wantClass   string
		desc        string
		snippet     string
		expected    string
		observed    string
		reproAtt    int
		reproOk     int
		wantDec     secassessment.ProofOfImpactDecision
		wantStage   secassessment.EvidenceValidationStageStatus
	}{
		// 1. XSS
		{"xss_positive", "CWE-79", "xss", "Unescaped reflection in HTML body", `<input value="<script>x</script>">`, "Input HTML-encoded", "Unescaped <script>x</script> executed in DOM", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"xss_boundary_mixed", "CWE-79", "xss", "One escaped, one active", `&lt;script&gt; <img src=x onerror=alert(1)>`, "All inputs escaped", "Active <img onerror=alert(1)> executed in browser", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"xss_boundary_json_dom", "CWE-79", "xss", "JSON API rendered via element.innerHTML", `Content-Type: application/json; body={"m":"<x>"}`, "Safe textContent rendering", "element.innerHTML executed untrusted markup in DOM", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"xss_partial_no_exec_obs", "CWE-79", "xss", "HTML reflection observed", `<input value="<script>x</script>">`, "Input encoded", `<input value="<script>x</script>">`, 1, 0, secassessment.ImpactDecisionPartial, secassessment.StageEvidencePartial},
		{"xss_contra_escaped", "CWE-79", "xss", "Output is strictly HTML-escaped plain text &lt;script&gt;; no browser script execution possible", `Content-Type: application/json; body={"q":"&lt;script&gt;"}`, "HTML-escaped output", "Escaped text only", 2, 2, secassessment.ImpactDecisionFalsePositiveCandidate, secassessment.StageEvidenceInsufficient},
		// 2. SQLi
		{"sqli_positive", "CWE-89", "sqli", "Parameter alters query", "SQL syntax error at or near ''", "Input bound safely", "HTTP 500 SQL syntax error at or near", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"sqli_contra_param", "CWE-89", "sqli", "Query uses parameterized query and bound parameter", "ok", "Safe query", "No error", 2, 2, secassessment.ImpactDecisionFalsePositiveCandidate, secassessment.StageEvidenceInsufficient},
		{"sqli_insufficient_title", "CWE-89", "sqli", "Generic alert", "HTTP 500", "200", "HTTP 500", 1, 1, secassessment.ImpactDecisionNeedsValidation, secassessment.StageEvidenceInsufficient},
		// 3. SSRF
		{"ssrf_positive", "CWE-918", "ssrf", "Server fetched lab canary", "ssrf_canary_hit from authorized loopback", "Request blocked", "OOB callback received from lab canary", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"ssrf_contra_blocked", "CWE-918", "ssrf", "Egress blocked by proxy denied policy", "403", "Blocked", "proxy denied", 1, 1, secassessment.ImpactDecisionFalsePositiveCandidate, secassessment.StageEvidenceInsufficient},
		// 4. Broken Auth
		{"auth_positive", "CWE-287", "broken_auth", "Protected route bypass", "protected resource returned 200 without auth", "Expected 401", "Observed 200 JSON profile", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"auth_contra_public", "CWE-287", "broken_auth", "Intentionally public health probe endpoint", "returned 401", "401", "401", 1, 1, secassessment.ImpactDecisionFalsePositiveCandidate, secassessment.StageEvidenceInsufficient},
		// 5. Broken Access Control
		{"bac_positive", "CWE-639", "broken_access_control", "IDOR check", "expected 403 observed 200: user b accessed user a object", "HTTP 403 Forbidden", "HTTP 200 OK object returned to User B", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"bac_contra_denied", "CWE-639", "broken_access_control", "Authorization check returned 403 access denied", "403", "403", "403", 1, 1, secassessment.ImpactDecisionFalsePositiveCandidate, secassessment.StageEvidenceInsufficient},
		// 6. Security Misconfiguration
		{"misconfig_positive", "CWE-16", "security_misconfiguration", "Header missing on HTML", "Missing X-Content-Type-Options on text/html", "nosniff header present", "Missing X-Content-Type-Options header", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"misconfig_contra_csp_json", "CWE-693", "security_misconfiguration", "Missing CSP on api-only json endpoint", "Content-Type: application/json", "CSP header", "No CSP on JSON API", 1, 1, secassessment.ImpactDecisionFalsePositiveCandidate, secassessment.StageEvidenceInsufficient},
		// 7. Sensitive Information Exposure
		{"info_positive", "CWE-200", "sensitive_info_exposure", "Verbose error", "stack trace exposed internal_ip", "Generic error message", "Full stack trace returned", 2, 2, secassessment.ImpactDecisionValidated, secassessment.StageEvidenceValidated},
		{"info_contra_public", "CWE-798", "sensitive_info_exposure", "Synthetic non-secret fixture intended for disclosure", "demo", "public", "public", 1, 1, secassessment.ImpactDecisionFalsePositiveCandidate, secassessment.StageEvidenceInsufficient},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ef := enrichForClass(t, reg, projID, tc.cwe, tc.name, tc.desc, tc.snippet, []string{"ev-1"})
			rep, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
				ProjectID:           projID,
				SourceTable:         secassessment.SourceTableSecurityFindings,
				FindingID:           "f-1",
				Finding:             ef,
				RawFindingIntegrity: secassessment.DigestIntegrityMatch,
				ValidatorActor:      "qa_lead_1",
				Artifacts:           []secassessment.EvidenceArtifact{validArtifact("ev-1")},
				ExpectedBehavior:    tc.expected,
				ObservedBehavior:    tc.observed,
				ReproAttempts:       tc.reproAtt,
				ReproSucceeded:      tc.reproOk,
				AssessedAt:          now,
			})
			if err != nil {
				t.Fatalf("AssessProofOfImpact: %v", err)
			}
			if rep.VulnerabilityClass != tc.wantClass {
				t.Fatalf("want class=%s, got %s", tc.wantClass, rep.VulnerabilityClass)
			}
			if rep.Decision != tc.wantDec || rep.TargetEvidenceStage != tc.wantStage {
				t.Fatalf("%s: want decision=%s stage=%s, got decision=%s stage=%s summary=%q", tc.name, tc.wantDec, tc.wantStage, rep.Decision, rep.TargetEvidenceStage, rep.Impact.Summary)
			}
			if !rep.RequiresHumanConfirm {
				t.Fatalf("RequiresHumanConfirm must always be true")
			}
		})
	}
}

func TestProofOfImpact_SecurityGatesAndUnsupportedClass(t *testing.T) {
	reg, _ := vulnintel.NewDefaultRegistry()
	projID := "00000000-0000-0000-0000-000000000031"
	efXSS := enrichForClass(t, reg, projID, "CWE-79", "XSS", "Unescaped", `<script>x</script>`, []string{"ev-1"})

	// 1. Forbidden AI/scanner actors rejected.
	for _, actor := range []string{"", "llm", "ai_identifier_verifier", "zap", "scanner_passive"} {
		if _, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
			ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMatch, ValidatorActor: actor,
		}); !errors.Is(err, secassessment.ErrLLMCannotConfirm) {
			t.Fatalf("expected ErrLLMCannotConfirm for actor %q, got %v", actor, err)
		}
	}

	// 2. Cross-tenant project_id mismatch rejected.
	if _, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: "00000000-0000-0000-0000-000000000999", Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMatch, ValidatorActor: "qa_lead_1",
	}); !errors.Is(err, secassessment.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied on cross-tenant mismatch, got %v", err)
	}

	// 3. Active validation without scope/approval/non-destructive flags rejected.
	if _, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMatch, ValidatorActor: "qa_lead_1",
		ValidationMode: secassessment.ValidationModeAuthorizedLab, AuthorizedScopeVerified: true, ApprovalVerified: false, NonDestructiveOnly: true,
	}); !errors.Is(err, secassessment.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied without approval on active lab mode, got %v", err)
	}

	// 4. Raw finding digest MISMATCH / UNKNOWN_VERSION rejected fail-closed.
	if _, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMismatch, ValidatorActor: "qa_lead_1",
	}); !errors.Is(err, secassessment.ErrRawFindingDigestMismatch) {
		t.Fatalf("expected ErrRawFindingDigestMismatch, got %v", err)
	}
	if _, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityUnknownVersion, ValidatorActor: "qa_lead_1",
	}); !errors.Is(err, secassessment.ErrUnknownDigestVersion) {
		t.Fatalf("expected ErrUnknownDigestVersion, got %v", err)
	}

	// 5. No artifacts -> INSUFFICIENT_EVIDENCE.
	repNoEv, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMatch, ValidatorActor: "qa_lead_1",
	})
	if err != nil || repNoEv.Decision != secassessment.ImpactDecisionInsufficient {
		t.Fatalf("expected INSUFFICIENT_EVIDENCE without artifacts, got err=%v dec=%s", err, repNoEv.Decision)
	}

	// 6. Tampered artifact digest -> NEEDS_VALIDATION fail-closed.
	badArt := validArtifact("ev-bad")
	badArt.DigestSHA256 = strings.Repeat("b", 64)
	repTamper, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMatch, ValidatorActor: "qa_lead_1",
		Artifacts: []secassessment.EvidenceArtifact{badArt}, ReproAttempts: 2, ReproSucceeded: 2,
		ExpectedBehavior: "encoded", ObservedBehavior: "<script>x</script> executed in DOM",
	})
	if err != nil || repTamper.Decision != secassessment.ImpactDecisionNeedsValidation || repTamper.TargetEvidenceStage != secassessment.StageEvidenceInsufficient {
		t.Fatalf("expected tampered artifact blocked fail-closed, got err=%v dec=%s stage=%s", err, repTamper.Decision, repTamper.TargetEvidenceStage)
	}

	// 7. Unsupported vulnerability class returns NEEDS_VALIDATION honestly.
	efUnmapped, _ := secassessment.EnrichFindingWithRegistry(reg, secassessment.AssessmentFinding{
		ProjectID: projID, ToolID: "nuclei", RuleOrTemplateID: "custom-0", Title: "Unknown Issue",
		Description: "Custom behavior", Severity: "Low", EvidenceRefs: []string{"ev-1"},
	})
	repUnsup, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efUnmapped, RawFindingIntegrity: secassessment.DigestIntegrityMatch, ValidatorActor: "qa_lead_1",
		Artifacts: []secassessment.EvidenceArtifact{validArtifact("ev-1")},
	})
	if err != nil || repUnsup.VulnerabilityClass != "unsupported" || repUnsup.Decision != secassessment.ImpactDecisionNeedsValidation {
		t.Fatalf("expected unsupported class -> NEEDS_VALIDATION, got err=%v class=%s dec=%s", err, repUnsup.VulnerabilityClass, repUnsup.Decision)
	}

	// 8. Secret redaction in expected/observed behavior.
	repRed, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMatch, ValidatorActor: "qa_lead_1",
		Artifacts: []secassessment.EvidenceArtifact{validArtifact("ev-1")},
		ExpectedBehavior: "safe sk-SECRET-POI-DO-NOT-LEAK", ObservedBehavior: "leaked sk-SECRET-POI-DO-NOT-LEAK <script>x</script> executed",
		ReproAttempts: 2, ReproSucceeded: 2,
	})
	if err != nil || strings.Contains(repRed.Behavior.ExpectedBehavior+repRed.Behavior.ObservedBehavior, "sk-SECRET-POI-DO-NOT-LEAK") {
		t.Fatalf("secret leaked in ProofOfImpactReport behavior fields: %+v", repRed.Behavior)
	}
}

func TestProofOfImpact_DisposablePGIntegration(t *testing.T) {
	_, db := openDisposablePG(t)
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
	fx := seedFixtures(ctx, t, db, "poi")
	// Link evidence row to secFinding so loadLinkedArtifacts returns it cleanly.
	if _, err := db.ExecContext(ctx, `
		UPDATE evidence SET related_finding_type = 'security_finding', related_finding_id = $1::uuid WHERE id = $2::uuid`,
		fx.secFinding, fx.evID); err != nil {
		t.Fatalf("link evidence: %v", err)
	}

	ef, _ := secassessment.EnrichFindingWithRegistry(reg, secassessment.AssessmentFinding{
		ProjectID: fx.projectA, ToolID: "zap", RuleOrTemplateID: "40012",
		Title: "Reflected Cross-Site Scripting", Description: "Echoed input", Severity: "High", Confidence: "Medium",
		AffectedAsset: "http://dummy.lab:3000/search?q=1", EvidenceSnippet: "<b>echo</b>",
		EvidenceRefs: []string{fx.evID}, TaxonomyRefs: []secassessment.FrameworkReference{{Framework: secassessment.FrameworkMITRECWE, Code: "CWE-79"}},
	})
	if _, _, err := store.PersistInitialIngest(ctx, fx.projectA, secassessment.SourceTableSecurityFindings, fx.secFinding, ef, nil); err != nil {
		t.Fatalf("PersistInitialIngest: %v", err)
	}

	// 1. Run Proof of Impact with active authorized non-destructive lab proof.
	idemp := "poi-pg-1"
	rep, rec, idempotent, err := store.AssessAndPersistEvidenceValidation(ctx, reg, secassessment.AssessAndPersistProofOfImpactInput{
		ProjectID:               fx.projectA,
		SourceTable:             secassessment.SourceTableSecurityFindings,
		FindingID:               fx.secFinding,
		ValidatorActor:          "qa_lead_poi",
		UserID:                  &fx.userA,
		ValidationMode:          secassessment.ValidationModeAuthorizedLab,
		AuthorizedScopeVerified: true,
		ApprovalVerified:        true,
		NonDestructiveOnly:      true,
		ExpectedBehavior:        "User input HTML-encoded",
		ObservedBehavior:        "Unescaped <script>x</script> executed in sandbox DOM",
		ReproAttempts:           2,
		ReproSucceeded:          2,
		ExpectedArtifactDigests: map[string]string{fx.evID: strings.Repeat("b", 64)},
		IdempotencyKey:          &idemp,
	})
	if err != nil {
		t.Fatalf("AssessAndPersistEvidenceValidation: %v", err)
	}
	if idempotent || rep.Decision != secassessment.ImpactDecisionValidated || rec.EvidenceValidationStatus != secassessment.StageEvidenceValidated {
		t.Fatalf("expected EVIDENCE_VALIDATED (new), got idemp=%v dec=%s stage=%s", idempotent, rep.Decision, rec.EvidenceValidationStatus)
	}
	// Stage 3 Proof of Impact MUST NOT confirm Stage 4!
	if rec.ConfirmationStatus != secassessment.StageConfirmPotential {
		t.Fatalf("Proof of Impact MUST NOT auto-confirm finding; got %s", rec.ConfirmationStatus)
	}

	// 2. Idempotent replay yields zero duplicate rows.
	_, rec2, idemp2, err := store.AssessAndPersistEvidenceValidation(ctx, reg, secassessment.AssessAndPersistProofOfImpactInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		ValidatorActor: "qa_lead_poi", UserID: &fx.userA, ExpectedBehavior: "enc", ObservedBehavior: "<script>x</script> executed in DOM",
		ReproAttempts: 2, ReproSucceeded: 2, IdempotencyKey: &idemp,
	})
	if err != nil || !idemp2 || rec2.ID != rec.ID {
		t.Fatalf("expected idempotent replay of %s, got err=%v idemp=%v id=%s", rec.ID, err, idemp2, rec2.ID)
	}

	// 3. Human confirmation now succeeds ONLY after Stage 3 EVIDENCE_VALIDATED.
	cfm, _, err := store.PersistHumanConfirmation(ctx, secassessment.HumanConfirmationInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		UserID: fx.userA, ActorIdentity: "qa_lead_poi", DemonstratedImpact: "Non-destructive DOM script execution proven",
	})
	if err != nil || cfm.ConfirmationStatus != secassessment.StageConfirmConfirmed {
		t.Fatalf("expected human confirmation to succeed after EVIDENCE_VALIDATED, got err=%v status=%s", err, cfm.ConfirmationStatus)
	}

	// 4. Audit log recorded cleanly.
	var auditCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE event_type = 'secassessment.proof_of_impact_assessed' AND project_id = $1::uuid`, fx.projectA).Scan(&auditCount); err != nil {
		t.Fatalf("audit count query: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("expected exactly 1 proof_of_impact_assessed audit row, got %d", auditCount)
	}

	// 5. Cross-tenant & AI actor denied at persistence integration layer.
	if _, _, _, err := store.AssessAndPersistEvidenceValidation(ctx, reg, secassessment.AssessAndPersistProofOfImpactInput{
		ProjectID: fx.projectB, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		ValidatorActor: "qa_lead_poi", UserID: &fx.userB,
	}); err == nil {
		t.Fatalf("expected cross-tenant rejection")
	}
	if _, _, _, err := store.AssessAndPersistEvidenceValidation(ctx, reg, secassessment.AssessAndPersistProofOfImpactInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		ValidatorActor: "ai_identifier_verifier",
	}); !errors.Is(err, secassessment.ErrLLMCannotConfirm) {
		t.Fatalf("expected ErrLLMCannotConfirm, got %v", err)
	}

	// 6. Tampered raw finding blocks Stage 3 fail-closed.
	if _, err := db.ExecContext(ctx, `UPDATE security_findings SET title = 'TAMPERED POI' WHERE id = $1::uuid`, fx.secFinding); err != nil {
		t.Fatalf("tamper raw finding: %v", err)
	}
	if _, _, _, err := store.AssessAndPersistEvidenceValidation(ctx, reg, secassessment.AssessAndPersistProofOfImpactInput{
		ProjectID: fx.projectA, SourceTable: secassessment.SourceTableSecurityFindings, FindingID: fx.secFinding,
		ValidatorActor: "qa_lead_poi", UserID: &fx.userA,
	}); !errors.Is(err, secassessment.ErrRawFindingDigestMismatch) {
		t.Fatalf("expected ErrRawFindingDigestMismatch after tamper, got %v", err)
	}
}
