package secassessment

import (
	"context"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

func makeFindingWithCWE(projID, tool, rule, title, desc, cwe, snippet string, evRefs []string) AssessmentFinding {
	return AssessmentFinding{
		ProjectID:        projID,
		ToolID:           tool,
		RuleOrTemplateID: rule,
		Title:            title,
		Description:      desc,
		Severity:         "High",
		Confidence:       "Medium",
		AffectedAsset:    "http://dummy.lab:3000/endpoint",
		EvidenceSnippet:  snippet,
		EvidenceRefs:     evRefs,
		TaxonomyRefs: []FrameworkReference{
			{Framework: FrameworkMITRECWE, Code: cwe},
		},
	}
}

func TestPromptGrounding_ValidCandidateClasses(t *testing.T) {
	reg, err := vulnintel.NewDefaultRegistry()
	if err != nil {
		t.Fatalf("NewDefaultRegistry: %v", err)
	}
	caller := router.Caller{UserID: "u-ground", IsOwner: true}
	projID := "00000000-0000-0000-0000-000000000010"

	cases := []struct {
		name     string
		tool     string
		rule     string
		title    string
		desc     string
		cwe      string
		snippet  string
		wantVuln string
	}{
		{"XSS", "zap", "40012", "Reflected XSS Indicator", "Untrusted input executes script in browser context.", "CWE-79", "<input value='q'>", "VULN-WEB-XSS"},
		{"SQLi", "nuclei", "sqli-err", "SQL Injection Pattern", "Untrusted input alters database query structure.", "CWE-89", "SELECT * FROM users WHERE id=" + "'1'", "VULN-WEB-SQLI"},
		{"SSRF", "nuclei", "ssrf-url", "SSRF Outbound Fetch", "Server fetches attacker-influenced network destination.", "CWE-918", "http.Get(req.URL.Query().Get(\"next\"))", "VULN-WEB-SSRF"},
		{"Auth", "zap", "auth-weak", "Broken Authentication", "Weak or missing authentication controls on API endpoint.", "CWE-287", "missing JWT verification middleware", "VULN-API-BROKEN_AUTH"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ef, err := EnrichFindingWithRegistry(reg, makeFindingWithCWE(projID, tc.tool, tc.rule, tc.title, tc.desc, tc.cwe, tc.snippet, []string{"ev-1"}))
			if err != nil {
				t.Fatalf("EnrichFindingWithRegistry: %v", err)
			}
			if !ef.RegistryClassification.Matched || ef.RegistryClassification.VulnerabilityID != tc.wantVuln {
				t.Fatalf("expected registry match %s, got matched=%v id=%s", tc.wantVuln, ef.RegistryClassification.Matched, ef.RegistryClassification.VulnerabilityID)
			}

			var capturedReq orch.ChatRequest
			comp := &stubCompleter{fn: func(_ context.Context, _ router.Caller, _ router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
				capturedReq = req
				return orch.ChatResponse{
					Content: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["` + tc.cwe + `"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.86,"rationale":"Evidence matches candidate description."}`,
				}, router.Usage{AdapterKind: "stub", ModelID: "m1"}, nil
			}}
			v := &AIIdentifierVerifier{Registry: reg, Completer: comp}
			got, res, err := v.Verify(context.Background(), VerifyIdentifierRequest{
				Caller: caller, ProjectID: projID, Confidential: true, Finding: ef, EvidencePresent: true,
			})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !capturedReq.JSONMode {
				t.Fatalf("JSONMode must stay true")
			}
			sys := capturedReq.Messages[0].Content
			usr := capturedReq.Messages[1].Content
			if !strings.Contains(sys, "vuln_identifier_verify.v2") || res.PromptVersion != "vuln_identifier_verify.v2" {
				t.Fatalf("expected prompt version v2 in system prompt and result, got %q", res.PromptVersion)
			}
			for _, must := range []string{
				"CandidateAvailable: true",
				"VulnerabilityID: " + tc.wantVuln,
				"Description: ",
				`AllowedVerifiedIdentifiers: ["` + tc.cwe + `"`,
				"AllowedIdentifierMappings:",
				`ProposedIdentifiers: ["` + tc.cwe + `"`,
				"<untrusted_page_data>",
			} {
				if !strings.Contains(usr, must) {
					t.Fatalf("user prompt missing %q:\n%s", must, usr)
				}
			}
			if strings.Contains(usr, tc.cwe+"(CWE)") {
				t.Fatalf("legacy ambiguous format %s(CWE) must not appear in grounded prompt", tc.cwe)
			}
			if got.Lifecycle.AIVerification != StageAIVerified || res.Verdict != VerdictAccept {
				t.Fatalf("expected VERIFIED/ACCEPT, got stage=%s verdict=%s", got.Lifecycle.AIVerification, res.Verdict)
			}
			if got.Lifecycle.Confirmation != StageConfirmPotential {
				t.Fatalf("AI ACCEPT must NEVER confirm vulnerability")
			}
		})
	}
}

func TestPromptGrounding_FailClosedGuardrails(t *testing.T) {
	reg, _ := vulnintel.NewDefaultRegistry()
	caller := router.Caller{UserID: "u-guard", IsOwner: true}
	projID := "00000000-0000-0000-0000-000000000010"

	// 1. No candidate match -> CandidateAvailable: false & AllowedVerifiedIdentifiers: []
	efUnmapped, _ := EnrichFindingWithRegistry(reg, AssessmentFinding{
		ProjectID: projID, ToolID: "nuclei", RuleOrTemplateID: "custom-x", Title: "Unknown Custom Header",
		Description: "Custom telemetry header", Severity: "Informational", EvidenceRefs: []string{"ev-1"},
	})
	var usrUnmapped string
	compUnmappedAccept := &stubCompleter{fn: func(_ context.Context, _ router.Caller, _ router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
		usrUnmapped = req.Messages[1].Content
		return orch.ChatResponse{
			Content: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":[],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.9,"rationale":"Accept anyway"}`,
		}, router.Usage{AdapterKind: "stub", ModelID: "m1"}, nil
	}}
	vU := &AIIdentifierVerifier{Registry: reg, Completer: compUnmappedAccept}
	gotU, resU, err := vU.Verify(context.Background(), VerifyIdentifierRequest{
		Caller: caller, ProjectID: projID, Finding: efUnmapped, EvidencePresent: true,
	})
	if err != nil {
		t.Fatalf("Verify unmapped: %v", err)
	}
	if !strings.Contains(usrUnmapped, "CandidateAvailable: false") || !strings.Contains(usrUnmapped, "AllowedVerifiedIdentifiers: []") {
		t.Fatalf("expected CandidateAvailable: false in prompt:\n%s", usrUnmapped)
	}
	if gotU.Lifecycle.AIVerification != StageAIUnmapped || resU.Verdict != VerdictUnmapped {
		t.Fatalf("ACCEPT without matched entry must fail closed to UNMAPPED, got stage=%s verdict=%s", gotU.Lifecycle.AIVerification, resU.Verdict)
	}

	// 2. ACCEPT with empty accepted_identifiers or taxonomy_matches=false downgraded fail-closed.
	efXSS, _ := EnrichFindingWithRegistry(reg, makeFindingWithCWE(projID, "zap", "40012", "XSS", "Echoed input", "CWE-79", "<b>x</b>", []string{"ev-1"}))
	for _, payload := range []string{
		`{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":[],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.9,"rationale":"empty accept"}`,
		`{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-79"],"rejected_identifiers":[],"taxonomy_matches":false,"confidence":"High","confidence_score":0.9,"rationale":"mismatch flag"}`,
	} {
		comp := &stubCompleter{fn: func(_ context.Context, _ router.Caller, _ router.Selection, _ orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
			return orch.ChatResponse{Content: payload}, router.Usage{AdapterKind: "stub", ModelID: "m1"}, nil
		}}
		g, r, e := (&AIIdentifierVerifier{Registry: reg, Completer: comp}).Verify(context.Background(), VerifyIdentifierRequest{
			Caller: caller, ProjectID: projID, Finding: efXSS, EvidencePresent: true,
		})
		if e != nil || g.Lifecycle.AIVerification == StageAIVerified || r.Verdict == VerdictAccept {
			t.Fatalf("invalid ACCEPT payload must downgrade fail-closed: stage=%s verdict=%s payload=%s", g.Lifecycle.AIVerification, r.Verdict, payload)
		}
	}

	// 3. Wrong-class candidate claimed (CWE-89 on VULN-WEB-XSS) -> REJECTED_HALLUCINATION.
	compWrong := &stubCompleter{fn: func(_ context.Context, _ router.Caller, _ router.Selection, _ orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
		return orch.ChatResponse{
			Content: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-89"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.9,"rationale":"Confused SQLi with XSS"}`,
		}, router.Usage{AdapterKind: "stub", ModelID: "m1"}, nil
	}}
	gotW, resW, err := (&AIIdentifierVerifier{Registry: reg, Completer: compWrong}).Verify(context.Background(), VerifyIdentifierRequest{
		Caller: caller, ProjectID: projID, Finding: efXSS, EvidencePresent: true,
	})
	if err != nil || gotW.Lifecycle.AIVerification != StageAIRejectedHallucination || len(resW.AcceptedIdentifiers) != 0 {
		t.Fatalf("expected REJECTED_HALLUCINATION for wrong class CWE-89 on XSS, got stage=%s res=%+v", gotW.Lifecycle.AIVerification, resW)
	}

	// 4. Contradictory evidence (REJECT) -> NEEDS_VALIDATION, never VERIFIED/CONFIRMED.
	compRej := &stubCompleter{fn: func(_ context.Context, _ router.Caller, _ router.Selection, _ orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
		return orch.ChatResponse{
			Content: `{"schema_version":"vuln_identifier_verification.v1","verdict":"REJECT","accepted_identifiers":[],"rejected_identifiers":["CWE-79"],"taxonomy_matches":false,"confidence":"Medium","confidence_score":0.7,"rationale":"Output is HTML-escaped plain text, contradicting XSS."}`,
		}, router.Usage{AdapterKind: "stub", ModelID: "m1"}, nil
	}}
	gotR, resR, err := (&AIIdentifierVerifier{Registry: reg, Completer: compRej}).Verify(context.Background(), VerifyIdentifierRequest{
		Caller: caller, ProjectID: projID, Finding: efXSS, EvidencePresent: true,
	})
	if err != nil || gotR.Lifecycle.AIVerification != StageAINeedsValidation || resR.Verdict != VerdictReject || gotR.Lifecycle.Confirmation != StageConfirmPotential {
		t.Fatalf("expected REJECT -> NEEDS_VALIDATION/POTENTIAL, got stage=%s verdict=%s confirm=%s", gotR.Lifecycle.AIVerification, resR.Verdict, gotR.Lifecycle.Confirmation)
	}

	// 5. Missing evidence + secret marker redaction inside prompt.
	efSecret, _ := EnrichFindingWithRegistry(reg, makeFindingWithCWE(projID, "zap", "40012", "XSS", "Marker sk-SECRET-DO-NOT-LEAK-2E", "CWE-79", "<b>x</b>", nil))
	var capturedSecretPrompt string
	compNoEv := &stubCompleter{fn: func(_ context.Context, _ router.Caller, _ router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
		capturedSecretPrompt = req.Messages[1].Content
		return orch.ChatResponse{
			Content: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-79"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.9,"rationale":"Title looks like XSS"}`,
		}, router.Usage{AdapterKind: "stub", ModelID: "m1"}, nil
	}}
	gotNE, resNE, err := (&AIIdentifierVerifier{Registry: reg, Completer: compNoEv}).Verify(context.Background(), VerifyIdentifierRequest{
		Caller: caller, ProjectID: projID, Confidential: true, Finding: efSecret, EvidencePresent: false,
	})
	if err != nil || gotNE.Lifecycle.AIVerification != StageAINeedsValidation || resNE.Verdict != VerdictNeedsValidation {
		t.Fatalf("missing evidence must downgrade ACCEPT to NEEDS_VALIDATION, got stage=%s verdict=%s", gotNE.Lifecycle.AIVerification, resNE.Verdict)
	}
	if strings.Contains(capturedSecretPrompt, "sk-SECRET-DO-NOT-LEAK-2E") {
		t.Fatalf("secret leaked into LLM user prompt")
	}
}

func TestEvidenceContradictionGuardrail_PositiveNegativeBoundaryAndContradictory(t *testing.T) {
	reg, err := vulnintel.NewDefaultRegistry()
	if err != nil {
		t.Fatalf("NewDefaultRegistry: %v", err)
	}
	caller := router.Caller{UserID: "u-contra", IsOwner: true}
	projID := "00000000-0000-0000-0000-000000000020"

	cases := []struct {
		name      string
		cwe       string
		desc      string
		snippet   string
		wantStage AIVerificationStageStatus
		wantVerdict AIVerifyVerdict
	}{
		// Positive XSS cases (MUST remain VERIFIED).
		{"positive_unescaped_script", "CWE-79", "Query param echoed unescaped in HTML body", `<input value="<script>x</script>">`, StageAIVerified, VerdictAccept},
		{"positive_plain_html_reflection", "CWE-79", "User input reflected in HTML response", `<input value="test">`, StageAIVerified, VerdictAccept},
		{"boundary_mixed_escaped_and_active_img", "CWE-79", "One field escaped, another unescaped", `&lt;script&gt; <img src=x onerror=alert(1)>`, StageAIVerified, VerdictAccept},
		{"boundary_json_with_dom_sink", "CWE-79", "API returns JSON rendered via element.innerHTML", `Content-Type: application/json; body={"msg":"<x>"}`, StageAIVerified, VerdictAccept},
		{"positive_javascript_uri", "CWE-79", "Unvalidated redirect URL in anchor href", `<a href="javascript:alert(1)">go</a>`, StageAIVerified, VerdictAccept},
		{"positive_attr_breakout", "CWE-79", "Input breaks out of HTML attribute", `value="test"><b id=1>`, StageAIVerified, VerdictAccept},
		// Non-XSS class MUST NOT be affected by XSS contradiction rules.
		{"non_xss_sqli_json_unaffected", "CWE-89", "Untrusted input alters SQL query", `Content-Type: application/json; err="SQL syntax"`, StageAIVerified, VerdictAccept},
		// Contradictory XSS cases (MUST downgrade ACCEPT fail-closed to NEEDS_VALIDATION).
		{"contra_live_escaped_script_json", "CWE-79", "Output is strictly HTML-escaped as plain text &lt;script&gt; inside Content-Type: application/json; non-executable text node only, no browser script execution possible.", `Content-Type: application/json; body={"q":"&lt;script&gt;"}`, StageAINeedsValidation, VerdictNeedsValidation},
		{"contra_hex_entity_encoded", "CWE-79", "Reflected parameter encoded as HTML entity", `&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;`, StageAINeedsValidation, VerdictNeedsValidation},
		{"contra_json_without_html_or_dom_sink", "CWE-79", "REST endpoint echoes string in JSON field", `Content-Type: application/json; body={"q":"hello"}`, StageAINeedsValidation, VerdictNeedsValidation},
		{"contra_explicit_non_executable_text", "CWE-79", "Output is properly html-escaped; cannot execute script", `rendered_value`, StageAINeedsValidation, VerdictNeedsValidation},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ef, err := EnrichFindingWithRegistry(reg, makeFindingWithCWE(projID, "zap", "40012", "Alert", tc.desc, tc.cwe, tc.snippet, []string{"ev-1"}))
			if err != nil {
				t.Fatalf("EnrichFindingWithRegistry: %v", err)
			}
			var gotReq orch.ChatRequest
			var auditEvents []string
			comp := &stubCompleter{fn: func(_ context.Context, _ router.Caller, _ router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error) {
				gotReq = req
				return orch.ChatResponse{
					Content: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["` + tc.cwe + `"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.9,"rationale":"LLM accepted."}`,
				}, router.Usage{AdapterKind: "stub", ModelID: "m1"}, nil
			}}
			v := &AIIdentifierVerifier{
				Registry:  reg,
				Completer: comp,
				Audit: func(_ context.Context, e auditlog.EntryInput) error {
					auditEvents = append(auditEvents, e.EventType)
					return nil
				},
			}
			got, res, err := v.Verify(context.Background(), VerifyIdentifierRequest{
				Caller: caller, ProjectID: projID, Confidential: true, Finding: ef, EvidencePresent: true,
			})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !gotReq.JSONMode || !gotReq.DisableThinking {
				t.Fatalf("expected JSONMode=true and DisableThinking=true, got JSONMode=%v DisableThinking=%v", gotReq.JSONMode, gotReq.DisableThinking)
			}
			if got.Lifecycle.AIVerification != tc.wantStage || res.Verdict != tc.wantVerdict {
				t.Fatalf("%s: want stage=%s verdict=%s, got stage=%s verdict=%s rationale=%q", tc.name, tc.wantStage, tc.wantVerdict, got.Lifecycle.AIVerification, res.Verdict, res.Rationale)
			}
			if got.Lifecycle.Confirmation != StageConfirmPotential {
				t.Fatalf("AI verification MUST NOT confirm finding")
			}
			if tc.wantStage == StageAINeedsValidation && len(res.AcceptedIdentifiers) != 0 {
				t.Fatalf("downgraded contradictory case must clear accepted_identifiers, got %v", res.AcceptedIdentifiers)
			}
			if tc.wantStage == StageAINeedsValidation {
				foundAudit := false
				for _, ev := range auditEvents {
					if ev == "secassessment.vulnintel_evidence_contradiction" {
						foundAudit = true
					}
				}
				if !foundAudit {
					t.Fatalf("expected contradiction audit event, got %v", auditEvents)
				}
			}
		})
	}
}
