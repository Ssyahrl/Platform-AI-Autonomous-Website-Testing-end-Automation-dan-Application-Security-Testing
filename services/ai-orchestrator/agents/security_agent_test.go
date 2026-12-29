package agents

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

type fakeSecurityProvider struct {
	resp    orch.ChatResponse
	err     error
	lastReq orch.ChatRequest
}

func (f *fakeSecurityProvider) Check(context.Context) orch.CheckResult {
	return orch.CheckResult{Status: orch.StatusConnected}
}

func (f *fakeSecurityProvider) Chat(_ context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	f.lastReq = req
	if f.err != nil {
		return orch.ChatResponse{}, f.err
	}
	return f.resp, nil
}

func TestSecurityAgent_ValidTriageJSONModeAndRedaction(t *testing.T) {
	t.Parallel()
	fp := &fakeSecurityProvider{
		resp: orch.ChatResponse{
			ModelID: "qwen2.5-coder:3b",
			Content: `{"triage_status":"LIKELY_VALID","verified_cwe":"CWE-693","verified_owasp":"A05:2021","rationale":"Missing X-Content-Type-Options header observed with Cookie: sid=secret123","validation_steps":["Verify response header via GET"],"remediation_guidance":"Set X-Content-Type-Options: nosniff"}`,
		},
	}
	agent := &SecurityAgent{Provider: fp}
	res := agent.Analyze(context.Background(), SecurityFindingInput{
		FindingID:        "f-1",
		Tool:             "zap",
		RuleOrTemplateID: "10021",
		Title:            "X-Content-Type-Options Header Missing",
		AffectedURL:      "http://dummy-shop.lab:3000/?token=querysecret99",
		HTTPMethod:       "GET",
		Severity:         "Low",
		Confidence:       "Medium",
		CWEID:            "CWE-693",
		OWASPCategory:    "A05:2021",
		EvidenceRefs:     []string{"ev-zap-1"},
		EvidenceSnippet:  "Authorization: Bearer topsecretjwt",
	})
	if res.DeterministicFallback {
		t.Fatalf("unexpected fallback: %+v", res)
	}
	if !fp.lastReq.JSONMode || !fp.lastReq.DisableThinking {
		t.Fatalf("expected JSONMode=true and DisableThinking=true, got %+v", fp.lastReq)
	}
	if res.ConfirmationStatus != ConfirmationPotential {
		t.Fatalf("AI MUST NEVER confirm findings, got %q", res.ConfirmationStatus)
	}
	if res.TriageStatus != TriageLikelyValid || res.VerifiedCWE != "CWE-693" || res.VerifiedOWASP != "A05:2021" {
		t.Fatalf("unexpected triage result: %+v", res)
	}
	if strings.Contains(res.Rationale, "secret123") {
		t.Fatalf("secret leaked in rationale: %s", res.Rationale)
	}
	prompt := fp.lastReq.Messages[1].Content
	if !strings.Contains(prompt, "<untrusted_scanner_output>") {
		t.Fatal("missing prompt-injection delimiter")
	}
	if strings.Contains(prompt, "topsecretjwt") || strings.Contains(prompt, "querysecret99") {
		t.Fatalf("secret leaked in prompt: %s", prompt)
	}
}

func TestSecurityAgent_FailClosedCases(t *testing.T) {
	t.Parallel()
	baseIn := SecurityFindingInput{
		FindingID:        "f-2",
		Tool:             "nuclei",
		RuleOrTemplateID: "sentriq-missing-csp",
		Title:            "Missing CSP",
		AffectedURL:      "http://dummy-shop.lab:3000/",
		HTTPMethod:       "GET",
		CWEID:            "CWE-693",
		EvidenceRefs:     []string{"ev-nuc-1"},
	}

	cases := []struct {
		name     string
		in       SecurityFindingInput
		provider orch.Provider
		wantRsn  string
	}{
		{
			name:     "missing_evidence_refs",
			in:       SecurityFindingInput{FindingID: "f-noev", Tool: "zap", Title: "Test"},
			provider: &fakeSecurityProvider{},
			wantRsn:  "missing_evidence_refs",
		},
		{
			name:     "nil_provider",
			in:       baseIn,
			provider: nil,
			wantRsn:  "provider_unavailable",
		},
		{
			name:     "timeout",
			in:       baseIn,
			provider: &fakeSecurityProvider{err: context.DeadlineExceeded},
			wantRsn:  "ai_timeout",
		},
		{
			name:     "provider_error",
			in:       baseIn,
			provider: &fakeSecurityProvider{err: errors.New("boom")},
			wantRsn:  "ai_provider_error",
		},
		{
			name:     "markdown_fence_rejected",
			in:       baseIn,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: "```json\n{\"triage_status\":\"LIKELY_VALID\",\"rationale\":\"ok\"}\n```"}},
			wantRsn:  "invalid_ai_json",
		},
		{
			name:     "hallucinated_cwe_rejected",
			in:       baseIn,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: `{"triage_status":"LIKELY_VALID","verified_cwe":"CWE-99999","rationale":"guessed"}`}},
			wantRsn:  "hallucinated_cwe",
		},
		{
			name:     "hallucinated_owasp_rejected",
			in:       baseIn,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: `{"triage_status":"LIKELY_VALID","verified_owasp":"A99:2099","rationale":"guessed"}`}},
			wantRsn:  "hallucinated_owasp",
		},
		{
			name:     "confirmed_status_rejected",
			in:       baseIn,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: `{"triage_status":"CONFIRMED","rationale":"ai cannot confirm"}`}},
			wantRsn:  "invalid_ai_json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent := &SecurityAgent{Provider: tc.provider, Timeout: time.Second}
			res := agent.Analyze(context.Background(), tc.in)
			if !res.DeterministicFallback {
				t.Fatalf("expected DeterministicFallback=true, got %+v", res)
			}
			if res.FallbackReason != tc.wantRsn {
				t.Fatalf("fallback reason=%q, want %q", res.FallbackReason, tc.wantRsn)
			}
			if res.TriageStatus != TriageNeedsValidation {
				t.Fatalf("expected NEEDS_VALIDATION, got %q", res.TriageStatus)
			}
			if res.ConfirmationStatus != ConfirmationPotential {
				t.Fatalf("expected POTENTIAL, got %q", res.ConfirmationStatus)
			}
		})
	}
}
