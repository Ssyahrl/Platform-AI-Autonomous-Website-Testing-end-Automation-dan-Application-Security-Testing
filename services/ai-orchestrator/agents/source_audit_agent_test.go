package agents

import (
	"context"
	"strings"
	"testing"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

func TestSourceAuditAgent_VerifiedConfirmedAndGitleaksRedaction(t *testing.T) {
	t.Parallel()
	fp := &fakeSecurityProvider{
		resp: orch.ChatResponse{
			ModelID: "qwen2.5-coder:3b",
			Content: `{"verdict":"confirmed","severity":"High","file_path":"src/db.go","line_start":42,"line_end":45,"phases_completed":["scope_check","path_line_verification","source_sink_trace","control_assessment","exploitability_check","verdict_calibration"],"rationale":"Unsanitized query built with user input near ghp_1234567890abcdefghij","remediation_guidance":"Use parameterized query."}`,
		},
	}
	agent := &SourceAuditAgent{
		Provider:     fp,
		ProviderKind: orch.KindOllama,
		VerifyLine: func(relPath string, ls, le int) bool {
			return relPath == "src/db.go" && ls == 42 && le == 45
		},
	}
	res := agent.Review(context.Background(), SourceAuditFindingInput{
		FindingID:       "sa-1",
		Analyzer:        "semgrep",
		RuleID:          "sql-injection-concat",
		Category:        "risky_pattern",
		Title:           "SQL concatenation",
		FilePath:        "src/db.go",
		LineStart:       42,
		LineEnd:         45,
		SnippetRedacted: "db.Query(q + userInput) // token=AKIAIOSFODNN7EXAMPLE",
		PrivacyLevel:    PrivacyConfidential,
	})
	if res.DeterministicFallback || res.Verdict != VerdictConfirmed || res.Severity == nil || *res.Severity != "High" {
		t.Fatalf("unexpected verified result: %+v", res)
	}
	if !res.PathLineVerified || len(res.PhasesCompleted) != 6 {
		t.Fatalf("expected verified path and 6 phases, got %+v", res)
	}
	if !fp.lastReq.JSONMode || !fp.lastReq.DisableThinking {
		t.Fatalf("expected JSONMode=true and DisableThinking=true, got %+v", fp.lastReq)
	}
	if strings.Contains(res.Rationale, "ghp_1234567890") {
		t.Fatalf("secret leaked in rationale: %s", res.Rationale)
	}
	if strings.Contains(fp.lastReq.Messages[1].Content, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked in prompt: %s", fp.lastReq.Messages[1].Content)
	}
	if !strings.Contains(fp.lastReq.Messages[1].Content, "<untrusted_repo_snippet>") {
		t.Fatal("missing prompt-injection delimiter")
	}
}

func TestSourceAuditAgent_FailClosedInvariants(t *testing.T) {
	t.Parallel()
	baseIn := SourceAuditFindingInput{
		FindingID:       "sa-2",
		Analyzer:        "gitleaks",
		RuleID:          "generic-api-key",
		Title:           "Hardcoded API key",
		FilePath:        "config/env.go",
		LineStart:       10,
		LineEnd:         10,
		SnippetRedacted: "ghp_REAL_SECRET_VALUE_MUST_NOT_LEAK_12345",
		PrivacyLevel:    PrivacyStandard,
	}
	okVerifier := func(rel string, ls, le int) bool { return rel == "config/env.go" && ls == 10 && le == 10 }

	cases := []struct {
		name     string
		in       SourceAuditFindingInput
		kind     string
		verify   RepoLineVerifier
		provider orch.Provider
		wantRsn  string
	}{
		{
			name:     "path_traversal_rejected",
			in:       SourceAuditFindingInput{FindingID: "t1", Analyzer: "semgrep", FilePath: "../../etc/passwd", LineStart: 1, LineEnd: 1},
			kind:     orch.KindOllama,
			verify:   okVerifier,
			provider: &fakeSecurityProvider{},
			wantRsn:  "invalid_file_path",
		},
		{
			name:     "unverified_file_or_line",
			in:       baseIn,
			kind:     orch.KindOllama,
			verify:   func(string, int, int) bool { return false },
			provider: &fakeSecurityProvider{},
			wantRsn:  "unverified_file_or_line",
		},
		{
			name: "confidential_blocked_on_cloud",
			in: func() SourceAuditFindingInput {
				c := baseIn
				c.PrivacyLevel = PrivacyConfidential
				return c
			}(),
			kind:     orch.KindOpenAI,
			verify:   okVerifier,
			provider: &fakeSecurityProvider{},
			wantRsn:  "confidential_requires_local_model",
		},
		{
			name:     "hallucinated_file_path_rejected",
			in:       baseIn,
			kind:     orch.KindOllama,
			verify:   okVerifier,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: `{"verdict":"confirmed","severity":"High","file_path":"src/fake.go","line_start":10,"line_end":10,"rationale":"fake file"}`}},
			wantRsn:  "hallucinated_file_or_line",
		},
		{
			name:     "needs_validation_with_severity_rejected",
			in:       baseIn,
			kind:     orch.KindOllama,
			verify:   okVerifier,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: `{"verdict":"needs_validation","severity":"High","file_path":"config/env.go","line_start":10,"line_end":10,"rationale":"bad"}`}},
			wantRsn:  "invalid_ai_json",
		},
		{
			name:     "confirmed_without_line_verifier_rejected",
			in:       baseIn,
			kind:     orch.KindOllama,
			verify:   nil,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: `{"verdict":"confirmed","severity":"High","file_path":"config/env.go","line_start":10,"line_end":10,"rationale":"unverified"}`}},
			wantRsn:  "unverified_path_cannot_confirm",
		},
		{
			name:     "markdown_fence_rejected",
			in:       baseIn,
			kind:     orch.KindOllama,
			verify:   okVerifier,
			provider: &fakeSecurityProvider{resp: orch.ChatResponse{Content: "```json\n{}\n```"}},
			wantRsn:  "invalid_ai_json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent := &SourceAuditAgent{
				Provider:     tc.provider,
				ProviderKind: tc.kind,
				VerifyLine:   tc.verify,
				Timeout:      time.Second,
			}
			res := agent.Review(context.Background(), tc.in)
			if !res.DeterministicFallback {
				t.Fatalf("expected fallback, got %+v", res)
			}
			if res.FallbackReason != tc.wantRsn {
				t.Fatalf("fallback=%q want %q", res.FallbackReason, tc.wantRsn)
			}
			if res.Verdict != VerdictNeedsValidation || res.Severity != nil {
				t.Fatalf("migration 00012 invariant violated: verdict=%q severity=%v", res.Verdict, res.Severity)
			}
		})
	}
}
