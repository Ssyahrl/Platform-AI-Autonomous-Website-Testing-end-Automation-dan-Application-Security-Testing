package agents

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

type stubSAProvider struct {
	reply      string
	lastPrompt string
}

func (p *stubSAProvider) Check(context.Context) orch.CheckResult {
	return orch.CheckResult{Status: orch.StatusConnected}
}
func (p *stubSAProvider) Chat(_ context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	if len(req.Messages) > 1 {
		p.lastPrompt = req.Messages[1].Content
	}
	return orch.ChatResponse{Content: p.reply, ModelID: "stub-local-model"}, nil
}

func TestExtractBoundedCodeContextCrossFileAndGuards(t *testing.T) {
	repo := t.TempDir()
	handler := `package handler

import (
	"database/sql"
	"net/http"
)

func GetUser(db *sql.DB, r *http.Request) {
	id := r.URL.Query().Get("id")
	safeID := SanitizeID(id)
	_, _ = db.QueryContext(r.Context(), "SELECT * FROM users WHERE id = $1", safeID)
}
`
	helper := `package handler

import "strconv"

func SanitizeID(raw string) int {
	n, _ := strconv.Atoi(raw)
	return n
}
`
	_ = os.WriteFile(filepath.Join(repo, "handler.go"), []byte(handler), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "helper.go"), []byte(helper), 0o600)

	ctxSnap := ExtractBoundedCodeContext(repo, "handler.go", 9, 11, "semgrep")
	if !ctxSnap.ContextComplete || ctxSnap.Language != "go" {
		t.Fatalf("expected complete go context, got %+v", ctxSnap)
	}
	if ctxSnap.EnclosingFunction != "GetUser" {
		t.Fatalf("EnclosingFunction = %q, want GetUser", ctxSnap.EnclosingFunction)
	}
	if len(ctxSnap.Sources) == 0 || len(ctxSnap.Sinks) == 0 || len(ctxSnap.Sanitizers) == 0 {
		t.Fatalf("expected source/sink/sanitizer extracted, got %+v", ctxSnap)
	}
	if len(ctxSnap.RelatedFiles) != 1 || ctxSnap.RelatedFiles[0] != "helper.go" {
		t.Fatalf("expected cross-file helper.go relation, got %v", ctxSnap.RelatedFiles)
	}

	// Gitleaks MUST redact context window strictly.
	glSnap := ExtractBoundedCodeContext(repo, "handler.go", 9, 11, "gitleaks")
	if glSnap.ContextWindowRedacted != "[REDACTED_SECRET]" {
		t.Fatalf("expected gitleaks context redacted, got %q", glSnap.ContextWindowRedacted)
	}

	// Missing file -> incomplete context.
	missing := ExtractBoundedCodeContext(repo, "nope.go", 1, 1, "semgrep")
	if missing.ContextComplete || missing.MissingReason != "file_missing_or_symlink" {
		t.Fatalf("expected incomplete missing file context, got %+v", missing)
	}

	// Incomplete context blocks confirmed verdict fail-closed.
	prov := &stubSAProvider{reply: `{"verdict":"confirmed","severity":"High","file_path":"handler.go","line_start":9,"line_end":11,"phases_completed":["scope_check"],"rationale":"sqli","remediation_guidance":"bind"}`}
	agent := &SourceAuditAgent{
		Provider:     prov,
		ProviderKind: "ollama",
		VerifyLine:   func(p string, s, e int) bool { return p == "handler.go" && s == 9 && e == 11 },
	}
	resIncomplete := agent.Review(context.Background(), SourceAuditFindingInput{
		FindingID: "f1", Analyzer: "semgrep", FilePath: "handler.go", LineStart: 9, LineEnd: 11,
		PrivacyLevel: PrivacyConfidential, CodeContext: &missing,
	})
	if resIncomplete.Verdict != VerdictNeedsValidation || resIncomplete.Severity != nil || resIncomplete.FallbackReason != "incomplete_ast_context" {
		t.Fatalf("expected incomplete context downgraded to needs_validation/nil, got %+v", resIncomplete)
	}

	// Confidential repo blocked from cloud AI provider.
	cloudAgent := &SourceAuditAgent{
		Provider:     prov,
		ProviderKind: "openai",
		VerifyLine:   func(p string, s, e int) bool { return p == "handler.go" },
	}
	resCloud := cloudAgent.Review(context.Background(), SourceAuditFindingInput{
		FindingID: "f2", Analyzer: "semgrep", FilePath: "handler.go", LineStart: 9, LineEnd: 11,
		PrivacyLevel: PrivacyConfidential, CodeContext: &ctxSnap,
	})
	if resCloud.Verdict != VerdictNeedsValidation || resCloud.Severity != nil || resCloud.FallbackReason != "confidential_requires_local_model" {
		t.Fatalf("confidential repo must not go to cloud AI, got %+v", resCloud)
	}

	// Malformed AI output -> needs_validation with severity=nil.
	badProv := &stubSAProvider{reply: "```json\n{\"verdict\":\"confirmed\"}\n```"}
	badAgent := &SourceAuditAgent{
		Provider: badProv, ProviderKind: "ollama",
		VerifyLine: func(p string, s, e int) bool { return true },
	}
	resBad := badAgent.Review(context.Background(), SourceAuditFindingInput{
		FindingID: "f3", Analyzer: "semgrep", FilePath: "handler.go", LineStart: 9, LineEnd: 11,
		PrivacyLevel: PrivacyConfidential, CodeContext: &ctxSnap,
	})
	if resBad.Verdict != VerdictNeedsValidation || resBad.Severity != nil || !resBad.DeterministicFallback {
		t.Fatalf("malformed output must fall back to needs_validation/nil, got %+v", resBad)
	}

	// False positive verdict preserves nil severity and passes context into prompt.
	fpProv := &stubSAProvider{reply: `{"verdict":"false_positive","severity":"","file_path":"handler.go","line_start":9,"line_end":11,"phases_completed":["scope_check","path_line_verification","source_sink_trace","control_assessment","exploitability_check","verdict_calibration"],"rationale":"parameterized query and SanitizeID prevent SQLi","remediation_guidance":"keep parameterized queries"}`}
	fpAgent := &SourceAuditAgent{
		Provider: fpProv, ProviderKind: "ollama",
		VerifyLine: func(p string, s, e int) bool { return true },
	}
	resFP := fpAgent.Review(context.Background(), SourceAuditFindingInput{
		FindingID: "f4", Analyzer: "semgrep", FilePath: "handler.go", LineStart: 9, LineEnd: 11,
		PrivacyLevel: PrivacyConfidential, CodeContext: &ctxSnap,
	})
	if resFP.Verdict != VerdictFalsePositive || resFP.Severity != nil {
		t.Fatalf("expected false_positive with nil severity, got %+v", resFP)
	}
	if !strings.Contains(fpProv.lastPrompt, "helper.go") {
		t.Fatalf("expected cross-file context helper.go included in prompt, got:\n%s", fpProv.lastPrompt)
	}
}
