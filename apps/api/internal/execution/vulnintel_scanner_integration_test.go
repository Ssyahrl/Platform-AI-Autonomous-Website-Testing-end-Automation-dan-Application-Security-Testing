package execution_test

import (
	"context"
	"strings"
	"testing"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

type memRouterStore struct {
	configs []orch.Config
}

func (s memRouterStore) ListEnabled(_ context.Context, userID string) ([]orch.Config, error) {
	var out []orch.Config
	for _, c := range s.configs {
		if c.OwnerUserID == userID && c.IsEnabled {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s memRouterStore) Get(_ context.Context, userID, configID string) (orch.Config, error) {
	for _, c := range s.configs {
		if c.OwnerUserID == userID && c.ID == configID {
			return c, nil
		}
	}
	return orch.Config{}, router.ErrConfigNotFound
}

type fakeChatProvider struct {
	resp string
	seen *[]orch.ChatMessage
}

func (p fakeChatProvider) Kind() string { return "fake" }
func (p fakeChatProvider) Check(context.Context) orch.CheckResult {
	return orch.CheckResult{Status: orch.StatusConnected}
}
func (p fakeChatProvider) Chat(_ context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	if p.seen != nil {
		*p.seen = append(*p.seen, req.Messages...)
	}
	return orch.ChatResponse{Content: p.resp, TokensIn: 50, TokensOut: 25}, nil
}

// TestScannerToVulnIntelAndRouterPrivacyIntegration tests the full in-process integration:
// ZAP / Nuclei / Source Audit converters -> E7-T04-1 vulnintel.Registry -> AIIdentifierVerifier
// -> real router.Router Privacy Gate & per-user BYOAI isolation (no live LLM, DB, or Docker).
func TestScannerToVulnIntelAndRouterPrivacyIntegration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	projID := "11111111-1111-4111-8111-111111111111"

	reg, err := execution.DefaultVulnIntelRegistry()
	if err != nil {
		t.Fatalf("DefaultVulnIntelRegistry: %v", err)
	}

	// 1. ZAP XSS alert derives verified A03:2021 (NOT blindly forced A05:2021).
	zapFindings, err := execution.ConvertZAPAlertToAssessmentFindings(projID, "job-z", "res-z", execution.ZAPAlertItem{
		Tool: "zap", PluginID: "40012", Name: "Cross Site Scripting", RiskCode: "3", Confidence: "2", CWEID: "79",
		Desc: "Echoed param with bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		Instances: []execution.ZAPAlertInstance{{
			URI: "https://lab.example/search?q=1", Method: "GET", Param: "q", Evidence: "<b>test</b>",
		}},
	}, []string{"ev-zap-1"})
	if err != nil || len(zapFindings) != 1 {
		t.Fatalf("ConvertZAPAlertToAssessmentFindings: %v len=%d", err, len(zapFindings))
	}
	for _, ref := range zapFindings[0].TaxonomyRefs {
		if ref.Framework == secassessment.FrameworkOWASPTop10 && ref.Code != "A03:2021" {
			t.Fatalf("ZAP CWE-79 should derive A03:2021, got %s", ref.Code)
		}
	}

	// 2. Nuclei finding with unmapped proprietary template stays honest (no forced A05:2021).
	nucFinding, err := execution.ConvertNucleiItemToAssessmentFinding(projID, "job-n", "res-n", execution.NucleiFindingItem{
		Tool: "nuclei", TemplateID: "custom-unknown", Name: "Proprietary Banner", Severity: "low",
		MatchedAt: "https://lab.example/",
	}, []string{"ev-nuc-1"})
	if err != nil {
		t.Fatalf("ConvertNucleiItemToAssessmentFinding: %v", err)
	}
	for _, ref := range nucFinding.TaxonomyRefs {
		if ref.Framework == secassessment.FrameworkOWASPTop10 {
			t.Fatalf("Nuclei unmapped finding must not force OWASP %s", ref.Code)
		}
	}

	// 3. Source Audit finding preserves [REDACTED_SECRET] and maps CWE-798 -> VULN-SRC-HARDCODED_SECRET.
	saNorm, saIn, err := execution.ConvertSourceAuditItem(projID, "job-s", "res-s", nil, execution.SourceAuditItem{
		Tool: "gitleaks", RuleID: "generic-api-key", FilePath: "cfg/app.go", LineStart: 10, LineEnd: 10,
		Severity: "High", CWEID: "CWE-798", Title: "Hardcoded API Credential",
		SnippetRedacted: "should-be-overwritten",
	}, []string{"ev-sa-1"})
	if err != nil {
		t.Fatalf("ConvertSourceAuditItem: %v", err)
	}
	if saIn.Severity != nil || saNorm.EvidenceSnippet != "[REDACTED_SECRET]" {
		t.Fatalf("Source Audit invariants broken: sev=%v snippet=%q", saIn.Severity, saNorm.EvidenceSnippet)
	}

	// 4. Route through real router.Router with Cloud vs Local privacy gate.
	var cloudSeen []orch.ChatMessage
	store := memRouterStore{configs: []orch.Config{
		{ID: "cfg-cloud-a", OwnerUserID: "user-a", ProviderType: orch.ProviderCloud, AdapterKind: "openai", ModelID: "m-cloud", IsEnabled: true, IsDefault: true},
	}}
	rt, err := router.New(store, func(cfg orch.Config) (orch.Provider, error) {
		return fakeChatProvider{
			resp: `{"schema_version":"vuln_identifier_verification.v1","verdict":"ACCEPT","accepted_identifiers":["CWE-79"],"rejected_identifiers":[],"taxonomy_matches":true,"confidence":"High","confidence_score":0.85,"rationale":"Evidence matches CWE-79."}`,
			seen: &cloudSeen,
		}, nil
	}, nil)
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	verifier := &secassessment.AIIdentifierVerifier{Registry: reg, Completer: rt}

	// 3b. Deterministic-only (verifier=nil) keeps unmapped proprietary Nuclei finding strictly UNMAPPED.
	detEnriched, detSum, err := execution.EnrichAndVerifyScannerFindings(ctx, reg, nil, router.Caller{UserID: "user-a"}, projID, "", false, []secassessment.AssessmentFinding{zapFindings[0], nucFinding, saNorm})
	if err != nil {
		t.Fatalf("deterministic EnrichAndVerifyScannerFindings: %v", err)
	}
	if detSum.Total != 3 || detSum.Mapped < 2 || detSum.Unmapped != 1 || detEnriched[1].MappingStatus != secassessment.MappingUnmapped {
		t.Fatalf("expected deterministic UNMAPPED for proprietary Nuclei finding, got sum=%+v status=%s", detSum, detEnriched[1].MappingStatus)
	}

	// Non-confidential call succeeds, redacts secrets, catches hallucination on unmapped finding, and never promotes Confirmation.
	all := []secassessment.AssessmentFinding{zapFindings[0], nucFinding, saNorm}
	enriched, sum, err := execution.EnrichAndVerifyScannerFindings(ctx, reg, verifier, router.Caller{UserID: "user-a"}, projID, "", false, all)
	if err != nil {
		t.Fatalf("EnrichAndVerifyScannerFindings: %v", err)
	}
	if sum.Total != 3 || sum.Mapped < 2 || sum.Unmapped != 1 {
		t.Fatalf("unexpected enrichment summary: %+v", sum)
	}
	if enriched[0].Lifecycle.AIVerification != secassessment.StageAIVerified || enriched[0].Lifecycle.Confirmation != secassessment.StageConfirmPotential {
		t.Fatalf("unexpected ZAP lifecycle: %+v", enriched[0].Lifecycle)
	}
	// On the unmapped Nuclei finding, the stub LLM hallucinated CWE-79; guardrail MUST reject fail-closed!
	if enriched[1].Lifecycle.AIVerification != secassessment.StageAIRejectedHallucination || enriched[1].MappingStatus != secassessment.MappingNeedsValidation || len(enriched[1].AIVerification.AcceptedIdentifiers) != 0 {
		t.Fatalf("expected hallucination on unmapped finding rejected fail-closed, got stage=%s status=%s ai=%+v", enriched[1].Lifecycle.AIVerification, enriched[1].MappingStatus, enriched[1].AIVerification)
	}
	if enriched[2].RawFinding.EvidenceSnippet != "[REDACTED_SECRET]" {
		t.Fatalf("Source Audit evidence snippet altered: %q", enriched[2].RawFinding.EvidenceSnippet)
	}
	for _, msg := range cloudSeen {
		if strings.Contains(msg.Content, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
			t.Fatalf("bearer token leaked to cloud provider: %s", msg.Content)
		}
	}

	// Confidential target with ONLY cloud config -> Privacy Gate blocks cloud egress, verifier falls back cleanly!
	confEnriched, _, err := execution.EnrichAndVerifyScannerFindings(ctx, reg, verifier, router.Caller{UserID: "user-a"}, projID, "", true, []secassessment.AssessmentFinding{zapFindings[0]})
	if err != nil {
		t.Fatalf("confidential fallback error: %v", err)
	}
	if !confEnriched[0].AIVerification.DeterministicOnly || confEnriched[0].Lifecycle.AIVerification != secassessment.StageAIDegradedFallback {
		t.Fatalf("expected privacy-blocked deterministic fallback, got %+v", confEnriched[0].AIVerification)
	}

	// Cross-user isolation: user-b has zero configs -> SKIPPED_NO_MODEL deterministic fallback (never uses user-a's config).
	userBEnriched, _, err := execution.EnrichAndVerifyScannerFindings(ctx, reg, verifier, router.Caller{UserID: "user-b"}, projID, "", false, []secassessment.AssessmentFinding{zapFindings[0]})
	if err != nil {
		t.Fatalf("user-b fallback error: %v", err)
	}
	if userBEnriched[0].Lifecycle.AIVerification != secassessment.StageAISkippedNoModel || !userBEnriched[0].AIVerification.DeterministicOnly {
		t.Fatalf("expected user-b isolated fallback, got %+v", userBEnriched[0].AIVerification)
	}
}
