package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

// DefaultReportingAgentTimeout bounds ReportingAgent inference time.
const DefaultReportingAgentTimeout = 30 * time.Second

// ReportingSummaryInput holds deterministic database metrics passed to ReportingAgent.
// ReportingAgent MUST NEVER alter numbers or merge Defects, SecurityFindings, and SourceAuditFindings.
type ReportingSummaryInput struct {
	ProjectName           string         `json:"project_name"`
	TestPlansTotal        int            `json:"test_plans_total"`
	TestCasesTotal        int            `json:"test_cases_total"`
	ExecutionsTotal       int            `json:"executions_total"`
	PassRatePercent       float64        `json:"pass_rate_percent"`
	DefectsTotal          int            `json:"defects_total"`
	DefectsOpen           int            `json:"defects_open"`
	SecurityFindingsTotal int            `json:"security_findings_total"`
	SecurityFindingsOpen  int            `json:"security_findings_open"`
	SourceAuditTotal      int            `json:"source_audit_total"`
	SourceAuditOpen       int            `json:"source_audit_open"`
	PagesTotal            int            `json:"pages_total"`
	ElementsActiveInScope int            `json:"elements_active_in_scope"`
	ElementsPending       int            `json:"elements_pending"`
	ElementsByDisposition map[string]int `json:"elements_by_disposition,omitempty"`
}

// ReportingNarrativeResult is the grounded output returned by ReportingAgent.
type ReportingNarrativeResult struct {
	ExecutiveSummary string   `json:"executive_summary"`
	KeyRisks         []string `json:"key_risks"`
	Recommendations  []string `json:"recommendations"`
	DegradedMode     bool     `json:"degraded_mode"`
	FallbackReason   string   `json:"fallback_reason,omitempty"`
	ModelID          string   `json:"model_id,omitempty"`
	TokensIn         int      `json:"tokens_in"`
	TokensOut        int      `json:"tokens_out"`
}

// ReportingAgent synthesizes grounded executive narratives preserving 3-entity finding separation.
type ReportingAgent struct {
	Provider orch.Provider
	Timeout  time.Duration
}

// Summarize produces a grounded narrative or falls back cleanly to a deterministic summary.
func (a *ReportingAgent) Summarize(ctx context.Context, in ReportingSummaryInput) ReportingNarrativeResult {
	deterministic := buildDeterministicNarrative(in)
	if a == nil || a.Provider == nil {
		deterministic.DegradedMode = true
		deterministic.FallbackReason = "ai_provider_unconfigured"
		return deterministic
	}
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = DefaultReportingAgentTimeout
	}
	cCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawMetrics, _ := json.Marshal(in)
	temp := 0.1
	resp, err := a.Provider.Chat(cCtx, orch.ChatRequest{
		Messages: []orch.ChatMessage{
			{
				Role: "system",
				Content: "You are SENTRIQ's Reporting Agent. Return JSON only: " +
					"{\"executive_summary\":\"...\",\"key_risks\":[\"...\"],\"recommendations\":[\"...\"]}. " +
					"Keep Functional Defects, Dynamic Security Findings, and Source-Code Audit Findings strictly separate. " +
					"NEVER invent metrics, CVE IDs, or claim unconfirmed vulnerabilities are confirmed.",
			},
			{
				Role:    "user",
				Content: "Authoritative metrics JSON:\n" + string(rawMetrics),
			},
		},
		MaxTokens:       768,
		Temperature:     &temp,
		JSONMode:        true,
		DisableThinking: true,
	})
	if err != nil {
		deterministic.DegradedMode = true
		deterministic.FallbackReason = "ai_provider_error"
		return deterministic
	}

	cleaned := strings.TrimSpace(resp.Content)
	start := strings.IndexByte(cleaned, '{')
	end := strings.LastIndexByte(cleaned, '}')
	if start >= 0 && end > start {
		cleaned = cleaned[start : end+1]
	}
	var parsed struct {
		ExecutiveSummary string   `json:"executive_summary"`
		KeyRisks         []string `json:"key_risks"`
		Recommendations  []string `json:"recommendations"`
	}
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil || strings.TrimSpace(parsed.ExecutiveSummary) == "" {
		deterministic.DegradedMode = true
		deterministic.FallbackReason = "ai_output_invalid_json"
		return deterministic
	}

	return ReportingNarrativeResult{
		ExecutiveSummary: strings.TrimSpace(parsed.ExecutiveSummary),
		KeyRisks:         filterNonEmpty(parsed.KeyRisks, 8),
		Recommendations:  filterNonEmpty(parsed.Recommendations, 8),
		DegradedMode:     false,
		ModelID:          resp.ModelID,
		TokensIn:         resp.TokensIn,
		TokensOut:        resp.TokensOut,
	}
}

func buildDeterministicNarrative(in ReportingSummaryInput) ReportingNarrativeResult {
	summary := fmt.Sprintf(
		"Project %s recorded %d execution(s) with %.2f%% automation pass rate across %d test case(s). "+
			"Separate findings: %d functional defect(s) (%d open), %d dynamic security finding(s) (%d open), and %d source-code audit finding(s) (%d open). "+
			"Discovery inventory: %d page(s), %d active in-scope interactive element(s) (%d pending disposition).",
		in.ProjectName,
		in.ExecutionsTotal,
		in.PassRatePercent,
		in.TestCasesTotal,
		in.DefectsTotal, in.DefectsOpen,
		in.SecurityFindingsTotal, in.SecurityFindingsOpen,
		in.SourceAuditTotal, in.SourceAuditOpen,
		in.PagesTotal,
		in.ElementsActiveInScope,
		in.ElementsPending,
	)
	risks := []string{}
	if in.DefectsOpen > 0 {
		risks = append(risks, fmt.Sprintf("%d open functional defect(s) require triage and remediation.", in.DefectsOpen))
	}
	if in.SecurityFindingsOpen > 0 {
		risks = append(risks, fmt.Sprintf("%d open dynamic security finding(s) require verification.", in.SecurityFindingsOpen))
	}
	if in.SourceAuditOpen > 0 {
		risks = append(risks, fmt.Sprintf("%d open source-code audit finding(s) require review.", in.SourceAuditOpen))
	}
	recs := []string{}
	if in.ElementsPending > 0 {
		recs = append(recs, fmt.Sprintf("Assign test cases or explicit skip/block dispositions to %d pending in-scope element(s).", in.ElementsPending))
	}
	if in.SecurityFindingsOpen > 0 || in.SourceAuditOpen > 0 {
		recs = append(recs, "Complete Stage 3 evidence validation and Stage 4 human confirmation before marking findings CONFIRMED.")
	}
	return ReportingNarrativeResult{
		ExecutiveSummary: summary,
		KeyRisks:         risks,
		Recommendations:  recs,
	}
}

func filterNonEmpty(in []string, max int) []string {
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, s)
		if len(out) >= max {
			break
		}
	}
	return out
}
