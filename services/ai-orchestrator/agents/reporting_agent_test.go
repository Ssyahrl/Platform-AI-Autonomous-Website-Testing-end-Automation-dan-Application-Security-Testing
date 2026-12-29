package agents

import (
	"context"
	"errors"
	"strings"
	"testing"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

type stubReportingProvider struct {
	resp orch.ChatResponse
	err  error
}

func (s stubReportingProvider) Check(context.Context) orch.CheckResult {
	return orch.CheckResult{Status: orch.StatusConnected}
}

func (s stubReportingProvider) Chat(context.Context, orch.ChatRequest) (orch.ChatResponse, error) {
	return s.resp, s.err
}

func TestReportingAgent_FallbackAndStructuredSuccess(t *testing.T) {
	t.Parallel()
	in := ReportingSummaryInput{
		ProjectName:           "Shop Staging",
		TestCasesTotal:        12,
		ExecutionsTotal:       4,
		PassRatePercent:       75.0,
		DefectsTotal:          2,
		DefectsOpen:           1,
		SecurityFindingsTotal: 3,
		SecurityFindingsOpen:  2,
		SourceAuditTotal:      1,
		SourceAuditOpen:       1,
		PagesTotal:            5,
		ElementsActiveInScope: 20,
		ElementsPending:       3,
	}

	// Nil provider falls back cleanly with deterministic separation.
	resNil := (&ReportingAgent{}).Summarize(context.Background(), in)
	if !resNil.DegradedMode || !strings.Contains(resNil.ExecutiveSummary, "2 functional defect(s)") || !strings.Contains(resNil.ExecutiveSummary, "3 dynamic security finding(s)") {
		t.Fatalf("unexpected nil-provider fallback: %+v", resNil)
	}

	// Provider error falls back cleanly without panicking.
	resErr := (&ReportingAgent{Provider: stubReportingProvider{err: errors.New("offline")}}).Summarize(context.Background(), in)
	if !resErr.DegradedMode || resErr.FallbackReason != "ai_provider_error" {
		t.Fatalf("expected degraded error fallback, got %+v", resErr)
	}

	// Valid JSON response succeeds with model metadata.
	resOK := (&ReportingAgent{Provider: stubReportingProvider{resp: orch.ChatResponse{
		Content:   `{"executive_summary":"Separated summary OK","key_risks":["Open defect"],"recommendations":["Close pending elements"]}`,
		ModelID:   "qwen3:4b",
		TokensIn:  120,
		TokensOut: 40,
	}}}).Summarize(context.Background(), in)
	if resOK.DegradedMode || resOK.ExecutiveSummary != "Separated summary OK" || resOK.TokensIn != 120 {
		t.Fatalf("unexpected structured result: %+v", resOK)
	}
}
