package report

import (
	"context"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/agents"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

// NarrativeResult carries the grounded executive summary produced by ReportingAgent
// (or its deterministic fallback) along with provenance metadata for ai_sessions/ai_messages.
type NarrativeResult struct {
	ExecutiveSummary string
	KeyRisks         []string
	Recommendations  []string
	DegradedMode     bool
	FallbackReason   string
	ProviderUsed     string
	ModelID          string
	TokensIn         int
	TokensOut        int
}

// NarrativeGenerator produces a grounded report narrative from authoritative SummaryStats.
type NarrativeGenerator interface {
	GenerateNarrative(ctx context.Context, actor ActorContext, stats SummaryStats) NarrativeResult
}

// ReportingAgentAdapter bridges secassessment.AICompleter to agents.ReportingAgent.
type ReportingAgentAdapter struct {
	Completer secassessment.AICompleter
	Timeout   time.Duration
}

type reportingCompleterProvider struct {
	completer secassessment.AICompleter
	caller    router.Caller
	lastModel string
	lastProv  string
}

func (p *reportingCompleterProvider) Check(context.Context) orch.CheckResult {
	return orch.CheckResult{Status: orch.StatusConnected}
}

func (p *reportingCompleterProvider) Chat(ctx context.Context, req orch.ChatRequest) (orch.ChatResponse, error) {
	resp, meta, err := p.completer.Complete(ctx, p.caller, router.Selection{
		Task: "report_generation",
	}, req)
	if err != nil {
		return orch.ChatResponse{}, err
	}
	p.lastModel = meta.ModelID
	p.lastProv = meta.AdapterKind
	return resp, nil
}

// GenerateNarrative invokes agents.ReportingAgent with deterministic fallback when AI is unavailable.
func (a *ReportingAgentAdapter) GenerateNarrative(ctx context.Context, actor ActorContext, stats SummaryStats) NarrativeResult {
	in := agents.ReportingSummaryInput{
		ProjectName:           stats.Project.Name,
		TestPlansTotal:        stats.TestPlans.Total,
		TestCasesTotal:        stats.TestCases.Total,
		ExecutionsTotal:       stats.Executions.JobsTotal,
		PassRatePercent:       stats.Executions.PassRatePercent,
		DefectsTotal:          stats.Defects.Total,
		DefectsOpen:           stats.Defects.OpenCount,
		SecurityFindingsTotal: stats.SecurityFindings.Total,
		SecurityFindingsOpen:  stats.SecurityFindings.OpenCount,
		SourceAuditTotal:      stats.SourceAuditFindings.Total,
		SourceAuditOpen:       stats.SourceAuditFindings.OpenCount,
		PagesTotal:            stats.PageCoverage.TotalPages,
		ElementsActiveInScope: stats.ElementCoverage.ActiveInScope,
		ElementsPending:       stats.ElementCoverage.PendingInScope,
		ElementsByDisposition: stats.ElementCoverage.ByDisposition,
	}

	var provider orch.Provider
	var rp *reportingCompleterProvider
	if a != nil && a.Completer != nil {
		rp = &reportingCompleterProvider{
			completer: a.Completer,
			caller:    router.Caller{UserID: actor.UserID},
		}
		provider = rp
	}

	agent := &agents.ReportingAgent{
		Provider: provider,
		Timeout:  a.Timeout,
	}
	out := agent.Summarize(ctx, in)
	provUsed := ""
	modelID := out.ModelID
	if rp != nil {
		provUsed = rp.lastProv
		if modelID == "" {
			modelID = rp.lastModel
		}
	}
	return NarrativeResult{
		ExecutiveSummary: strings.TrimSpace(out.ExecutiveSummary),
		KeyRisks:         out.KeyRisks,
		Recommendations:  out.Recommendations,
		DegradedMode:     out.DegradedMode,
		FallbackReason:   out.FallbackReason,
		ProviderUsed:     provUsed,
		ModelID:          modelID,
		TokensIn:         out.TokensIn,
		TokensOut:        out.TokensOut,
	}
}
