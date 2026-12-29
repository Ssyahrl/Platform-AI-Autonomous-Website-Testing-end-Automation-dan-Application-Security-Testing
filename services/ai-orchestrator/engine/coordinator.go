package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

// CoordinatedRunRequest defines the Orchestrator-owned end-to-end handoff between
// QA Agent (planning + evaluation) and Automation Agent (authorized step execution).
// Neither agent ever invokes the other directly.
type CoordinatedRunRequest struct {
	Caller        router.Caller
	ModelConfigID string
	Objective     string
	Envelope      EnvelopeSnapshot
	Pages         []ObservedPageRef
	Elements      []ObservedElementRef
	InitialObs    ObservationInput
	MaxScenarios  int
	ModelTimeout  time.Duration
	ActionTimeout time.Duration
	MaxLLMRetries int
	NowFn         func() time.Time
}

// ScenarioOutcome pairs a validated TestScenario with its execution result and QA evaluation.
type ScenarioOutcome struct {
	Scenario   TestScenario      `json:"scenario"`
	RunResult  ScenarioRunResult `json:"run_result"`
	Evaluation QAEvaluation      `json:"evaluation"`
}

// CoordinatedRunResult summarizes the Orchestrator-coordinated multi-agent lifecycle.
type CoordinatedRunResult struct {
	FinalPhase        LifecyclePhase    `json:"final_phase"`
	TerminationReason string            `json:"termination_reason"`
	Plan              QAScenarioPlan    `json:"plan"`
	Outcomes          []ScenarioOutcome `json:"outcomes"`
	ReplansUsed       int               `json:"replans_used"`
	TotalTokensIn     int               `json:"total_tokens_in"`
	TotalTokensOut    int               `json:"total_tokens_out"`
}

// AgentCoordinator mediates:
// Observation -> QA Agent (Plan) -> Orchestrator Authorization/Budget -> Automation Agent (Execute)
// -> Bounded Replan (if requested) -> QA Agent (Evaluate) -> Complete/Stop.
type AgentCoordinator struct {
	QA         QAPlanner
	Automation AutomationExecutor
	Verifier   EnvelopeVerifier
	Audit      AuditSink
}

// Run executes the coordinated multi-agent lifecycle inside req.Envelope.
func (c *AgentCoordinator) Run(ctx context.Context, req CoordinatedRunRequest) (CoordinatedRunResult, error) {
	if c.QA == nil || c.Automation == nil || c.Verifier == nil {
		return CoordinatedRunResult{FinalPhase: PhaseFailed}, errors.New("engine: coordinator missing required dependencies")
	}
	env := req.Envelope
	if err := c.Verifier.VerifyActive(ctx, env); err != nil {
		return CoordinatedRunResult{FinalPhase: PhaseFailed, TerminationReason: "APPROVAL_INVALID"}, fmt.Errorf("%w: %v", ErrApprovalInvalid, err)
	}

	budget := &BudgetState{CurrentPages: req.InitialObs.PagesVisited}
	out := CoordinatedRunResult{}

	// 1. OBSERVE -> QA AGENT (Scenario Planning)
	plan, planUsage, err := c.QA.Plan(ctx, QAPlanningRequest{
		Caller:        req.Caller,
		ModelConfigID: req.ModelConfigID,
		Objective:     req.Objective,
		Envelope:      env,
		Pages:         req.Pages,
		Elements:      req.Elements,
		MaxScenarios:  req.MaxScenarios,
		ModelTimeout:  req.ModelTimeout,
		MaxLLMRetries: req.MaxLLMRetries,
	})
	budget.TokensIn += int64(planUsage.TokensIn)
	budget.TokensOut += int64(planUsage.TokensOut)
	out.TotalTokensIn += planUsage.TokensIn
	out.TotalTokensOut += planUsage.TokensOut
	if err != nil {
		out.FinalPhase = PhaseFailed
		out.TerminationReason = "QA_PLAN_FAILED"
		return out, err
	}
	out.Plan = plan
	c.emit(ctx, "coordinator.plan_approved", env, 0, PhaseAuthorize, map[string]any{"scenarios": len(plan.Scenarios)})

	// 2. ORCHESTRATOR -> AUTOMATION AGENT -> QA AGENT (Evaluation)
	// Command sequences always start at 1 (monotonic per execution attempt, matching ADR-017 cmd_1.json).
	curObs := req.InitialObs
	var nextCmdSeq uint64 = 1
	for _, sc := range plan.Scenarios {
		if err := ctx.Err(); err != nil {
			out.FinalPhase = PhaseFailed
			out.TerminationReason = "CANCELLED"
			return out, err
		}
		if err := c.Verifier.VerifyActive(ctx, env); err != nil {
			out.FinalPhase = PhaseFailed
			out.TerminationReason = "APPROVAL_INVALID"
			return out, fmt.Errorf("%w: %v", ErrApprovalInvalid, err)
		}
		if err := budget.CheckStep(env); err != nil {
			out.FinalPhase = PhaseComplete
			out.TerminationReason = "BUDGET_EXHAUSTED"
			out.ReplansUsed = budget.ReplansUsed
			return out, nil
		}

		replanHint := ""
		var runRes ScenarioRunResult
		for {
			var execErr error
			runRes, execErr = c.Automation.ExecuteScenario(ctx, ApprovedScenarioHandoff{
				Caller:                 req.Caller,
				ModelConfigID:          req.ModelConfigID,
				Scenario:               sc,
				ApprovedByOrchestrator: true, // Orchestrator verified approval & envelope above.
				Envelope:               env,
				VerifiedElements:       req.Elements,
				InitialObs:             curObs,
				StartCmdSeq:            nextCmdSeq,
				Budget:                 budget,
				ReplanHint:             replanHint,
				ModelTimeout:           req.ModelTimeout,
				ActionTimeout:          req.ActionTimeout,
				MaxLLMRetries:          req.MaxLLMRetries,
				NowFn:                  req.NowFn,
			})
			out.TotalTokensIn += runRes.TotalTokensIn
			out.TotalTokensOut += runRes.TotalTokensOut
			if runRes.LastCmdSeq >= nextCmdSeq {
				nextCmdSeq = runRes.LastCmdSeq + 1
			}
			if runRes.LastObsSeq > curObs.Seq {
				curObs.Seq = runRes.LastObsSeq
			}

			if errors.Is(execErr, ErrReplanRequired) && runRes.ReplanReq != nil {
				if !budget.CanReplan(env) {
					out.ReplansUsed = budget.ReplansUsed
					out.FinalPhase = PhaseComplete
					out.TerminationReason = "BUDGET_EXHAUSTED"
					// Still evaluate what was actually observed (do not fabricate pass).
					eval, evUsage, _ := c.QA.Evaluate(ctx, QAEvaluationRequest{
						Caller: req.Caller, ModelConfigID: req.ModelConfigID,
						Envelope: env, Scenario: sc, RunResult: runRes,
						ModelTimeout: req.ModelTimeout, MaxLLMRetries: req.MaxLLMRetries,
					})
					out.TotalTokensIn += evUsage.TokensIn
					out.TotalTokensOut += evUsage.TokensOut
					out.Outcomes = append(out.Outcomes, ScenarioOutcome{Scenario: sc, RunResult: runRes, Evaluation: eval})
					return out, nil
				}
				budget.ReplansUsed++
				out.ReplansUsed = budget.ReplansUsed
				replanHint = runRes.ReplanReq.SuggestedHint
				c.emit(ctx, "coordinator.replan", env, nextCmdSeq, PhaseReplan, map[string]any{
					"scenario_id":  sc.ScenarioID,
					"replans_used": budget.ReplansUsed,
				})
				continue
			}

			if execErr != nil {
				out.FinalPhase = runRes.FinalPhase
				out.TerminationReason = runRes.TerminationReason
				return out, execErr
			}
			break
		}

		eval, evUsage, evErr := c.QA.Evaluate(ctx, QAEvaluationRequest{
			Caller:        req.Caller,
			ModelConfigID: req.ModelConfigID,
			Envelope:      env,
			Scenario:      sc,
			RunResult:     runRes,
			ModelTimeout:  req.ModelTimeout,
			MaxLLMRetries: req.MaxLLMRetries,
		})
		budget.TokensIn += int64(evUsage.TokensIn)
		budget.TokensOut += int64(evUsage.TokensOut)
		out.TotalTokensIn += evUsage.TokensIn
		out.TotalTokensOut += evUsage.TokensOut
		if evErr != nil {
			out.FinalPhase = PhaseFailed
			out.TerminationReason = "QA_EVAL_FAILED"
			return out, evErr
		}
		out.Outcomes = append(out.Outcomes, ScenarioOutcome{Scenario: sc, RunResult: runRes, Evaluation: eval})

		if runRes.TerminationReason == "BUDGET_EXHAUSTED" || runRes.TerminationReason == "TOKEN_BUDGET_EXHAUSTED" {
			out.FinalPhase = PhaseComplete
			out.TerminationReason = runRes.TerminationReason
			out.ReplansUsed = budget.ReplansUsed
			return out, nil
		}
		if runRes.Blocked {
			out.FinalPhase = PhaseBlocked
			out.TerminationReason = "BARRIER_BLOCKED"
			out.ReplansUsed = budget.ReplansUsed
			return out, nil
		}
	}

	out.FinalPhase = PhaseComplete
	out.TerminationReason = "COMPLETED"
	out.ReplansUsed = budget.ReplansUsed
	c.emit(ctx, "coordinator.completed", env, nextCmdSeq-1, PhaseComplete, map[string]any{
		"outcomes":     len(out.Outcomes),
		"replans_used": out.ReplansUsed,
	})
	return out, nil
}

func (c *AgentCoordinator) emit(ctx context.Context, eventType string, env EnvelopeSnapshot, seq uint64, phase LifecyclePhase, meta map[string]any) {
	if c.Audit == nil {
		return
	}
	c.Audit.Emit(ctx, AuditEvent{
		EventType:   orch.Sanitize(eventType),
		ProjectID:   env.ProjectID,
		ExecutionID: env.ExecutionID,
		Seq:         seq,
		Phase:       phase,
		Metadata:    meta,
	})
}
