package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/prompts"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

const (
	defaultModelTimeout  = 45 * time.Second
	defaultActionTimeout = 45 * time.Second
	maxLLMRetriesHardCap = 2 // total llm_attempts <= 3
)

// Orchestrator executes the controlled autonomous loop:
// OBSERVE -> THINK -> PLAN -> AUTHORIZE -> ACT -> VERIFY -> REPLAN -> COMPLETE.
type Orchestrator struct {
	Completer  Completer
	Registry   *ToolRegistry
	Store      TurnStore
	Issuer     CommandIssuer
	ObsSource  ObservationSource
	Verifier   EnvelopeVerifier
	Audit      AuditSink
}

// Run executes the bounded loop strictly within cfg.Envelope and records every transition
// through the authoritative TurnStore before any command is issued to the worker.
func (o *Orchestrator) Run(ctx context.Context, cfg RunConfig, initialObs ObservationInput) (RunResult, error) {
	if o.Completer == nil || o.Store == nil || o.Issuer == nil || o.ObsSource == nil || o.Verifier == nil {
		return RunResult{FinalPhase: PhaseFailed}, errors.New("engine: missing required orchestrator dependencies")
	}
	reg := o.Registry
	if reg == nil {
		reg = NewDefaultToolRegistry()
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	modelTimeout := cfg.ModelTimeout
	if modelTimeout <= 0 {
		modelTimeout = defaultModelTimeout
	}
	actionTimeout := cfg.ActionTimeout
	if actionTimeout <= 0 {
		actionTimeout = defaultActionTimeout
	}
	maxLLMRetries := cfg.MaxLLMRetries
	if maxLLMRetries < 0 {
		maxLLMRetries = 0
	}
	if maxLLMRetries > maxLLMRetriesHardCap {
		maxLLMRetries = maxLLMRetriesHardCap
	}

	env := cfg.Envelope
	if env.AttemptNumber < 1 || env.AttemptNumber > 2 {
		return RunResult{FinalPhase: PhaseFailed}, fmt.Errorf("%w: invalid attempt_number %d", ErrEnvelopeDenied, env.AttemptNumber)
	}
	if err := o.Verifier.VerifyActive(ctx, env); err != nil {
		o.emit(ctx, "turn.rejected", env, initialObs.Seq, PhaseAuthorize, map[string]any{"reason": "approval_invalid"})
		return RunResult{FinalPhase: PhaseFailed, TerminationReason: "APPROVAL_INVALID", LastError: orch.Sanitize(err.Error())}, fmt.Errorf("%w: %v", ErrApprovalInvalid, err)
	}

	budget := BudgetState{CurrentPages: initialObs.PagesVisited}
	res := RunResult{}
	obs := initialObs
	replanHint := ""
	var pendingRetryOfSeq uint64
	var pendingToolRetryCount int
	var lastIssuedSeq uint64

	for {
		// Cancellation checkpoint before OBSERVE.
		if err := ctx.Err(); err != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "CANCELLED"
			res.LastError = err.Error()
			o.emit(ctx, "turn.cancelled", env, obs.Seq, PhaseFailed, map[string]any{"phase": PhaseObserve})
			return res, err
		}

		// Live approval / plan_hash checkpoint every turn.
		if err := o.Verifier.VerifyActive(ctx, env); err != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "APPROVAL_INVALID"
			res.LastError = orch.Sanitize(err.Error())
			o.emit(ctx, "turn.rejected", env, obs.Seq, PhaseAuthorize, map[string]any{"reason": "approval_revoked_or_expired"})
			return res, fmt.Errorf("%w: %v", ErrApprovalInvalid, err)
		}

		// ── 1. OBSERVE ──────────────────────────────────────────────────────
		now := nowFn().UTC()
		if obs.PagesVisited > budget.CurrentPages {
			budget.CurrentPages = obs.PagesVisited
		}
		budget.ObserveStateHash(obs.TurnStateHash)
		res.LastObsSeq = obs.Seq

		obsRec := TurnPersistRecord{
			Seq:              obs.Seq,
			ProjectID:        env.ProjectID,
			SessionID:        env.SessionID,
			AgentName:        "orchestrator",
			State:            TurnStateObserved,
			ObsSeq:           obs.Seq,
			ObsSHA256:        obs.ObsSHA256,
			ObservedURL:      orch.Sanitize(obs.ObservedURL),
			TurnStateHash:    obs.TurnStateHash,
			ReasoningStep:    budget.ReasoningSteps,
			ReplanCount:      budget.ReplansUsed,
			RepeatStateCount: budget.RepeatStateCount,
			ObservedAt:       now,
		}
		if err := o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec); err != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "DB_PERSISTENCE_FAILED"
			res.LastError = orch.Sanitize(err.Error())
			return res, fmt.Errorf("%w: %v", ErrPersistenceFailed, err)
		}
		o.emit(ctx, "turn.observed", env, obs.Seq, PhaseObserve, map[string]any{
			"observation_type": obs.ObservationType,
			"pages_visited":    budget.CurrentPages,
			"repeat_state":     budget.RepeatStateCount,
		})

		if obs.ObservationType == "barrier" {
			obsRec.State = TurnStateBlocked
			obsRec.TerminationReason = "BARRIER_BLOCKED"
			obsRec.VerificationStatus = VerifyBarrierBlocked
			obsRec.CompletedAt = now
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseBlocked
			res.TerminationReason = "BARRIER_BLOCKED"
			o.emit(ctx, "turn.stopped", env, obs.Seq, PhaseBlocked, map[string]any{"reason": "BARRIER_BLOCKED"})
			return res, nil
		}
		if obs.ObservationType == "completed" {
			obsRec.State = TurnStateApplied
			obsRec.VerificationStatus = VerifyVerified
			obsRec.CompletedAt = now
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseComplete
			res.TerminationReason = "COMPLETED"
			o.emit(ctx, "turn.completed", env, obs.Seq, PhaseComplete, map[string]any{"turns": res.TurnsExecuted})
			return res, nil
		}

		// Budget check BEFORE spending an LLM call.
		if err := budget.CheckStep(env); err != nil {
			reason := "BUDGET_EXHAUSTED"
			if env.RepeatStateLimit > 0 && budget.RepeatStateCount >= env.RepeatStateLimit {
				reason = "REPEAT_STATE_LIMIT"
			}
			obsRec.State = TurnStateEnvelopeStop
			obsRec.TerminationReason = reason
			obsRec.ReplayBlocked = true
			obsRec.VerificationStatus = VerifyEnvelopeRejected
			obsRec.CompletedAt = now
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseComplete
			res.TerminationReason = reason
			o.emit(ctx, "turn.stopped", env, obs.Seq, PhaseAuthorize, map[string]any{"reason": reason})
			return res, nil
		}

		// ── 2. THINK (Bounded LLM Retry + Token Budget + Timeout) ───────────
		req := orch.ChatRequest{
			Messages: []orch.ChatMessage{
				{Role: "system", Content: prompts.AutonomousTurnSystemPrompt()},
				{
					Role: "user",
					Content: prompts.BuildAutonomousTurnUserPrompt(
						env.Mode, env.MutationPolicy, env.AllowedHosts,
						budget.ReasoningSteps+1, env.MaxReasoningSteps,
						budget.ReplansUsed, env.MaxReplans,
						obs.ObservedURL, obs.PageTitle, obs.Summary, replanHint,
					),
				},
			},
		}
		estTokens := orch.EstimateTokens(req.Messages)
		if err := budget.CheckTokenBudget(env, estTokens); err != nil {
			obsRec.State = TurnStateEnvelopeStop
			obsRec.TerminationReason = "TOKEN_BUDGET_EXHAUSTED"
			obsRec.ReplayBlocked = true
			obsRec.VerificationStatus = VerifyEnvelopeRejected
			obsRec.CompletedAt = nowFn().UTC()
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseComplete
			res.TerminationReason = "TOKEN_BUDGET_EXHAUSTED"
			o.emit(ctx, "turn.stopped", env, obs.Seq, PhaseThink, map[string]any{"reason": "TOKEN_BUDGET_EXHAUSTED"})
			return res, nil
		}

		var chatResp orch.ChatResponse
		var usage router.Usage
		var llmErr error
		llmAttempts := 0
		for attempt := 1; attempt <= maxLLMRetries+1; attempt++ {
			llmAttempts = attempt
			thinkCtx, cancel := context.WithTimeout(ctx, modelTimeout)
			chatResp, usage, llmErr = o.Completer.Complete(thinkCtx, cfg.Caller, router.Selection{
				ConfigID:     cfg.ModelConfigID,
				Task:         "autonomous_turn",
				Confidential: env.Confidential,
			}, req)
			cancel()
			if llmErr == nil {
				break
			}
			if ctx.Err() != nil {
				res.FinalPhase = PhaseFailed
				res.TerminationReason = "CANCELLED"
				res.LastError = ctx.Err().Error()
				return res, ctx.Err()
			}
			pe, isPE := orch.AsProviderError(llmErr)
			if !(isPE && pe.IsTransient()) && !errors.Is(llmErr, context.DeadlineExceeded) {
				break
			}
		}
		if llmErr != nil {
			obsRec.State = TurnStateFailed
			obsRec.TerminationReason = "LLM_TIMEOUT_OR_ERROR"
			obsRec.LLMAttempts = llmAttempts
			obsRec.VerificationStatus = VerifyFailed
			obsRec.CompletedAt = nowFn().UTC()
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "LLM_TIMEOUT_OR_ERROR"
			res.LastError = orch.Sanitize(llmErr.Error())
			o.emit(ctx, "turn.failed", env, obs.Seq, PhaseThink, map[string]any{"llm_attempts": llmAttempts, "error": res.LastError})
			return res, llmErr
		}

		budget.TokensIn += int64(usage.TokensIn)
		budget.TokensOut += int64(usage.TokensOut)
		res.TotalTokensIn += usage.TokensIn
		res.TotalTokensOut += usage.TokensOut

		// ── 3. PLAN (Strict Decision Decoding) ──────────────────────────────
		dec, parseErr := reg.ParseModelDecision(chatResp.Content)
		if parseErr != nil {
			obsRec.State = TurnStateFailed
			obsRec.TerminationReason = "INVALID_TOOL_CALL"
			obsRec.LLMAttempts = llmAttempts
			obsRec.ProviderUsed = usage.AdapterKind
			obsRec.ModelUsed = usage.ModelID
			obsRec.TokensIn = usage.TokensIn
			obsRec.TokensOut = usage.TokensOut
			obsRec.VerificationStatus = VerifyFailed
			obsRec.CompletedAt = nowFn().UTC()
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "INVALID_TOOL_CALL"
			res.LastError = orch.Sanitize(parseErr.Error())
			o.emit(ctx, "turn.rejected", env, obs.Seq, PhasePlan, map[string]any{"reason": "INVALID_TOOL_CALL"})
			return res, parseErr
		}
		o.emit(ctx, "turn.decided", env, obs.Seq, PhasePlan, map[string]any{
			"action":       dec.Action,
			"llm_attempts": llmAttempts,
			"model":        usage.ModelID,
		})

		// ── 4. AUTHORIZE (Server-Derived Mutability & Immutable Envelope) ───
		derivedMutating, risk, authErr := reg.AuthorizeDecision(dec, env, obs.ElementMeta)
		if authErr != nil {
			obsRec.State = TurnStateEnvelopeStop
			obsRec.TerminationReason = "ENVELOPE_EXPANSION_REQUIRES_APPROVAL"
			obsRec.ReplayBlocked = true
			obsRec.CmdAction = dec.Action
			obsRec.CmdTarget = orch.Sanitize(firstNonEmpty(dec.TargetURL, dec.Target))
			obsRec.CmdIsMutating = derivedMutating
			obsRec.LLMAttempts = llmAttempts
			obsRec.ThoughtSummary = orch.Sanitize(dec.Rationale)
			obsRec.VerificationStatus = VerifyEnvelopeRejected
			obsRec.ProviderUsed = usage.AdapterKind
			obsRec.ModelUsed = usage.ModelID
			obsRec.TokensIn = usage.TokensIn
			obsRec.TokensOut = usage.TokensOut
			obsRec.CompletedAt = nowFn().UTC()
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "ENVELOPE_EXPANSION_REQUIRES_APPROVAL"
			res.LastError = orch.Sanitize(authErr.Error())
			o.emit(ctx, "turn.rejected", env, obs.Seq, PhaseAuthorize, map[string]any{
				"action": dec.Action,
				"risk":   string(risk),
				"reason": orch.Sanitize(authErr.Error()),
			})
			return res, authErr
		}

		// Handle explicit model stop cleanly.
		if dec.Action == "stop" {
			obsRec.State = TurnStateApplied
			obsRec.TerminationReason = orch.Sanitize(dec.StopReason)
			obsRec.CmdAction = "stop"
			obsRec.LLMAttempts = llmAttempts
			obsRec.ThoughtSummary = orch.Sanitize(dec.Rationale)
			obsRec.VerificationStatus = VerifyVerified
			obsRec.ProviderUsed = usage.AdapterKind
			obsRec.ModelUsed = usage.ModelID
			obsRec.TokensIn = usage.TokensIn
			obsRec.TokensOut = usage.TokensOut
			obsRec.CompletedAt = nowFn().UTC()
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, obsRec)
			res.FinalPhase = PhaseComplete
			res.TerminationReason = obsRec.TerminationReason
			o.emit(ctx, "turn.completed", env, obs.Seq, PhaseComplete, map[string]any{"stop_reason": obsRec.TerminationReason})
			return res, nil
		}

		// Enforce read-only tool retry invariant (mutating actions NEVER retry).
		toolRetryCount := pendingToolRetryCount
		retryOfSeq := pendingRetryOfSeq
		if derivedMutating && (toolRetryCount > 0 || retryOfSeq > 0) {
			toolRetryCount = 0
			retryOfSeq = 0
		}
		pendingToolRetryCount = 0
		pendingRetryOfSeq = 0

		nextCmdSeq := lastIssuedSeq + 1
		if obs.Seq > lastIssuedSeq {
			nextCmdSeq = obs.Seq
		}
		issueNow := nowFn().UTC()
		budget.ReasoningSteps++
		res.ReasoningSteps = budget.ReasoningSteps

		cmd := AuthorizedCommand{
			Seq:              nextCmdSeq,
			ExpectedObsSeq:   obs.Seq,
			Action:           dec.Action,
			Target:           dec.Target,
			TargetURL:        dec.TargetURL,
			Method:           strings.ToUpper(strings.TrimSpace(dec.Method)),
			DerivedMutating:  derivedMutating,
			EndpointRisk:     risk,
			ValueRef:         dec.ValueRef,
			Value:            dec.Value,
			AccountID:        dec.AccountID,
			MaxActionTimeSec: int(actionTimeout / time.Second),
			ToolRetryCount:   toolRetryCount,
			RetryOfSeq:       retryOfSeq,
			IssuedAt:         issueNow,
		}

		// ── 5. DB-FIRST CMD_ISSUED COMMIT (MUST succeed before ACT!) ────────
		cmdRec := obsRec
		cmdRec.Seq = nextCmdSeq
		cmdRec.State = TurnStateCmdIssued
		cmdRec.CmdSeq = nextCmdSeq
		cmdRec.CmdAction = cmd.Action
		cmdRec.CmdTarget = orch.Sanitize(firstNonEmpty(cmd.TargetURL, cmd.Target))
		cmdRec.CmdIsMutating = derivedMutating
		cmdRec.ReasoningStep = budget.ReasoningSteps
		cmdRec.ReplanCount = budget.ReplansUsed
		cmdRec.RepeatStateCount = budget.RepeatStateCount
		cmdRec.LLMAttempts = llmAttempts
		cmdRec.ToolRetryCount = toolRetryCount
		cmdRec.RetryOfSeq = retryOfSeq
		cmdRec.ThoughtSummary = orch.Sanitize(dec.Rationale)
		cmdRec.ProviderUsed = usage.AdapterKind
		cmdRec.ModelUsed = usage.ModelID
		cmdRec.TokensIn = usage.TokensIn
		cmdRec.TokensOut = usage.TokensOut
		cmdRec.CmdIssuedAt = issueNow

		if err := o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, cmdRec); err != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "DB_PERSISTENCE_FAILED"
			res.LastError = orch.Sanitize(err.Error())
			o.emit(ctx, "turn.failed", env, nextCmdSeq, PhaseAuthorize, map[string]any{"reason": "DB_PERSISTENCE_FAILED"})
			return res, fmt.Errorf("%w: %v", ErrPersistenceFailed, err)
		}
		o.emit(ctx, "turn.authorized", env, nextCmdSeq, PhaseAuthorize, map[string]any{
			"action":      cmd.Action,
			"is_mutating": derivedMutating,
			"risk":        string(risk),
		})

		// ── 6. ACT (Stage / Dispatch command AFTER DB commit) ───────────────
		if err := o.Issuer.IssueCommand(ctx, cmd); err != nil {
			failRec := cmdRec
			failRec.State = TurnStateFailed
			failRec.TerminationReason = "CMD_STAGE_WRITE_FAILED"
			failRec.ReplayBlocked = true
			failRec.VerificationStatus = VerifyFailed
			failRec.CompletedAt = nowFn().UTC()
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, failRec)
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "CMD_STAGE_WRITE_FAILED"
			res.LastError = orch.Sanitize(err.Error())
			o.emit(ctx, "turn.failed", env, nextCmdSeq, PhaseAct, map[string]any{"reason": "CMD_STAGE_WRITE_FAILED"})
			return res, err
		}
		lastIssuedSeq = nextCmdSeq
		res.LastCmdSeq = nextCmdSeq
		res.TurnsExecuted++
		o.emit(ctx, "turn.acted", env, nextCmdSeq, PhaseAct, map[string]any{"action": cmd.Action})

		// ── 7. VERIFY (Wait for next observation & evaluate status) ─────────
		nextObs, waitErr := o.ObsSource.NextObservation(ctx, obs.Seq+1)
		if waitErr != nil {
			failRec := cmdRec
			failRec.State = TurnStateFailed
			if errors.Is(waitErr, context.Canceled) {
				failRec.TerminationReason = "CANCELLED"
			} else {
				failRec.TerminationReason = "INCOMPLETE_TURN"
			}
			failRec.ReplayBlocked = true
			failRec.VerificationStatus = VerifyFailed
			failRec.CompletedAt = nowFn().UTC()
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, failRec)
			res.FinalPhase = PhaseFailed
			res.TerminationReason = failRec.TerminationReason
			res.LastError = orch.Sanitize(waitErr.Error())
			o.emit(ctx, "turn.failed", env, nextCmdSeq, PhaseVerify, map[string]any{"reason": failRec.TerminationReason})
			return res, waitErr
		}

		// Close CMD_ISSUED turn deterministically based on worker observation feedback.
		doneRec := cmdRec
		doneRec.CompletedAt = nowFn().UTC()
		if nextObs.ObservationType == "barrier" {
			doneRec.State = TurnStateBlocked
			doneRec.TerminationReason = "BARRIER_BLOCKED"
			doneRec.VerificationStatus = VerifyBarrierBlocked
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, doneRec)
			res.FinalPhase = PhaseBlocked
			res.TerminationReason = "BARRIER_BLOCKED"
			o.emit(ctx, "turn.stopped", env, nextCmdSeq, PhaseVerify, map[string]any{"reason": "BARRIER_BLOCKED"})
			return res, nil
		}

		// ── 8. REPLAN (Bounded, never expands envelope, no mutating retry) ──
		if strings.EqualFold(strings.TrimSpace(nextObs.LastActionStatus), "retryable_error") ||
			strings.EqualFold(strings.TrimSpace(nextObs.ObservationType), "error") {
			doneRec.State = TurnStateApplied
			doneRec.VerificationStatus = VerifyRetryableMismatch
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, doneRec)

			if !budget.CanReplan(env) {
				res.FinalPhase = PhaseComplete
				res.TerminationReason = "BUDGET_EXHAUSTED"
				res.ReplansUsed = budget.ReplansUsed
				o.emit(ctx, "turn.stopped", env, nextCmdSeq, PhaseReplan, map[string]any{"reason": "REPLAN_BUDGET_EXHAUSTED"})
				return res, nil
			}
			budget.ReplansUsed++
			res.ReplansUsed = budget.ReplansUsed
			replanHint = fmt.Sprintf("Previous action %q on seq=%d reported retryable error; replan safely within envelope.", cmd.Action, nextCmdSeq)
			if spec, ok := reg.Lookup(cmd.Action); ok && spec.IdempotentRO && !derivedMutating && toolRetryCount == 0 {
				pendingRetryOfSeq = nextCmdSeq
				pendingToolRetryCount = 1
			}
			o.emit(ctx, "turn.replanned", env, nextCmdSeq, PhaseReplan, map[string]any{
				"replans_used": budget.ReplansUsed,
				"max_replans":  env.MaxReplans,
			})
		} else {
			doneRec.State = TurnStateApplied
			doneRec.VerificationStatus = VerifyVerified
			_ = o.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, doneRec)
			replanHint = ""
			o.emit(ctx, "turn.verified", env, nextCmdSeq, PhaseVerify, map[string]any{"status": "VERIFIED"})
		}

		obs = nextObs
	}
}

func (o *Orchestrator) emit(ctx context.Context, eventType string, env EnvelopeSnapshot, seq uint64, phase LifecyclePhase, meta map[string]any) {
	if o.Audit == nil {
		return
	}
	o.Audit.Emit(ctx, AuditEvent{
		EventType:   eventType,
		ProjectID:   env.ProjectID,
		ExecutionID: env.ExecutionID,
		Seq:         seq,
		Phase:       phase,
		Metadata:    meta,
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
