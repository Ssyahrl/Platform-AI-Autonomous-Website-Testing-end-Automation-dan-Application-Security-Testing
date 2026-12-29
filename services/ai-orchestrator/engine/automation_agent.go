package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/prompts"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

var (
	// ErrScenarioNotApproved prevents AutomationAgent from executing any scenario not explicitly approved by the Orchestrator.
	ErrScenarioNotApproved = errors.New("engine: scenario has not been approved by orchestrator")
	// ErrInvalidElementRef indicates a tool decision targeted an element missing from verified IN_SCOPE inventory.
	ErrInvalidElementRef = errors.New("engine: invalid or unverified element reference")
	// ErrDuplicateCommand prevents issuing duplicate commands for the same scenario step or sequence number.
	ErrDuplicateCommand = errors.New("engine: duplicate command issuance blocked")
	// ErrInvalidEvidenceRef indicates an unverified, malformed, or path-traversing evidence reference.
	ErrInvalidEvidenceRef = errors.New("engine: invalid evidence reference")
	// ErrReplanRequired signals that the Automation Agent hit a blocked/failed step and requests Orchestrator replanning.
	ErrReplanRequired = errors.New("engine: replan requested by automation agent")

	sha256HexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	artifactIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

	allowedWorkerEvidenceTypes = map[string]struct{}{
		"screenshot":       {},
		"video":            {},
		"console_log":      {},
		"network_har":      {},
		"execution_log":    {},
		"playwright_trace": {},
		"dom_snapshot":     {},
		"exploration_log":  {},
	}
)

// EvidenceRef carries a verified artifact reference linked to a test case / step.
type EvidenceRef struct {
	ArtifactID   string `json:"artifact_id"`
	EvidenceType string `json:"evidence_type"`
	RelativePath string `json:"relative_path"`
	SHA256Digest string `json:"sha256_digest"`
	SizeBytes    int64  `json:"size_bytes"`
	MimeType     string `json:"mime_type"`
	TestCaseID   string `json:"test_case_id,omitempty"`
	StepIndex    int    `json:"step_index,omitempty"`
}

// ReplanRequest reports a blocked or retryably failed step back to the Orchestrator.
type ReplanRequest struct {
	ScenarioID    string `json:"scenario_id"`
	StepIndex     int    `json:"step_index"`
	FailedSeq     uint64 `json:"failed_seq,omitempty"`
	Reason        string `json:"reason"`
	SuggestedHint string `json:"suggested_hint"`
}

// StepExecutionRecord records the outcome of one executed scenario step.
type StepExecutionRecord struct {
	StepIndex       int          `json:"step_index"`
	Seq             uint64       `json:"seq"`
	Action          string       `json:"action"`
	Target          string       `json:"target,omitempty"`
	DerivedMutating bool         `json:"derived_mutating"`
	EndpointRisk    EndpointRisk `json:"endpoint_risk"`
	Status          string       `json:"status"` // APPLIED | BLOCKED | FAILED | REPLAN_REQUESTED
	ActualSummary   string       `json:"actual_summary,omitempty"`
	EvidenceIDs     []string     `json:"evidence_ids,omitempty"`
	Error           string       `json:"error,omitempty"`
}

// ScenarioRunResult summarizes Automation Agent execution of one approved scenario.
type ScenarioRunResult struct {
	ScenarioID        string                `json:"scenario_id"`
	FinalPhase        LifecyclePhase        `json:"final_phase"`
	TerminationReason string                `json:"termination_reason"`
	Steps             []StepExecutionRecord `json:"steps"`
	ValidatedEvidence []EvidenceRef         `json:"validated_evidence"`
	ReplanReq         *ReplanRequest        `json:"replan_request,omitempty"`
	Blocked           bool                  `json:"blocked"`
	ExecutionError    string                `json:"execution_error,omitempty"`
	ActualBehavior    string                `json:"actual_behavior"`
	TotalTokensIn     int                   `json:"total_tokens_in"`
	TotalTokensOut    int                   `json:"total_tokens_out"`
	LastObsSeq        uint64                `json:"last_obs_seq"`
	LastCmdSeq        uint64                `json:"last_cmd_seq"`
}

// ApprovedScenarioHandoff is the explicit Orchestrator -> Automation Agent execution handoff.
type ApprovedScenarioHandoff struct {
	Caller                 router.Caller
	ModelConfigID          string
	Scenario               TestScenario
	ApprovedByOrchestrator bool
	Envelope               EnvelopeSnapshot
	VerifiedElements       []ObservedElementRef
	InitialObs             ObservationInput
	StartCmdSeq            uint64
	Budget                 *BudgetState
	ReplanHint             string
	ModelTimeout           time.Duration
	ActionTimeout          time.Duration
	MaxLLMRetries          int
	NowFn                  func() time.Time
}

// ObservationEvidenceProvider is an optional interface implemented by ObservationSource values
// that attach worker artifact references to observations.
type ObservationEvidenceProvider interface {
	EvidenceForSeq(seq uint64) []EvidenceRef
}

// AutomationExecutor defines the Automation Agent contract consumed exclusively by the Orchestrator.
type AutomationExecutor interface {
	ExecuteScenario(ctx context.Context, handoff ApprovedScenarioHandoff) (ScenarioRunResult, error)
}

// AutomationAgent maps approved scenario steps to closed Tool Registry commands, strictly enforces
// Orchestrator approval, element verification, duplicate-command prevention, DB-first persistence,
// and evidence validation.
type AutomationAgent struct {
	Completer Completer
	Registry  *ToolRegistry
	Store     TurnStore
	Issuer    CommandIssuer
	ObsSource ObservationSource
	Verifier  EnvelopeVerifier
	Audit     AuditSink
}

// ValidateEvidenceRef enforces strict artifact ID, evidence type, relative path (no traversal),
// and SHA-256 hex digest rules on every worker evidence reference.
func ValidateEvidenceRef(ref EvidenceRef) error {
	if !artifactIDRe.MatchString(strings.TrimSpace(ref.ArtifactID)) {
		return fmt.Errorf("%w: invalid artifact_id %q", ErrInvalidEvidenceRef, ref.ArtifactID)
	}
	if _, ok := allowedWorkerEvidenceTypes[strings.TrimSpace(ref.EvidenceType)]; !ok {
		return fmt.Errorf("%w: unsupported evidence_type %q", ErrInvalidEvidenceRef, ref.EvidenceType)
	}
	if !sha256HexRe.MatchString(strings.TrimSpace(ref.SHA256Digest)) {
		return fmt.Errorf("%w: sha256_digest must be 64 lowercase hex chars", ErrInvalidEvidenceRef)
	}
	if ref.SizeBytes < 0 {
		return fmt.Errorf("%w: negative size_bytes %d", ErrInvalidEvidenceRef, ref.SizeBytes)
	}
	rel := strings.TrimSpace(ref.RelativePath)
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return fmt.Errorf("%w: relative_path must be a safe non-empty relative path", ErrInvalidEvidenceRef)
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: relative_path contains control character", ErrInvalidEvidenceRef)
		}
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: relative_path contains parent traversal", ErrInvalidEvidenceRef)
		}
	}
	if cleaned := path.Clean(rel); cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return fmt.Errorf("%w: relative_path resolves outside evidence root", ErrInvalidEvidenceRef)
	}
	return nil
}

// ExecuteScenario executes each step of an approved TestScenario strictly through ToolRegistry,
// EnvelopeVerifier, DB-first TurnStore, and CommandIssuer.
func (a *AutomationAgent) ExecuteScenario(ctx context.Context, h ApprovedScenarioHandoff) (ScenarioRunResult, error) {
	res := ScenarioRunResult{ScenarioID: h.Scenario.ScenarioID}
	if !h.ApprovedByOrchestrator {
		res.FinalPhase = PhaseFailed
		res.TerminationReason = "SCENARIO_NOT_APPROVED"
		return res, ErrScenarioNotApproved
	}
	if a.Completer == nil || a.Store == nil || a.Issuer == nil || a.ObsSource == nil || a.Verifier == nil {
		res.FinalPhase = PhaseFailed
		return res, errors.New("engine: automation agent missing required dependencies")
	}
	env := h.Envelope
	if env.AttemptNumber < 1 || env.AttemptNumber > 2 {
		res.FinalPhase = PhaseFailed
		return res, fmt.Errorf("%w: invalid attempt_number %d", ErrEnvelopeDenied, env.AttemptNumber)
	}
	if err := a.Verifier.VerifyActive(ctx, env); err != nil {
		res.FinalPhase = PhaseFailed
		res.TerminationReason = "APPROVAL_INVALID"
		res.ExecutionError = orch.Sanitize(err.Error())
		return res, fmt.Errorf("%w: %v", ErrApprovalInvalid, err)
	}

	reg := a.Registry
	if reg == nil {
		reg = NewDefaultToolRegistry()
	}
	nowFn := h.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	actionTimeout := h.ActionTimeout
	if actionTimeout <= 0 {
		actionTimeout = defaultActionTimeout
	}
	budget := h.Budget
	if budget == nil {
		budget = &BudgetState{CurrentPages: h.InitialObs.PagesVisited}
	}

	// Build verified element lookups for independent authorization + selector integrity.
	elemRefMap := make(map[string]ObservedElementRef, len(h.VerifiedElements))
	elemCtxMap := make(map[string]ElementContext, len(h.VerifiedElements))
	for _, el := range h.VerifiedElements {
		uid := strings.TrimSpace(el.ElementUID)
		if uid == "" || !strings.EqualFold(el.ScopeStatus, "IN_SCOPE") {
			continue
		}
		elemRefMap[uid] = el
		elemCtxMap[uid] = ElementContext{
			VerifiedRisk:   el.Risk,
			InputType:      el.InputType,
			AccessibleName: el.AccessibleName,
			TextContent:    el.TextContent,
			Href:           el.Href,
			FormAction:     el.FormAction,
			InsideForm:     el.InsideForm,
		}
	}
	for k, v := range h.InitialObs.ElementMeta {
		if _, exists := elemCtxMap[k]; !exists {
			elemCtxMap[k] = v
		}
	}

	issuedStepKeys := make(map[string]struct{}, len(h.Scenario.Steps))
	issuedSeqs := make(map[uint64]struct{}, len(h.Scenario.Steps))
	obs := h.InitialObs
	res.LastObsSeq = obs.Seq
	nextCmdSeq := h.StartCmdSeq
	if nextCmdSeq == 0 {
		nextCmdSeq = 1
	}
	var actualNotes []string
	evProvider, hasEvProvider := a.ObsSource.(ObservationEvidenceProvider)

	for _, step := range h.Scenario.Steps {
		if err := ctx.Err(); err != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "CANCELLED"
			res.ExecutionError = err.Error()
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, err
		}
		if err := a.Verifier.VerifyActive(ctx, env); err != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "APPROVAL_INVALID"
			res.ExecutionError = orch.Sanitize(err.Error())
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, fmt.Errorf("%w: %v", ErrApprovalInvalid, err)
		}

		// Duplicate command prevention per (scenario_id, step_index).
		stepKey := fmt.Sprintf("%s:%d", h.Scenario.ScenarioID, step.StepIndex)
		if _, dup := issuedStepKeys[stepKey]; dup {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "DUPLICATE_COMMAND"
			return res, fmt.Errorf("%w: step %s already issued", ErrDuplicateCommand, stepKey)
		}

		if err := budget.CheckStep(env); err != nil {
			res.FinalPhase = PhaseComplete
			res.TerminationReason = "BUDGET_EXHAUSTED"
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, nil
		}

		stepJSON, _ := json.Marshal(step)
		chatReq := orch.ChatRequest{
			Messages: []orch.ChatMessage{
				{Role: "system", Content: prompts.AutomationStepSystemPrompt()},
				{
					Role: "user",
					Content: prompts.BuildAutomationStepUserPrompt(
						env.Mode, env.MutationPolicy, env.AllowedHosts,
						h.Scenario.ScenarioID, string(stepJSON),
						obs.ObservedURL, obs.Summary, h.ReplanHint,
					),
				},
			},
		}
		if err := budget.CheckTokenBudget(env, orch.EstimateTokens(chatReq.Messages)); err != nil {
			res.FinalPhase = PhaseComplete
			res.TerminationReason = "TOKEN_BUDGET_EXHAUSTED"
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, nil
		}

		resp, usage, llmErr := callCompleterBounded(ctx, a.Completer, h.Caller, h.ModelConfigID, "automation_step", env.Confidential, chatReq, h.ModelTimeout, h.MaxLLMRetries)
		budget.TokensIn += int64(usage.TokensIn)
		budget.TokensOut += int64(usage.TokensOut)
		res.TotalTokensIn += usage.TokensIn
		res.TotalTokensOut += usage.TokensOut
		if llmErr != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "LLM_TIMEOUT_OR_ERROR"
			res.ExecutionError = orch.Sanitize(llmErr.Error())
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, llmErr
		}

		// Strict closed Tool Registry parsing.
		dec, parseErr := reg.ParseModelDecision(resp.Content)
		if parseErr != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "INVALID_TOOL_CALL"
			res.ExecutionError = orch.Sanitize(parseErr.Error())
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, parseErr
		}

		// Model-requested stop/replan handoff (never bypasses Orchestrator).
		if dec.Action == "stop" {
			stopReason := strings.ToUpper(strings.TrimSpace(dec.StopReason))
			if stopReason == "BARRIER_BLOCKED" {
				res.Blocked = true
				res.FinalPhase = PhaseBlocked
				res.TerminationReason = "BARRIER_BLOCKED"
				res.ActualBehavior = orch.Sanitize(dec.Rationale)
				return res, nil
			}
			res.FinalPhase = PhaseReplan
			res.TerminationReason = "REPLAN_REQUESTED"
			res.ReplanReq = &ReplanRequest{
				ScenarioID:    h.Scenario.ScenarioID,
				StepIndex:     step.StepIndex,
				Reason:        stopReason,
				SuggestedHint: orch.Sanitize(dec.Rationale),
			}
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, ErrReplanRequired
		}

		// Verify referenced element exists in verified IN_SCOPE inventory (when targeting DOM element).
		targetTrim := strings.TrimSpace(dec.Target)
		if dec.Action != "goto" && dec.Action != "capture_state" && dec.Action != "assert" && dec.Action != "authenticate" {
			if targetTrim == "" {
				res.FinalPhase = PhaseFailed
				res.TerminationReason = "INVALID_ELEMENT_REF"
				return res, fmt.Errorf("%w: action %q requires a verified target element_uid", ErrInvalidElementRef, dec.Action)
			}
			if _, ok := elemRefMap[targetTrim]; !ok {
				res.FinalPhase = PhaseFailed
				res.TerminationReason = "INVALID_ELEMENT_REF"
				return res, fmt.Errorf("%w: target %q is not in verified IN_SCOPE elements", ErrInvalidElementRef, targetTrim)
			}
		} else if dec.Action == "assert" && targetTrim != "" {
			if _, ok := elemRefMap[targetTrim]; !ok {
				res.FinalPhase = PhaseFailed
				res.TerminationReason = "INVALID_ELEMENT_REF"
				return res, fmt.Errorf("%w: assert target %q is not in verified IN_SCOPE elements", ErrInvalidElementRef, targetTrim)
			}
		}

		// Independent Tool Registry + Immutable Envelope authorization (never trusts dec.IsMutating!).
		derivedMutating, risk, authErr := reg.AuthorizeDecision(dec, env, elemCtxMap)
		if authErr != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "ENVELOPE_EXPANSION_REQUIRES_APPROVAL"
			res.ExecutionError = orch.Sanitize(authErr.Error())
			a.emitAudit(ctx, "automation_agent.rejected", env, nextCmdSeq, PhaseAuthorize, map[string]any{
				"scenario_id": h.Scenario.ScenarioID,
				"step_index":  step.StepIndex,
				"action":      dec.Action,
				"risk":        string(risk),
			})
			return res, authErr
		}

		if _, dupSeq := issuedSeqs[nextCmdSeq]; dupSeq {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "DUPLICATE_COMMAND"
			return res, fmt.Errorf("%w: seq %d already issued", ErrDuplicateCommand, nextCmdSeq)
		}

		now := nowFn().UTC()
		budget.ReasoningSteps++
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
			IssuedAt:         now,
		}

		// DB-first CMD_ISSUED commit tagged as agent_name='automation_agent' (migration 00015).
		cmdRec := TurnPersistRecord{
			Seq:              nextCmdSeq,
			ProjectID:        env.ProjectID,
			SessionID:        env.SessionID,
			AgentName:        "automation_agent",
			State:            TurnStateCmdIssued,
			ObsSeq:           obs.Seq,
			ObsSHA256:        obs.ObsSHA256,
			ObservedURL:      orch.Sanitize(obs.ObservedURL),
			TurnStateHash:    obs.TurnStateHash,
			CmdSeq:           nextCmdSeq,
			CmdAction:        cmd.Action,
			CmdTarget:        orch.Sanitize(firstNonEmpty(cmd.TargetURL, cmd.Target)),
			CmdIsMutating:    derivedMutating,
			ReasoningStep:    budget.ReasoningSteps,
			ReplanCount:      budget.ReplansUsed,
			RepeatStateCount: budget.RepeatStateCount,
			LLMAttempts:      1,
			ThoughtSummary:   orch.Sanitize(dec.Rationale),
			ProviderUsed:     usage.AdapterKind,
			ModelUsed:        usage.ModelID,
			TokensIn:         usage.TokensIn,
			TokensOut:        usage.TokensOut,
			ObservedAt:       now,
			CmdIssuedAt:      now,
		}
		if err := a.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, cmdRec); err != nil {
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "DB_PERSISTENCE_FAILED"
			res.ExecutionError = orch.Sanitize(err.Error())
			return res, fmt.Errorf("%w: %v", ErrPersistenceFailed, err)
		}

		issuedStepKeys[stepKey] = struct{}{}
		issuedSeqs[nextCmdSeq] = struct{}{}
		if err := a.Issuer.IssueCommand(ctx, cmd); err != nil {
			failRec := cmdRec
			failRec.State = TurnStateFailed
			failRec.TerminationReason = "CMD_STAGE_WRITE_FAILED"
			failRec.ReplayBlocked = true
			failRec.VerificationStatus = VerifyFailed
			failRec.CompletedAt = nowFn().UTC()
			_ = a.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, failRec)
			res.FinalPhase = PhaseFailed
			res.TerminationReason = "CMD_STAGE_WRITE_FAILED"
			res.ExecutionError = orch.Sanitize(err.Error())
			return res, err
		}
		res.LastCmdSeq = nextCmdSeq

		// Wait for worker observation.
		nextObs, waitErr := a.ObsSource.NextObservation(ctx, obs.Seq+1)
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
			_ = a.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, failRec)
			res.FinalPhase = PhaseFailed
			res.TerminationReason = failRec.TerminationReason
			res.ExecutionError = orch.Sanitize(waitErr.Error())
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, waitErr
		}
		obs = nextObs
		res.LastObsSeq = obs.Seq
		budget.ObserveStateHash(obs.TurnStateHash)

		// Validate evidence references attached to this step observation (if any).
		var stepEvIDs []string
		if hasEvProvider {
			for _, ref := range evProvider.EvidenceForSeq(obs.Seq) {
				if err := ValidateEvidenceRef(ref); err != nil {
					res.FinalPhase = PhaseFailed
					res.TerminationReason = "INVALID_EVIDENCE_REF"
					res.ExecutionError = orch.Sanitize(err.Error())
					return res, err
				}
				if ref.TestCaseID == "" {
					ref.TestCaseID = h.Scenario.ScenarioID
				}
				if ref.StepIndex == 0 {
					ref.StepIndex = step.StepIndex
				}
				res.ValidatedEvidence = append(res.ValidatedEvidence, ref)
				stepEvIDs = append(stepEvIDs, ref.ArtifactID)
			}
		}

		// Handle barrier / retryable error / applied outcome.
		doneRec := cmdRec
		doneRec.CompletedAt = nowFn().UTC()
		if obs.ObservationType == "barrier" {
			doneRec.State = TurnStateBlocked
			doneRec.TerminationReason = "BARRIER_BLOCKED"
			doneRec.VerificationStatus = VerifyBarrierBlocked
			_ = a.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, doneRec)
			res.Steps = append(res.Steps, StepExecutionRecord{
				StepIndex: step.StepIndex, Seq: nextCmdSeq, Action: cmd.Action, Target: cmdRec.CmdTarget,
				DerivedMutating: derivedMutating, EndpointRisk: risk, Status: "BLOCKED",
				ActualSummary: orch.Sanitize(obs.Summary), EvidenceIDs: stepEvIDs,
			})
			res.Blocked = true
			res.FinalPhase = PhaseBlocked
			res.TerminationReason = "BARRIER_BLOCKED"
			res.ActualBehavior = orch.Sanitize(obs.Summary)
			return res, nil
		}

		if strings.EqualFold(obs.ObservationType, "error") || strings.EqualFold(obs.LastActionStatus, "retryable_error") {
			errMsg := orch.Sanitize(firstNonEmpty(obs.Summary, obs.LastActionStatus, "worker step failed"))
			if derivedMutating {
				doneRec.State = TurnStateFailed
				doneRec.TerminationReason = "MUTATING_STEP_FAILED"
				doneRec.ReplayBlocked = true
				doneRec.VerificationStatus = VerifyFailed
				_ = a.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, doneRec)
				res.Steps = append(res.Steps, StepExecutionRecord{
					StepIndex: step.StepIndex, Seq: nextCmdSeq, Action: cmd.Action, Target: cmdRec.CmdTarget,
					DerivedMutating: true, EndpointRisk: risk, Status: "FAILED",
					ActualSummary: errMsg, EvidenceIDs: stepEvIDs, Error: errMsg,
				})
				res.FinalPhase = PhaseFailed
				res.TerminationReason = "MUTATING_STEP_FAILED"
				res.ExecutionError = errMsg
				actualNotes = append(actualNotes, errMsg)
				res.ActualBehavior = strings.Join(actualNotes, "; ")
				return res, nil
			}
			doneRec.State = TurnStateApplied
			doneRec.VerificationStatus = VerifyRetryableMismatch
			_ = a.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, doneRec)
			res.Steps = append(res.Steps, StepExecutionRecord{
				StepIndex: step.StepIndex, Seq: nextCmdSeq, Action: cmd.Action, Target: cmdRec.CmdTarget,
				DerivedMutating: derivedMutating, EndpointRisk: risk, Status: "REPLAN_REQUESTED",
				ActualSummary: errMsg, EvidenceIDs: stepEvIDs, Error: errMsg,
			})
			res.FinalPhase = PhaseReplan
			res.TerminationReason = "REPLAN_REQUESTED"
			res.ExecutionError = errMsg
			res.ReplanReq = &ReplanRequest{
				ScenarioID:    h.Scenario.ScenarioID,
				StepIndex:     step.StepIndex,
				FailedSeq:     nextCmdSeq,
				Reason:        errMsg,
				SuggestedHint: fmt.Sprintf("Step %d (%s) failed on seq=%d: %s", step.StepIndex, cmd.Action, nextCmdSeq, errMsg),
			}
			actualNotes = append(actualNotes, errMsg)
			res.ActualBehavior = strings.Join(actualNotes, "; ")
			return res, ErrReplanRequired
		}

		doneRec.State = TurnStateApplied
		doneRec.VerificationStatus = VerifyVerified
		_ = a.Store.UpsertTurn(ctx, env.ExecutionID, env.AttemptNumber, doneRec)
		note := orch.Sanitize(firstNonEmpty(obs.Summary, fmt.Sprintf("step %d %s ok", step.StepIndex, cmd.Action)))
		actualNotes = append(actualNotes, note)
		res.Steps = append(res.Steps, StepExecutionRecord{
			StepIndex: step.StepIndex, Seq: nextCmdSeq, Action: cmd.Action, Target: cmdRec.CmdTarget,
			DerivedMutating: derivedMutating, EndpointRisk: risk, Status: "APPLIED",
			ActualSummary: note, EvidenceIDs: stepEvIDs,
		})
		a.emitAudit(ctx, "automation_agent.step_applied", env, nextCmdSeq, PhaseAct, map[string]any{
			"scenario_id": h.Scenario.ScenarioID,
			"step_index":  step.StepIndex,
			"action":      cmd.Action,
			"evidence":    len(stepEvIDs),
		})
		nextCmdSeq++
	}

	res.FinalPhase = PhaseVerify
	res.TerminationReason = "SCENARIO_EXECUTED"
	res.ActualBehavior = strings.Join(actualNotes, "; ")
	return res, nil
}

func (a *AutomationAgent) emitAudit(ctx context.Context, eventType string, env EnvelopeSnapshot, seq uint64, phase LifecyclePhase, meta map[string]any) {
	if a.Audit == nil {
		return
	}
	a.Audit.Emit(ctx, AuditEvent{
		EventType:   eventType,
		ProjectID:   env.ProjectID,
		ExecutionID: env.ExecutionID,
		Seq:         seq,
		Phase:       phase,
		Metadata:    meta,
	})
}
