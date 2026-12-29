package execution

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/aimodel"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/engine"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

// TurnStoreAdapter bridges authoritative *PGAutonomousTurnStore to engine.TurnStore.
// Every error propagates strictly — zero best-effort fallback.
type TurnStoreAdapter struct {
	Store *PGAutonomousTurnStore
}

// UpsertTurn persists rec authoritatively in PostgreSQL via PGAutonomousTurnStore.
func (a TurnStoreAdapter) UpsertTurn(ctx context.Context, execID string, attempt int, rec engine.TurnPersistRecord) error {
	if a.Store == nil {
		return fmt.Errorf("%w: nil PGAutonomousTurnStore", ErrTurnPersistenceFailed)
	}
	return a.Store.UpsertTurnTx(ctx, execID, attempt, TurnRecord{
		Seq:                rec.Seq,
		ProjectID:          rec.ProjectID,
		SessionID:          rec.SessionID,
		AgentName:          rec.AgentName,
		State:              TurnState(rec.State),
		TerminationReason:  rec.TerminationReason,
		ReplayBlocked:      rec.ReplayBlocked,
		ObsSeq:             rec.ObsSeq,
		ObsSHA256:          rec.ObsSHA256,
		ObservedURL:        rec.ObservedURL,
		TurnStateHash:      rec.TurnStateHash,
		CmdSeq:             rec.CmdSeq,
		CmdAction:          rec.CmdAction,
		CmdTarget:          rec.CmdTarget,
		CmdIsMutating:      rec.CmdIsMutating,
		ReasoningStep:      rec.ReasoningStep,
		ReplanCount:        rec.ReplanCount,
		RepeatStateCount:   rec.RepeatStateCount,
		LLMAttempts:        rec.LLMAttempts,
		ToolRetryCount:     rec.ToolRetryCount,
		RetryOfSeq:         rec.RetryOfSeq,
		ThoughtSummary:     rec.ThoughtSummary,
		VerificationStatus: string(rec.VerificationStatus),
		ProviderUsed:       rec.ProviderUsed,
		ModelUsed:          rec.ModelUsed,
		TokensIn:           rec.TokensIn,
		TokensOut:          rec.TokensOut,
		ObservedAt:         rec.ObservedAt,
		CmdIssuedAt:        rec.CmdIssuedAt,
		CompletedAt:        rec.CompletedAt,
	})
}

// LiveEnvelopeVerifier checks live PostgreSQL approval status, expiry, verified_plan_hash,
// and non-terminal job status before every autonomous turn and scenario.
type LiveEnvelopeVerifier struct {
	DB *sql.DB
}

// VerifyActive fails closed if approval is missing, unapproved, expired, invalidated,
// plan_hash mismatches, or execution_job is cancelled/terminal.
func (v LiveEnvelopeVerifier) VerifyActive(ctx context.Context, env engine.EnvelopeSnapshot) error {
	if v.DB == nil {
		return errors.New("execution: nil database handle for LiveEnvelopeVerifier")
	}
	normExec, ok := project.NormalizeUUID(env.ExecutionID)
	if !ok {
		return fmt.Errorf("%w: invalid execution_id %q", ErrDualGateRejected, env.ExecutionID)
	}
	var jobStatus, jobPlanHash, appStatus string
	var appExpires sql.NullTime
	var appInvalidated sql.NullTime
	var jobAttempt int
	err := v.DB.QueryRowContext(ctx, `
		SELECT j.status, j.attempt_number, j.verified_plan_hash, a.status, a.expires_at, a.invalidated_at
		  FROM execution_jobs j
		  JOIN approvals a ON a.id = j.approval_id
		 WHERE j.id = $1::uuid`, normExec).
		Scan(&jobStatus, &jobAttempt, &jobPlanHash, &appStatus, &appExpires, &appInvalidated)
	if err != nil {
		return fmt.Errorf("%w: lookup live approval/job: %w", ErrDualGateRejected, err)
	}
	if IsTerminal(jobStatus) || jobStatus == StatusCancelled {
		return fmt.Errorf("%w: execution_job status %q is no longer active", ErrDualGateRejected, jobStatus)
	}
	if env.AttemptNumber > 0 && jobAttempt != env.AttemptNumber {
		return fmt.Errorf("%w: attempt mismatch (env=%d db=%d)", ErrDualGateRejected, env.AttemptNumber, jobAttempt)
	}
	if strings.TrimSpace(env.PlanHash) == "" || !strings.EqualFold(strings.TrimSpace(jobPlanHash), strings.TrimSpace(env.PlanHash)) {
		return fmt.Errorf("%w: verified_plan_hash mismatch", ErrDualGateRejected)
	}
	if appStatus != "Approved" || appInvalidated.Valid {
		return fmt.Errorf("%w: approval status %q is not active", ErrDualGateRejected, appStatus)
	}
	if !appExpires.Valid || !appExpires.Time.After(time.Now().UTC()) {
		return fmt.Errorf("%w: %w", ErrDualGateRejected, ErrApprovalExpired)
	}
	return nil
}

// ChannelCommandIssuer stages authorized commands onto StagedTurnChannel (constructed with
// store=nil so DB-first CMD_ISSUED committed by AutomationAgent/Orchestrator is never duplicated)
// and publishes sanitized live progress events to EventBroker.
type ChannelCommandIssuer struct {
	Channel    *StagedTurnChannel
	Broker     *EventBroker
	NowFn      func() time.Time
	mu         sync.RWMutex
	elemRiskBy map[string]ElementRiskContext
}

// SetElementRisk registers verified server-side element risk metadata keyed by target/element_uid.
func (c *ChannelCommandIssuer) SetElementRisk(target string, ctx ElementRiskContext) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.elemRiskBy == nil {
		c.elemRiskBy = make(map[string]ElementRiskContext)
	}
	c.elemRiskBy[strings.TrimSpace(target)] = ctx
}

// IssueCommand re-verifies mutation policy, envelope, and anti-replay in StagedTurnChannel
// and atomically stages /work/control/cmd_<seq>.json (0444 inside 0555).
func (c *ChannelCommandIssuer) IssueCommand(ctx context.Context, cmd engine.AuthorizedCommand) error {
	if c.Channel == nil {
		return fmt.Errorf("%w: nil StagedTurnChannel", ErrIPCInvalidPayload)
	}
	now := cmd.IssuedAt
	if now.IsZero() && c.NowFn != nil {
		now = c.NowFn().UTC()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c.mu.RLock()
	elemRisk := c.elemRiskBy[strings.TrimSpace(cmd.Target)]
	c.mu.RUnlock()

	tc := TurnCommand{
		SchemaVersion:    TurnIPCSchemaVersion,
		Seq:              cmd.Seq,
		ExpectedObsSeq:   cmd.ExpectedObsSeq,
		Action:           cmd.Action,
		Target:           cmd.Target,
		TargetURL:        cmd.TargetURL,
		Method:           cmd.Method,
		IsMutating:       cmd.DerivedMutating,
		ValueRef:         cmd.ValueRef,
		Value:            cmd.Value,
		AccountID:        cmd.AccountID,
		StopReason:       cmd.StopReason,
		MaxActionTimeSec: cmd.MaxActionTimeSec,
		IssuedAt:         now.Format(time.RFC3339Nano),
	}
	if err := c.Channel.AuthorizeAndIssueCommandWithElementRisk(ctx, now, tc, elemRisk); err != nil {
		return err
	}
	if c.Broker != nil {
		execID := c.Channel.Ledger().ExecutionID
		line := RedactExecutionText(fmt.Sprintf("[turn seq=%d] issued %s target=%s mutating=%v risk=%s",
			cmd.Seq, cmd.Action, firstNonEmptyString(cmd.TargetURL, cmd.Target), cmd.DerivedMutating, cmd.EndpointRisk), 512)
		c.Broker.PublishLog(execID, "orchestrator", "info", line, now)
	}
	return nil
}

// ChannelObservationSource polls validated worker observations from StagedTurnChannel
// and extracts verified evidence references attached to each observation sequence.
type ChannelObservationSource struct {
	Channel      *StagedTurnChannel
	WaitDeadline time.Duration
	PollInterval time.Duration
	Broker       *EventBroker
	mu           sync.RWMutex
	evBySeq      map[uint64][]engine.EvidenceRef
}

// AttachEvidence binds validated evidence references to an observation sequence (e.g. from StageWorkerEvidence).
func (s *ChannelObservationSource) AttachEvidence(seq uint64, refs ...engine.EvidenceRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.evBySeq == nil {
		s.evBySeq = make(map[uint64][]engine.EvidenceRef)
	}
	s.evBySeq[seq] = append(s.evBySeq[seq], refs...)
}

// EvidenceForSeq implements engine.ObservationEvidenceProvider.
func (s *ChannelObservationSource) EvidenceForSeq(seq uint64) []engine.EvidenceRef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]engine.EvidenceRef, len(s.evBySeq[seq]))
	copy(out, s.evBySeq[seq])
	return out
}

// NextObservation waits for and validates the next monotonic obs_<seq>.json from the worker.
func (s *ChannelObservationSource) NextObservation(ctx context.Context, _ uint64) (engine.ObservationInput, error) {
	if s.Channel == nil {
		return engine.ObservationInput{}, fmt.Errorf("%w: nil StagedTurnChannel", ErrIPCInvalidPayload)
	}
	deadline := s.WaitDeadline
	if deadline <= 0 {
		deadline = 30 * time.Second
	}
	poll := s.PollInterval
	if poll <= 0 {
		poll = 100 * time.Millisecond
	}
	obs, err := s.Channel.WaitForNextObservation(ctx, deadline, poll)
	if err != nil {
		return engine.ObservationInput{}, err
	}
	obsAt, pErr := time.Parse(time.RFC3339Nano, obs.ObservedAt)
	if pErr != nil {
		obsAt = time.Now().UTC()
	}
	raw, _ := json.Marshal(obs)
	sum := sha256.Sum256(raw)
	if s.Broker != nil {
		line := RedactExecutionText(fmt.Sprintf("[turn seq=%d] observed type=%s url=%s status=%s",
			obs.Seq, obs.ObservationType, obs.ObservedURL, obs.LastActionStatus), 512)
		s.Broker.PublishLog(s.Channel.Ledger().ExecutionID, "worker", "info", line, obsAt)
	}
	return engine.ObservationInput{
		Seq:              obs.Seq,
		ObsSHA256:        hex.EncodeToString(sum[:]),
		ObservedURL:      obs.ObservedURL,
		PageTitle:        obs.PageTitle,
		TurnStateHash:    obs.TurnStateHash,
		ObservationType:  obs.ObservationType,
		Summary:          obs.Summary,
		LastActionStatus: obs.LastActionStatus,
		PagesVisited:     obs.PagesVisited,
		ObservedAt:       obsAt,
	}, nil
}

// AuditEventSink persists sanitized orchestrator/agent events to audit_logs and streams them via EventBroker.
type AuditEventSink struct {
	Audit  *auditlog.Service
	Broker *EventBroker
}

// Emit implements engine.AuditSink without ever blocking or leaking secrets.
func (s AuditEventSink) Emit(ctx context.Context, ev engine.AuditEvent) {
	if s.Audit != nil && ev.ExecutionID != "" {
		meta := map[string]any{
			"seq":   ev.Seq,
			"phase": string(ev.Phase),
		}
		for k, v := range ev.Metadata {
			meta[k] = v
		}
		var projPtr *string
		if norm, ok := project.NormalizeUUID(ev.ProjectID); ok {
			projPtr = &norm
		}
		_, _ = s.Audit.Record(ctx, auditlog.EntryInput{
			EventType:  RedactExecutionText(ev.EventType, 80),
			EntityType: "execution_job",
			EntityID:   ev.ExecutionID,
			ProjectID:  projPtr,
			Metadata:   meta,
		})
	}
	if s.Broker != nil && ev.ExecutionID != "" {
		line := RedactExecutionText(fmt.Sprintf("[%s] event=%s seq=%d", ev.Phase, ev.EventType, ev.Seq), 512)
		s.Broker.PublishLog(ev.ExecutionID, "orchestrator", "info", line, time.Now().UTC())
	}
}

// AIModelCompleterAdapter bridges *aimodel.Service (BYOAI + Privacy Gate + Vault) to engine.Completer.
type AIModelCompleterAdapter struct {
	Svc *aimodel.Service
}

// Complete routes completions strictly through the calling user's own authorized BYOAI configuration.
func (a AIModelCompleterAdapter) Complete(
	ctx context.Context,
	caller router.Caller,
	sel router.Selection,
	req orch.ChatRequest,
) (orch.ChatResponse, router.Usage, error) {
	if a.Svc == nil {
		return orch.ChatResponse{}, router.Usage{}, router.ErrNoProvider
	}
	return a.Svc.Complete(ctx, aimodel.Principal{
		UserID:  caller.UserID,
		IsOwner: caller.IsOwner,
	}, sel, req)
}

// IsLocalSelection lets AIIdentifierVerifier apply LocalTimeout only for local AI models.
func (a AIModelCompleterAdapter) IsLocalSelection(
	ctx context.Context,
	caller router.Caller,
	sel router.Selection,
) (bool, bool) {
	if a.Svc == nil {
		return false, false
	}
	return a.Svc.IsLocalSelection(ctx, aimodel.Principal{
		UserID:  caller.UserID,
		IsOwner: caller.IsOwner,
	}, sel)
}

// AutonomousCoordinatorDeps bundles production dependencies used to build an AgentCoordinator
// bound to a single approved autonomous execution job.
type AutonomousCoordinatorDeps struct {
	DB        *sql.DB
	TurnStore *PGAutonomousTurnStore
	Completer engine.Completer
	Audit     *auditlog.Service
	Broker    *EventBroker
}

// BuildCoordinatorForChannel wires QAAgent, AutomationAgent, and AgentCoordinator strictly
// through the shared ToolRegistry, LiveEnvelopeVerifier, DB-first PGAutonomousTurnStore,
// ChannelCommandIssuer, ChannelObservationSource, and AuditEventSink.
func (d AutonomousCoordinatorDeps) BuildCoordinatorForChannel(
	ch *StagedTurnChannel,
	waitDeadline time.Duration,
	pollInterval time.Duration,
) (*engine.AgentCoordinator, *ChannelCommandIssuer, *ChannelObservationSource, error) {
	if d.DB == nil || d.TurnStore == nil || d.Completer == nil || ch == nil {
		return nil, nil, nil, errors.New("execution: missing required autonomous coordinator dependencies")
	}
	reg := engine.NewDefaultToolRegistry()
	sink := AuditEventSink{Audit: d.Audit, Broker: d.Broker}
	verifier := LiveEnvelopeVerifier{DB: d.DB}
	issuer := &ChannelCommandIssuer{Channel: ch, Broker: d.Broker}
	obsSrc := &ChannelObservationSource{
		Channel:      ch,
		WaitDeadline: waitDeadline,
		PollInterval: pollInterval,
		Broker:       d.Broker,
	}
	qa := &engine.QAAgent{
		Completer: d.Completer,
		Registry:  reg,
		Audit:     sink,
	}
	auto := &engine.AutomationAgent{
		Completer: d.Completer,
		Registry:  reg,
		Store:     TurnStoreAdapter{Store: d.TurnStore},
		Issuer:    issuer,
		ObsSource: obsSrc,
		Verifier:  verifier,
		Audit:     sink,
	}
	coord := &engine.AgentCoordinator{
		QA:         qa,
		Automation: auto,
		Verifier:   verifier,
		Audit:      sink,
	}
	return coord, issuer, obsSrc, nil
}

// BuildEnvelopeSnapshot converts a verified planhash 1.3 context into engine.EnvelopeSnapshot.
func BuildEnvelopeSnapshot(verified VerifiedExecutionContext, sessionID string, maxTokens int64, confidential bool) engine.EnvelopeSnapshot {
	if verified.Envelope == nil {
		return engine.EnvelopeSnapshot{}
	}
	env := verified.Envelope
	return engine.EnvelopeSnapshot{
		ProjectID:            verified.Job.ProjectID,
		ExecutionID:          verified.Job.ID,
		AttemptNumber:        verified.Job.AttemptNumber,
		PlanHash:             verified.Job.VerifiedPlanHash,
		Mode:                 string(env.Mode),
		MutationPolicy:       string(env.MutationPolicy),
		AllowedHosts:         append([]string(nil), env.AllowedHosts...),
		IncludePaths:         append([]string(nil), env.IncludePaths...),
		ExcludePaths:         append([]string(nil), env.ExcludePaths...),
		AllowedMethods:       append([]string(nil), env.AllowedMethods...),
		AuthorizedAccountIDs: append([]string(nil), env.AuthorizedAccountIDs...),
		MaxPages:             env.MaxPages,
		MaxReasoningSteps:    env.MaxReasoningSteps,
		MaxReplans:           env.MaxReplans,
		RepeatStateLimit:     env.RepeatStateLimit,
		MaxTokensBudget:      maxTokens,
		Confidential:         confidential,
		SessionID:            sessionID,
	}
}

// TurnRecoverySnapshot is the strictly read-only recovery view returned by GET /executions/{id}/turns/recovery.
type TurnRecoverySnapshot struct {
	ExecutionJobID       string   `json:"execution_job_id"`
	AttemptNumber        int      `json:"attempt_number"`
	LastObsSeq           uint64   `json:"last_obs_seq"`
	LastCmdSeq           uint64   `json:"last_cmd_seq"`
	IncompleteTurnsFound int      `json:"incomplete_turns_found"`
	OrphanCommandsFound  []uint64 `json:"orphan_commands_found"`
	InvalidObsFiles      []string `json:"invalid_obs_files"`
	ValidUnackedObsSeqs  []uint64 `json:"valid_unacked_obs_seqs"`
	ReplayBlockedSeqs    []uint64 `json:"replay_blocked_seqs"`
	LedgerRebuiltFromDB  bool     `json:"ledger_rebuilt_from_db"`
	DivergenceDetected   bool     `json:"divergence_detected"`
	TransitionedFailed   bool     `json:"transitioned_failed"`
	TerminationReason    *string  `json:"termination_reason"`
}

// InspectTurnRecoveryReadOnly computes crash-recovery status strictly read-only from authoritative
// PostgreSQL autonomous_turns plus optional on-disk IPC inspection without mutating state.
func InspectTurnRecoveryReadOnly(
	ctx context.Context,
	store *PGAutonomousTurnStore,
	workDirBase string,
	projectID string,
	execID string,
	attempt int,
) (TurnRecoverySnapshot, error) {
	normExec, ok := project.NormalizeUUID(execID)
	if !ok {
		return TurnRecoverySnapshot{}, fmt.Errorf("%w: invalid execution_id", ErrValidation)
	}
	turns, err := store.ListTurns(ctx, projectID, normExec, attempt)
	if err != nil {
		return TurnRecoverySnapshot{}, err
	}
	snap := TurnRecoverySnapshot{
		ExecutionJobID:      normExec,
		AttemptNumber:       attempt,
		OrphanCommandsFound: []uint64{},
		InvalidObsFiles:     []string{},
		ValidUnackedObsSeqs: []uint64{},
		ReplayBlockedSeqs:   []uint64{},
	}
	byCmd := make(map[uint64]TurnRecord, len(turns))
	for _, t := range turns {
		if t.ObsSeq > snap.LastObsSeq {
			snap.LastObsSeq = t.ObsSeq
		}
		if t.CmdSeq > snap.LastCmdSeq {
			snap.LastCmdSeq = t.CmdSeq
		}
		if t.CmdSeq > 0 {
			byCmd[t.CmdSeq] = t
		}
		if t.State == TurnStateCmdIssued {
			snap.IncompleteTurnsFound++
		}
		if t.ReplayBlocked {
			snap.ReplayBlockedSeqs = append(snap.ReplayBlockedSeqs, t.Seq)
		}
		if t.TerminationReason != "" {
			r := t.TerminationReason
			snap.TerminationReason = &r
		}
	}
	sort.Slice(snap.ReplayBlockedSeqs, func(i, j int) bool { return snap.ReplayBlockedSeqs[i] < snap.ReplayBlockedSeqs[j] })

	if base := strings.TrimSpace(workDirBase); base != "" {
		jobDir := filepath.Join(filepath.Clean(base), fmt.Sprintf("%s-a%d", normExec, attempt))
		if st, sErr := os.Stat(jobDir); sErr == nil && st.IsDir() {
			if diskCmds, cErr := listControlCommandSeqsSafe(jobDir); cErr == nil {
				for _, seq := range diskCmds {
					if _, exists := byCmd[seq]; !exists {
						snap.OrphanCommandsFound = append(snap.OrphanCommandsFound, seq)
						snap.DivergenceDetected = true
					}
				}
			}
			if obsNames, oErr := listRegularEntriesRootSafe(jobDir, ipcOutSubdir, true); oErr == nil {
				for _, name := range obsNames {
					if strings.HasPrefix(name, ".tmp") {
						continue
					}
					m := obsFilePattern.FindStringSubmatch(name)
					if len(m) != 2 {
						snap.InvalidObsFiles = append(snap.InvalidObsFiles, name)
						continue
					}
					seq, pErr := strconv.ParseUint(m[1], 10, 64)
					if pErr != nil || seq <= snap.LastObsSeq {
						continue
					}
					snap.ValidUnackedObsSeqs = append(snap.ValidUnackedObsSeqs, seq)
				}
			}
		}
	}
	return snap, nil
}
