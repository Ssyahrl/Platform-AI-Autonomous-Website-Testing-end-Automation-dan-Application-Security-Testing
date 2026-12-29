package execution

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

var (
	// ErrTurnPersistenceFailed indicates authoritative PostgreSQL turn persistence failed.
	// Callers MUST NOT stage or deliver an IPC command after this error.
	ErrTurnPersistenceFailed = errors.New("execution: authoritative autonomous turn persistence failed")
	// ErrTurnStateRegression indicates an attempted backward or replay-unblocking turn state mutation.
	ErrTurnStateRegression = errors.New("execution: autonomous turn state regression prohibited")
	// ErrIPCLedgerDivergence indicates on-disk IPC command artifacts do not match authoritative PostgreSQL records.
	ErrIPCLedgerDivergence = errors.New("execution: IPC command ledger divergence detected")
	// ErrWorkerStillRunning prevents startup reconciliation from closing CMD_ISSUED turns while a worker may still execute.
	ErrWorkerStillRunning = errors.New("execution: cannot reconcile interrupted turns while worker may still be running")
)

const (
	// TerminationCmdStageWriteFailed marks a turn whose DB CMD_ISSUED committed but command file staging failed.
	TerminationCmdStageWriteFailed = "CMD_STAGE_WRITE_FAILED"
	// TerminationIPCLedgerDivergence marks a job halted fail-closed due to orphan/unrecorded command files on disk.
	TerminationIPCLedgerDivergence = "IPC_LEDGER_DIVERGENCE"
)

// AuthoritativeTurnStore extends AutonomousTurnStore with strict PostgreSQL read, recovery,
// and replay-blocking operations used by DB-first issuance and startup reconciliation.
type AuthoritativeTurnStore interface {
	AutonomousTurnStore
	ListTurns(ctx context.Context, projectID, execID string, attempt int) ([]TurnRecord, error)
	RecoverPendingTurns(ctx context.Context, execID string, attempt int, now time.Time, reason string) (int, error)
}

// WorkerStopVerifier reports whether the container/process for (execID, attempt) is confirmed
// stopped (unable to execute further commands). Returning (false, nil) or an error blocks recovery.
type WorkerStopVerifier func(ctx context.Context, execID string, attempt int) (stopped bool, err error)

// PGAutonomousTurnStore is the authoritative PostgreSQL implementation of AuthoritativeTurnStore.
// All write errors propagate strictly; there is zero best-effort fallback.
type PGAutonomousTurnStore struct {
	db *sql.DB
}

// NewPGAutonomousTurnStore constructs a strict PostgreSQL-backed AutonomousTurnStore.
func NewPGAutonomousTurnStore(db *sql.DB) (*PGAutonomousTurnStore, error) {
	if db == nil {
		return nil, errors.New("execution: nil database handle for PGAutonomousTurnStore")
	}
	return &PGAutonomousTurnStore{db: db}, nil
}

func isTerminalTurnState(s TurnState) bool {
	switch s {
	case TurnStateApplied, TurnStateBlocked, TurnStateEnvelopeStop, TurnStateFailed:
		return true
	default:
		return false
	}
}

func uint64ToInt64Checked(v uint64) (int64, error) {
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("%w: sequence value %d exceeds int64 max", ErrIPCInvalidPayload, v)
	}
	return int64(v), nil
}

func validateTurnRecordForPersist(rec TurnRecord) error {
	if rec.Seq == 0 {
		return fmt.Errorf("%w: turn seq must be >= 1", ErrIPCInvalidPayload)
	}
	if rec.Seq > math.MaxInt64 || rec.ObsSeq > math.MaxInt64 || rec.CmdSeq > math.MaxInt64 || rec.RetryOfSeq > math.MaxInt64 {
		return fmt.Errorf("%w: sequence value exceeds int64 max", ErrIPCInvalidPayload)
	}
	switch rec.State {
	case TurnStateObserved, TurnStateCmdIssued, TurnStateApplied, TurnStateBlocked, TurnStateEnvelopeStop, TurnStateFailed:
	default:
		return fmt.Errorf("%w: invalid turn state %q", ErrIPCInvalidPayload, rec.State)
	}
	if rec.State == TurnStateCmdIssued {
		if rec.ObsSeq == 0 || rec.CmdSeq == 0 || rec.CmdSeq != rec.Seq || strings.TrimSpace(rec.CmdAction) == "" {
			return fmt.Errorf("%w: CMD_ISSUED requires obs_seq, cmd_seq==seq, and cmd_action", ErrIPCInvalidPayload)
		}
		if rec.CmdIssuedAt.IsZero() {
			return fmt.Errorf("%w: CMD_ISSUED requires cmd_issued_at", ErrIPCInvalidPayload)
		}
	}
	if rec.TerminationReason == TerminationIncompleteTurn && !rec.ReplayBlocked {
		return fmt.Errorf("%w: INCOMPLETE_TURN requires replay_blocked=true", ErrIPCInvalidPayload)
	}
	if rec.State == TurnStateEnvelopeStop && (strings.TrimSpace(rec.TerminationReason) == "" || !rec.ReplayBlocked) {
		return fmt.Errorf("%w: ENVELOPE_STOP requires termination_reason and replay_blocked=true", ErrIPCInvalidPayload)
	}
	if rec.CmdIsMutating && (rec.ToolRetryCount > 0 || rec.RetryOfSeq > 0) {
		return fmt.Errorf("%w: mutating command cannot carry tool retry lineage", ErrIPCInvalidPayload)
	}
	if rec.ToolRetryCount > 0 && (rec.RetryOfSeq == 0 || rec.RetryOfSeq >= rec.Seq) {
		return fmt.Errorf("%w: tool_retry_count>0 requires 1 <= retry_of_seq < seq", ErrIPCInvalidPayload)
	}
	if rec.ToolRetryCount > 1 {
		return fmt.Errorf("%w: tool_retry_count (%d) exceeds max 1", ErrIPCInvalidPayload, rec.ToolRetryCount)
	}
	if rec.LLMAttempts < 0 || rec.LLMAttempts > 3 {
		return fmt.Errorf("%w: llm_attempts (%d) outside 0..3", ErrIPCInvalidPayload, rec.LLMAttempts)
	}
	if isTerminalTurnState(rec.State) && rec.CompletedAt.IsZero() {
		return fmt.Errorf("%w: terminal state %q requires completed_at", ErrIPCInvalidPayload, rec.State)
	}
	return nil
}

// UpsertTurnTx strictly persists rec into autonomous_turns. It validates project_id, attempt_number
// parity (enforced again by composite FK), retry lineage, and monotonic state progression.
func (s *PGAutonomousTurnStore) UpsertTurnTx(ctx context.Context, execID string, attempt int, rec TurnRecord) error {
	normExec, ok := project.NormalizeUUID(execID)
	if !ok {
		return fmt.Errorf("%w: invalid execution_id %q", ErrTurnPersistenceFailed, execID)
	}
	if attempt < 1 || attempt > 2 {
		return fmt.Errorf("%w: invalid attempt_number %d", ErrTurnPersistenceFailed, attempt)
	}
	if err := validateTurnRecordForPersist(rec); err != nil {
		return fmt.Errorf("%w: %w", ErrTurnPersistenceFailed, err)
	}

	txCtx, cancel := context.WithTimeout(ctx, DefaultTxTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return fmt.Errorf("%w: begin tx: %w", ErrTurnPersistenceFailed, err)
	}
	defer func() { _ = tx.Rollback() }()

	projID := strings.TrimSpace(rec.ProjectID)
	if projID == "" {
		if qErr := tx.QueryRowContext(txCtx, `
			SELECT project_id::text FROM execution_jobs WHERE id = $1::uuid AND attempt_number = $2`,
			normExec, attempt).Scan(&projID); qErr != nil {
			return fmt.Errorf("%w: resolve project_id for exec=%s attempt=%d: %w", ErrTurnPersistenceFailed, normExec, attempt, qErr)
		}
	} else {
		normProj, pOK := project.NormalizeUUID(projID)
		if !pOK {
			return fmt.Errorf("%w: invalid project_id %q", ErrTurnPersistenceFailed, projID)
		}
		projID = normProj
	}

	seqDB, err := uint64ToInt64Checked(rec.Seq)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTurnPersistenceFailed, err)
	}
	var cmdSeqDB int64
	if rec.CmdSeq > 0 {
		cmdSeqDB, err = uint64ToInt64Checked(rec.CmdSeq)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTurnPersistenceFailed, err)
		}
	}

	// Enforce monotonic state transitions and permanent replay_blocked locking.
	var existingState string
	var existingReplay bool
	var existingCmdSeq sql.NullInt64
	err = tx.QueryRowContext(txCtx, `
		SELECT state, replay_blocked, cmd_seq
		  FROM autonomous_turns
		 WHERE execution_job_id = $1::uuid AND attempt_number = $2 AND seq = $3
		 FOR UPDATE`, normExec, attempt, seqDB).Scan(&existingState, &existingReplay, &existingCmdSeq)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: lock existing turn: %w", ErrTurnPersistenceFailed, err)
	}
	exists := err == nil
	if exists {
		curState := TurnState(existingState)
		if existingReplay && !rec.ReplayBlocked {
			return fmt.Errorf("%w: cannot clear replay_blocked on seq %d", ErrTurnStateRegression, rec.Seq)
		}
		if isTerminalTurnState(curState) && !isTerminalTurnState(rec.State) {
			return fmt.Errorf("%w: cannot regress terminal state %s to %s on seq %d", ErrTurnStateRegression, curState, rec.State, rec.Seq)
		}
		if curState == TurnStateCmdIssued && rec.State == TurnStateObserved {
			return fmt.Errorf("%w: cannot regress CMD_ISSUED to OBSERVED on seq %d", ErrTurnStateRegression, rec.Seq)
		}
		if existingCmdSeq.Valid && rec.CmdSeq > 0 && cmdSeqDB != existingCmdSeq.Int64 {
			return fmt.Errorf("%w: cannot alter cmd_seq on seq %d (%d -> %d)", ErrTurnStateRegression, rec.Seq, existingCmdSeq.Int64, rec.CmdSeq)
		}
		// Never allow duplicate CMD_ISSUED write on a seq already in CMD_ISSUED.
		if curState == TurnStateCmdIssued && rec.State == TurnStateCmdIssued {
			return fmt.Errorf("%w: seq %d is already CMD_ISSUED (replay prohibited)", ErrIPCReplayForbidden, rec.Seq)
		}
	}

	agentName := strings.TrimSpace(rec.AgentName)
	if agentName == "" {
		agentName = "orchestrator"
	}

	var sessionPtr, termPtr, obsSHAPtr, stateHashPtr, actionPtr, verifyPtr, provPtr, modelPtr *string
	if v := strings.TrimSpace(rec.SessionID); v != "" {
		sessionPtr = &v
	}
	if v := strings.TrimSpace(rec.TerminationReason); v != "" {
		termPtr = &v
	}
	if v := strings.TrimSpace(rec.ObsSHA256); v != "" {
		obsSHAPtr = &v
	}
	if v := strings.TrimSpace(rec.TurnStateHash); v != "" {
		stateHashPtr = &v
	}
	if v := strings.TrimSpace(rec.CmdAction); v != "" {
		actionPtr = &v
	}
	if v := strings.TrimSpace(rec.VerificationStatus); v != "" {
		verifyPtr = &v
	}
	if v := strings.TrimSpace(rec.ProviderUsed); v != "" {
		provPtr = &v
	}
	if v := strings.TrimSpace(rec.ModelUsed); v != "" {
		modelPtr = &v
	}

	var obsSeqPtr, cmdSeqPtr, retryOfPtr *int64
	if rec.ObsSeq > 0 {
		v, cErr := uint64ToInt64Checked(rec.ObsSeq)
		if cErr != nil {
			return fmt.Errorf("%w: %w", ErrTurnPersistenceFailed, cErr)
		}
		obsSeqPtr = &v
	}
	if rec.CmdSeq > 0 {
		v := cmdSeqDB
		cmdSeqPtr = &v
	}
	if rec.RetryOfSeq > 0 {
		v, cErr := uint64ToInt64Checked(rec.RetryOfSeq)
		if cErr != nil {
			return fmt.Errorf("%w: %w", ErrTurnPersistenceFailed, cErr)
		}
		retryOfPtr = &v
	}

	var obsAtPtr, cmdAtPtr, doneAtPtr *time.Time
	if !rec.ObservedAt.IsZero() {
		t := rec.ObservedAt.UTC()
		obsAtPtr = &t
	}
	if !rec.CmdIssuedAt.IsZero() {
		t := rec.CmdIssuedAt.UTC()
		cmdAtPtr = &t
	}
	if !rec.CompletedAt.IsZero() {
		t := rec.CompletedAt.UTC()
		doneAtPtr = &t
	}

	if !exists {
		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO autonomous_turns (
				project_id, execution_job_id, attempt_number, seq, session_id, agent_name,
				state, termination_reason, replay_blocked,
				obs_seq, obs_sha256, observed_url_redacted, turn_state_hash,
				cmd_seq, cmd_action, cmd_target_redacted, cmd_is_mutating,
				reasoning_step, replan_count, repeat_state_count, llm_attempts, tool_retry_count, retry_of_seq,
				thought_summary_redacted, verification_status, provider_used, model_used, tokens_in, tokens_out,
				observed_at, cmd_issued_at, completed_at
			) VALUES (
				$1::uuid, $2::uuid, $3, $4, $5::uuid, $6,
				$7, $8, $9,
				$10, $11, $12, $13,
				$14, $15, $16, $17,
				$18, $19, $20, $21, $22, $23,
				$24, $25, $26, $27, $28, $29,
				$30, $31, $32
			)`,
			projID, normExec, attempt, seqDB, sessionPtr, agentName,
			string(rec.State), termPtr, rec.ReplayBlocked,
			obsSeqPtr, obsSHAPtr, RedactExecutionText(rec.ObservedURL, 1024), stateHashPtr,
			cmdSeqPtr, actionPtr, RedactExecutionText(rec.CmdTarget, 512), rec.CmdIsMutating,
			rec.ReasoningStep, rec.ReplanCount, rec.RepeatStateCount, rec.LLMAttempts, rec.ToolRetryCount, retryOfPtr,
			RedactExecutionText(rec.ThoughtSummary, 2000), verifyPtr, provPtr, modelPtr, rec.TokensIn, rec.TokensOut,
			obsAtPtr, cmdAtPtr, doneAtPtr,
		); err != nil {
			return fmt.Errorf("%w: insert turn seq=%d: %w", ErrTurnPersistenceFailed, rec.Seq, err)
		}
	} else {
		if _, err := tx.ExecContext(txCtx, `
			UPDATE autonomous_turns
			   SET session_id = COALESCE($4::uuid, session_id),
			       agent_name = $5,
			       state = $6,
			       termination_reason = COALESCE($7, termination_reason),
			       replay_blocked = (replay_blocked OR $8),
			       obs_seq = COALESCE($9, obs_seq),
			       obs_sha256 = COALESCE($10, obs_sha256),
			       observed_url_redacted = CASE WHEN $11 <> '' THEN $11 ELSE observed_url_redacted END,
			       turn_state_hash = COALESCE($12, turn_state_hash),
			       cmd_seq = COALESCE($13, cmd_seq),
			       cmd_action = COALESCE($14, cmd_action),
			       cmd_target_redacted = CASE WHEN $15 <> '' THEN $15 ELSE cmd_target_redacted END,
			       cmd_is_mutating = (cmd_is_mutating OR $16),
			       reasoning_step = GREATEST(reasoning_step, $17),
			       replan_count = GREATEST(replan_count, $18),
			       repeat_state_count = GREATEST(repeat_state_count, $19),
			       llm_attempts = GREATEST(llm_attempts, $20),
			       tool_retry_count = GREATEST(tool_retry_count, $21),
			       retry_of_seq = COALESCE($22, retry_of_seq),
			       thought_summary_redacted = CASE WHEN $23 <> '' THEN $23 ELSE thought_summary_redacted END,
			       verification_status = COALESCE($24, verification_status),
			       provider_used = COALESCE($25, provider_used),
			       model_used = COALESCE($26, model_used),
			       tokens_in = GREATEST(tokens_in, $27),
			       tokens_out = GREATEST(tokens_out, $28),
			       observed_at = COALESCE($29, observed_at),
			       cmd_issued_at = COALESCE($30, cmd_issued_at),
			       completed_at = COALESCE($31, completed_at),
			       updated_at = NOW()
			 WHERE execution_job_id = $1::uuid AND attempt_number = $2 AND seq = $3`,
			normExec, attempt, seqDB,
			sessionPtr, agentName,
			string(rec.State), termPtr, rec.ReplayBlocked,
			obsSeqPtr, obsSHAPtr, RedactExecutionText(rec.ObservedURL, 1024), stateHashPtr,
			cmdSeqPtr, actionPtr, RedactExecutionText(rec.CmdTarget, 512), rec.CmdIsMutating,
			rec.ReasoningStep, rec.ReplanCount, rec.RepeatStateCount, rec.LLMAttempts, rec.ToolRetryCount, retryOfPtr,
			RedactExecutionText(rec.ThoughtSummary, 2000), verifyPtr, provPtr, modelPtr, rec.TokensIn, rec.TokensOut,
			obsAtPtr, cmdAtPtr, doneAtPtr,
		); err != nil {
			return fmt.Errorf("%w: update turn seq=%d: %w", ErrTurnPersistenceFailed, rec.Seq, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit turn seq=%d: %w", ErrTurnPersistenceFailed, rec.Seq, err)
	}
	return nil
}

// ListTurns returns authoritative autonomous_turns rows ordered strictly by seq ASC.
func (s *PGAutonomousTurnStore) ListTurns(ctx context.Context, projectID, execID string, attempt int) ([]TurnRecord, error) {
	normProj, ok := project.NormalizeUUID(projectID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid project_id", ErrTurnPersistenceFailed)
	}
	normExec, ok := project.NormalizeUUID(execID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid execution_id", ErrTurnPersistenceFailed)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT seq, project_id::text, COALESCE(session_id::text, ''), agent_name,
		       state, COALESCE(termination_reason, ''), replay_blocked,
		       obs_seq, COALESCE(obs_sha256, ''), observed_url_redacted, COALESCE(turn_state_hash, ''),
		       cmd_seq, COALESCE(cmd_action, ''), cmd_target_redacted, cmd_is_mutating,
		       reasoning_step, replan_count, repeat_state_count, llm_attempts, tool_retry_count, retry_of_seq,
		       thought_summary_redacted, COALESCE(verification_status, ''), COALESCE(provider_used, ''), COALESCE(model_used, ''),
		       tokens_in, tokens_out, observed_at, cmd_issued_at, completed_at
		  FROM autonomous_turns
		 WHERE project_id = $1::uuid AND execution_job_id = $2::uuid AND attempt_number = $3
		 ORDER BY seq ASC`, normProj, normExec, attempt)
	if err != nil {
		return nil, fmt.Errorf("%w: list turns: %w", ErrTurnPersistenceFailed, err)
	}
	defer func() { _ = rows.Close() }()

	var out []TurnRecord
	for rows.Next() {
		var rec TurnRecord
		var stateStr string
		var seqInt int64
		var obsSeq, cmdSeq, retryOf sql.NullInt64
		var obsAt, cmdAt, doneAt sql.NullTime
		if err := rows.Scan(
			&seqInt, &rec.ProjectID, &rec.SessionID, &rec.AgentName,
			&stateStr, &rec.TerminationReason, &rec.ReplayBlocked,
			&obsSeq, &rec.ObsSHA256, &rec.ObservedURL, &rec.TurnStateHash,
			&cmdSeq, &rec.CmdAction, &rec.CmdTarget, &rec.CmdIsMutating,
			&rec.ReasoningStep, &rec.ReplanCount, &rec.RepeatStateCount, &rec.LLMAttempts, &rec.ToolRetryCount, &retryOf,
			&rec.ThoughtSummary, &rec.VerificationStatus, &rec.ProviderUsed, &rec.ModelUsed,
			&rec.TokensIn, &rec.TokensOut, &obsAt, &cmdAt, &doneAt,
		); err != nil {
			return nil, fmt.Errorf("%w: scan turn: %w", ErrTurnPersistenceFailed, err)
		}
		if seqInt <= 0 {
			return nil, fmt.Errorf("%w: invalid stored turn seq %d", ErrTurnPersistenceFailed, seqInt)
		}
		rec.Seq = uint64(seqInt)
		rec.State = TurnState(stateStr)
		if obsSeq.Valid && obsSeq.Int64 > 0 {
			rec.ObsSeq = uint64(obsSeq.Int64)
		}
		if cmdSeq.Valid && cmdSeq.Int64 > 0 {
			rec.CmdSeq = uint64(cmdSeq.Int64)
		}
		if retryOf.Valid && retryOf.Int64 > 0 {
			rec.RetryOfSeq = uint64(retryOf.Int64)
		}
		if obsAt.Valid {
			rec.ObservedAt = obsAt.Time.UTC()
		}
		if cmdAt.Valid {
			rec.CmdIssuedAt = cmdAt.Time.UTC()
		}
		if doneAt.Valid {
			rec.CompletedAt = doneAt.Time.UTC()
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate turns: %w", ErrTurnPersistenceFailed, err)
	}
	return out, nil
}

// RecoverPendingTurns atomically closes all CMD_ISSUED rows for (execID, attempt) into FAILED
// with replay_blocked=TRUE so interrupted commands can never be replayed after restart.
func (s *PGAutonomousTurnStore) RecoverPendingTurns(ctx context.Context, execID string, attempt int, now time.Time, reason string) (int, error) {
	normExec, ok := project.NormalizeUUID(execID)
	if !ok {
		return 0, fmt.Errorf("%w: invalid execution_id", ErrTurnPersistenceFailed)
	}
	if strings.TrimSpace(reason) == "" {
		reason = TerminationIncompleteTurn
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE autonomous_turns
		   SET state = 'FAILED',
		       termination_reason = $4,
		       replay_blocked = TRUE,
		       completed_at = $3,
		       updated_at = NOW()
		 WHERE execution_job_id = $1::uuid
		   AND attempt_number = $2
		   AND state = 'CMD_ISSUED'`,
		normExec, attempt, now.UTC(), reason)
	if err != nil {
		return 0, fmt.Errorf("%w: recover pending turns: %w", ErrTurnPersistenceFailed, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("%w: recover rows affected: %w", ErrTurnPersistenceFailed, err)
	}
	return int(n), nil
}
