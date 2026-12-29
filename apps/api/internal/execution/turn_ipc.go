package execution

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// TurnIPCSchemaVersion identifies the wire schema revision for staged obs/cmd payloads (ADR-017).
	TurnIPCSchemaVersion = "1.0"

	// MaxIPCObsBytes caps each staged observation file (obs_<seq>.json) at 256 KiB (ADR-017).
	MaxIPCObsBytes int64 = 256 << 10
	// MaxIPCCmdBytes caps each staged command file (cmd_<seq>.json) at 64 KiB (ADR-017).
	MaxIPCCmdBytes int64 = 64 << 10
	// MaxIPCTotalBytes caps aggregate bytes inside /work/out/ipc/ at 64 MiB (ADR-017).
	MaxIPCTotalBytes int64 = 64 << 20
	// MaxIPCFilesHardCap caps total directory entries inside /work/out/ipc/ incl. .tmp* at 512 (ADR-017).
	MaxIPCFilesHardCap int = 512

	// MinTurnActionTimeout sets the lower bound for per-turn action execution timeouts.
	MinTurnActionTimeout = 5 * time.Second
	// DefaultTurnActionTimeout sets the default per-turn action timeout (45s).
	DefaultTurnActionTimeout = 45 * time.Second
	// MaxTurnActionTimeout sets the upper bound per-turn action timeout (60s).
	MaxTurnActionTimeout = 60 * time.Second
	// DefaultTurnThinkTimeout bounds Orchestrator AI reasoning per turn (60s).
	DefaultTurnThinkTimeout = 60 * time.Second
	// DefaultTurnIdleDeadline bounds idle waiting between worker observations (60s).
	DefaultTurnIdleDeadline = 60 * time.Second

	// IPCControlDirMode seals the worker-mounted control directory read-only (0555).
	IPCControlDirMode os.FileMode = 0o555
	// IPCControlFileMode marks staged cmd_<seq>.json files read-only (0444).
	IPCControlFileMode os.FileMode = 0o444
	// IPCOutputDirMode allows container UID:GID worker writes in /work/out/ipc/ (0750).
	IPCOutputDirMode os.FileMode = 0o750
	// IPCOutputFileMode marks staged obs_<seq>.json files readable without world bits (0640).
	IPCOutputFileMode os.FileMode = 0o640
	// IPCLedgerDirMode restricts host turn state directory to owner only (0700).
	IPCLedgerDirMode os.FileMode = 0o700
	// IPCLedgerFileMode restricts turn_ledger.json to owner only (0600).
	IPCLedgerFileMode os.FileMode = 0o600

	ipcControlSubdir = "control"
	ipcOutSubdir     = "out/ipc"
	ipcStateSubdir   = "state"
	ipcLedgerFile    = "turn_ledger.json"

	// ErrCodeIPCSequenceViolation is the ADR-017 error code for stale, duplicate, or out-of-order seq.
	ErrCodeIPCSequenceViolation = "ERR_IPC_SEQUENCE_VIOLATION"
	// ErrCodeIPCQuotaExceeded is the ADR-017 error code for /work/out/ipc/ file or byte exhaustion.
	ErrCodeIPCQuotaExceeded = "ERR_IPC_QUOTA_EXCEEDED"
	// ErrCodeIPCReplayForbidden is the ADR-017 error code prohibiting post-crash cmd replay.
	ErrCodeIPCReplayForbidden = "ERR_IPC_REPLAY_FORBIDDEN"
	// ErrCodeIPCTurnTimeout is the ADR-017 error code for exceeded turn/idle/think deadlines.
	ErrCodeIPCTurnTimeout = "ERR_IPC_TURN_TIMEOUT"
	// ErrCodeIPCSecurityViolation is the ADR-017 error code for symlink/FIFO/hardlink/traversal violations.
	ErrCodeIPCSecurityViolation = "ERR_IPC_SECURITY_VIOLATION"
	// ErrCodeIPCInvalidPayload is the ADR-017 error code for malformed turn IPC JSON payloads.
	ErrCodeIPCInvalidPayload = "ERR_IPC_INVALID_PAYLOAD"
)

var (
	// ErrIPCSequenceViolation indicates stale, duplicate, tampered, or out-of-order IPC sequence.
	ErrIPCSequenceViolation = errors.New("execution: IPC sequence violation")
	// ErrIPCQuotaExceeded indicates /work/out/ipc/ file count or byte quota exhaustion.
	ErrIPCQuotaExceeded = errors.New("execution: IPC directory quota exceeded")
	// ErrIPCReplayForbidden indicates attempted replay of an issued/recovered turn command.
	ErrIPCReplayForbidden = errors.New("execution: IPC command replay prohibited")
	// ErrIPCTurnTimeout indicates turn action, AI think, or idle wait timeout elapsed.
	ErrIPCTurnTimeout = errors.New("execution: IPC turn deadline exceeded")
	// ErrIPCInvalidPayload indicates malformed JSON, bad UUID/hash, unknown fields, or invalid enum.
	ErrIPCInvalidPayload = errors.New("execution: invalid IPC turn payload")

	obsFilePattern = regexp.MustCompile(`^obs_([1-9][0-9]*)\.json$`)
	sha256HexRegex = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// TurnState enumerates the ADR-017 autonomous_turns state machine.
type TurnState string

const (
	// TurnStateObserved indicates obs_<seq>.json has been validated and acknowledged.
	TurnStateObserved TurnState = "OBSERVED"
	// TurnStateCmdIssued indicates cmd_<seq>.json was committed before dispatch to /work/control/.
	TurnStateCmdIssued TurnState = "CMD_ISSUED"
	// TurnStateApplied indicates the worker acknowledged applying the issued command.
	TurnStateApplied TurnState = "APPLIED"
	// TurnStateBlocked indicates the worker reported an external barrier (e.g. CAPTCHA/OTP).
	TurnStateBlocked TurnState = "BLOCKED"
	// TurnStateEnvelopeStop indicates an action was halted by AutonomousEnvelope enforcement.
	TurnStateEnvelopeStop TurnState = "ENVELOPE_STOP"
	// TurnStateFailed indicates terminal failure of an interrupted or errored turn.
	TurnStateFailed TurnState = "FAILED"

	// TerminationIncompleteTurn marks turns stuck in CMD_ISSUED during crash/restart recovery.
	TerminationIncompleteTurn = "INCOMPLETE_TURN"
)

var validTurnActions = map[string]struct{}{
	"goto":          {},
	"click":         {},
	"fill":          {},
	"select":        {},
	"press":         {},
	"expand_ui":     {},
	"assert":        {},
	"capture_state": {},
	"authenticate":  {},
	"stop":          {},
}

var validObservationTypes = map[string]struct{}{
	"ready":         {},
	"action_result": {},
	"barrier":       {},
	"completed":     {},
	"error":         {},
}

// IPCErrorCode maps ADR-017 and ADR-016 IPC error sentinels to stable machine codes.
func IPCErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrIPCSequenceViolation):
		return ErrCodeIPCSequenceViolation
	case errors.Is(err, ErrIPCQuotaExceeded):
		return ErrCodeIPCQuotaExceeded
	case errors.Is(err, ErrIPCReplayForbidden):
		return ErrCodeIPCReplayForbidden
	case errors.Is(err, ErrIPCTurnTimeout):
		return ErrCodeIPCTurnTimeout
	case errors.Is(err, ErrWorkspaceSecurity):
		return ErrCodeIPCSecurityViolation
	case errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval):
		return planhash.ErrCodeEnvelopeExpansionRequiresApproval
	case errors.Is(err, ErrIPCInvalidPayload), errors.Is(err, ErrValidation):
		return ErrCodeIPCInvalidPayload
	default:
		return ErrCodeIPCInvalidPayload
	}
}

// IsValidTurnAction reports whether a fits the strict ADR-017 worker command action enum.
func IsValidTurnAction(a string) bool {
	_, ok := validTurnActions[strings.TrimSpace(a)]
	return ok
}

// TurnObservation defines the strict schema written atomically by the worker to /work/out/ipc/obs_<seq>.json.
type TurnObservation struct {
	SchemaVersion    string         `json:"schema_version"`
	ExecutionID      string         `json:"execution_id"`
	AttemptNumber    int            `json:"attempt_number"`
	Seq              uint64         `json:"seq"`
	ObservedURL      string         `json:"observed_url"`
	PageTitle        string         `json:"page_title"`
	TurnStateHash    string         `json:"turn_state_hash"`
	ObservationType  string         `json:"observation_type"`
	Summary          string         `json:"summary,omitempty"`
	DOMSummary       map[string]any `json:"dom_summary,omitempty"`
	AXSummary        []any          `json:"ax_summary,omitempty"`
	LastActionStatus string         `json:"last_action_status,omitempty"`
	PagesVisited     int            `json:"pages_visited,omitempty"`
	ReplanCount      int            `json:"replan_count,omitempty"`
	RepeatStateCount int            `json:"repeat_state_count,omitempty"`
	ObservedAt       string         `json:"observed_at"`
}

// TurnCommand defines the strict schema written atomically by Control Plane to /work/control/cmd_<seq>.json.
type TurnCommand struct {
	SchemaVersion    string `json:"schema_version"`
	ExecutionID      string `json:"execution_id"`
	AttemptNumber    int    `json:"attempt_number"`
	Seq              uint64 `json:"seq"`
	ExpectedObsSeq   uint64 `json:"expected_obs_seq"`
	Action           string `json:"action"`
	Target           string `json:"target,omitempty"`
	TargetURL        string `json:"target_url,omitempty"`
	Method           string `json:"method,omitempty"`
	IsMutating       bool   `json:"is_mutating,omitempty"`
	ValueRef         string `json:"value_ref,omitempty"`
	Value            any    `json:"value,omitempty"`
	AccountID        string `json:"account_id,omitempty"`
	StopReason       string `json:"stop_reason,omitempty"`
	MaxActionTimeSec int    `json:"max_action_time_seconds,omitempty"`
	IssuedAt         string `json:"issued_at"`
}

// TurnRecord captures one host-tracked autonomous turn lifecycle for crash/anti-replay recovery.
type TurnRecord struct {
	Seq                uint64    `json:"seq"`
	ProjectID          string    `json:"project_id,omitempty"`
	SessionID          string    `json:"session_id,omitempty"`
	AgentName          string    `json:"agent_name,omitempty"`
	ObsSeq             uint64    `json:"obs_seq,omitempty"`
	ObsSHA256          string    `json:"obs_sha256,omitempty"`
	ObservedURL        string    `json:"observed_url_redacted,omitempty"`
	TurnStateHash      string    `json:"turn_state_hash,omitempty"`
	CmdSeq             uint64    `json:"cmd_seq,omitempty"`
	CmdAction          string    `json:"cmd_action,omitempty"`
	CmdTarget          string    `json:"cmd_target,omitempty"`
	CmdIsMutating      bool      `json:"cmd_is_mutating,omitempty"`
	State              TurnState `json:"state"`
	TerminationReason  string    `json:"termination_reason,omitempty"`
	ReplayBlocked      bool      `json:"replay_blocked"`
	ReasoningStep      int       `json:"reasoning_step,omitempty"`
	ReplanCount        int       `json:"replan_count,omitempty"`
	RepeatStateCount   int       `json:"repeat_state_count,omitempty"`
	LLMAttempts        int       `json:"llm_attempts,omitempty"`
	ToolRetryCount     int       `json:"tool_retry_count,omitempty"`
	RetryOfSeq         uint64    `json:"retry_of_seq,omitempty"`
	ThoughtSummary     string    `json:"thought_summary_redacted,omitempty"`
	VerificationStatus string    `json:"verification_status,omitempty"`
	ProviderUsed       string    `json:"provider_used,omitempty"`
	ModelUsed          string    `json:"model_used,omitempty"`
	TokensIn           int       `json:"tokens_in,omitempty"`
	TokensOut          int       `json:"tokens_out,omitempty"`
	ObservedAt         time.Time `json:"observed_at,omitempty"`
	CmdIssuedAt        time.Time `json:"cmd_issued_at,omitempty"`
	CompletedAt        time.Time `json:"completed_at,omitempty"`
}

// TurnLedger persists monotonic cursors and turn states on host disk (outside container mounts).
type TurnLedger struct {
	ExecutionID      string                 `json:"execution_id"`
	AttemptNumber    int                    `json:"attempt_number"`
	LastAckedObsSeq  uint64                 `json:"last_acked_obs_seq"`
	LastIssuedCmdSeq uint64                 `json:"last_issued_cmd_seq"`
	AckedObsDigests  map[uint64]string      `json:"acked_obs_digests"`
	Turns            map[uint64]*TurnRecord `json:"turns"`
	CurrentPages     int                    `json:"current_pages"`
	ReasoningStep    int                    `json:"reasoning_step"`
	ReplanCount      int                    `json:"replan_count"`
	RepeatStateCount int                    `json:"repeat_state_count"`
	UpdatedAt        time.Time              `json:"updated_at"`
}

// AutonomousTurnStore optionally mirrors durable TurnRecord transitions into PostgreSQL (forward 00014 adapter).
type AutonomousTurnStore interface {
	UpsertTurnTx(ctx context.Context, execID string, attempt int, rec TurnRecord) error
}

// IPCQuotaConfig bounds file count & total byte usage of /work/out/ipc/ separately from evidence artifacts.
type IPCQuotaConfig struct {
	MaxFiles      int
	MaxTotalBytes int64
	MaxObsBytes   int64
	MaxCmdBytes   int64
}

// IPCQuotaUsage reports observed /work/out/ipc/ file count (including .tmp*) and byte total.
type IPCQuotaUsage struct {
	FileCount  int
	TotalBytes int64
}

// TurnDeadlines bounds action wait, AI think, and idle timeouts for staged turn loops.
type TurnDeadlines struct {
	MaxActionTime time.Duration
	ThinkTimeout  time.Duration
	IdleDeadline  time.Duration
}

// RecoveryReport summarizes ADR-017 crash/restart reconciliation against authoritative PostgreSQL state.
type RecoveryReport struct {
	LastObsSeq           uint64
	LastCmdSeq           uint64
	IncompleteTurnsFound int
	OrphanCommandsFound  []uint64
	InvalidObsFiles      []string
	ValidUnackedObsSeqs  []uint64
	LedgerRebuiltFromDB  bool
	DivergenceDetected   bool
	TransitionedFailed   bool
}

// DefaultIPCQuotaConfig computes separate IPC quotas from AutonomousEnvelope step budget (capped at 512 files / 64 MiB).
func DefaultIPCQuotaConfig(env *planhash.AutonomousEnvelope) IPCQuotaConfig {
	maxFiles := MaxIPCFilesHardCap
	if env != nil && env.MaxReasoningSteps > 0 {
		budgeted := env.MaxReasoningSteps*2 + 16
		if budgeted < maxFiles {
			maxFiles = budgeted
		}
	}
	if maxFiles < 16 {
		maxFiles = 16
	}
	return IPCQuotaConfig{
		MaxFiles:      maxFiles,
		MaxTotalBytes: MaxIPCTotalBytes,
		MaxObsBytes:   MaxIPCObsBytes,
		MaxCmdBytes:   MaxIPCCmdBytes,
	}
}

// StagedTurnChannel coordinates hardened filesystem IPC, envelope enforcement, and crash recovery.
type StagedTurnChannel struct {
	mu                   sync.Mutex
	workDir              string
	verified             VerifiedExecutionContext
	quota                IPCQuotaConfig
	ledger               TurnLedger
	ledgerNeedsRebuild   bool
	db                   *sql.DB
	audit                AuditRecorder
	store                AutonomousTurnStore
	nowFn                func() time.Time
}

// NewStagedTurnChannel initializes host staged IPC directories (control/ 0555, out/ipc/ 0750, state/ 0700)
// and loads any persisted TurnLedger without ever re-issuing interrupted CMD_ISSUED turns.
func NewStagedTurnChannel(
	workDir string,
	verified VerifiedExecutionContext,
	db *sql.DB,
	audit AuditRecorder,
	store AutonomousTurnStore,
	nowFn func() time.Time,
) (*StagedTurnChannel, error) {
	cleanWork := filepath.Clean(strings.TrimSpace(workDir))
	if cleanWork == "" || !filepath.IsAbs(cleanWork) || strings.Contains(cleanWork, "..") {
		return nil, fmt.Errorf("%w: turn IPC workDir must be a clean absolute path", ErrWorkspaceSecurity)
	}
	if verified.Envelope == nil {
		return nil, fmt.Errorf("%w: staged turn IPC requires VerifiedExecutionContext.Envelope", ErrValidation)
	}
	execID, ok := project.NormalizeUUID(verified.Job.ID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid execution_id", ErrValidation)
	}
	if verified.Job.AttemptNumber < 1 || verified.Job.AttemptNumber > 2 {
		return nil, fmt.Errorf("%w: invalid attempt_number %d", ErrValidation, verified.Job.AttemptNumber)
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	ctrlPath := filepath.Join(cleanWork, ipcControlSubdir)
	if err := ensureHardenedIPCDir(cleanWork, ipcControlSubdir, IPCControlDirMode); err != nil {
		return nil, err
	}
	if err := ensureHardenedIPCDir(cleanWork, ipcOutSubdir, IPCOutputDirMode); err != nil {
		return nil, err
	}
	if err := ensureHardenedIPCDir(cleanWork, ipcStateSubdir, IPCLedgerDirMode); err != nil {
		return nil, err
	}
	// Ensure existing control dir stays sealed 0555 at rest.
	_ = os.Chmod(ctrlPath, IPCControlDirMode)

	ch := &StagedTurnChannel{
		workDir:  cleanWork,
		verified: verified,
		quota:    DefaultIPCQuotaConfig(verified.Envelope),
		db:       db,
		audit:    audit,
		store:    store,
		nowFn:    nowFn,
		ledger: TurnLedger{
			ExecutionID:     execID,
			AttemptNumber:   verified.Job.AttemptNumber,
			AckedObsDigests: make(map[uint64]string),
			Turns:           make(map[uint64]*TurnRecord),
		},
	}

	_, hasAuthStore := store.(AuthoritativeTurnStore)
	if loaded, found, err := loadTurnLedger(cleanWork); err != nil {
		if !hasAuthStore {
			return nil, err
		}
		// When backed by authoritative PostgreSQL, corrupted turn_ledger.json mirror
		// is tolerated at construction so ReconcileStartup reconstructs it cleanly from DB.
		ch.ledgerNeedsRebuild = true
	} else if found {
		if loaded.ExecutionID != execID || loaded.AttemptNumber != verified.Job.AttemptNumber {
			if !hasAuthStore {
				return nil, fmt.Errorf("%w: turn ledger binding mismatch (%s a%d vs %s a%d)",
					ErrIPCSequenceViolation, loaded.ExecutionID, loaded.AttemptNumber, execID, verified.Job.AttemptNumber)
			}
			ch.ledgerNeedsRebuild = true
		} else {
			if loaded.AckedObsDigests == nil {
				loaded.AckedObsDigests = make(map[uint64]string)
			}
			if loaded.Turns == nil {
				loaded.Turns = make(map[uint64]*TurnRecord)
			}
			ch.ledger = loaded
		}
	} else if hasAuthStore {
		ch.ledgerNeedsRebuild = true
	}

	return ch, nil
}

// SealControlDir seals <workDir>/control to 0555 read-only permissions for worker isolation.
func (c *StagedTurnChannel) SealControlDir() error {
	return os.Chmod(filepath.Join(c.workDir, ipcControlSubdir), IPCControlDirMode)
}

// Ledger returns a copy snapshot of the current host turn ledger state.
func (c *StagedTurnChannel) Ledger() TurnLedger {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.ledger
	out.AckedObsDigests = make(map[uint64]string, len(c.ledger.AckedObsDigests))
	for k, v := range c.ledger.AckedObsDigests {
		out.AckedObsDigests[k] = v
	}
	out.Turns = make(map[uint64]*TurnRecord, len(c.ledger.Turns))
	for k, v := range c.ledger.Turns {
		cp := *v
		out.Turns[k] = &cp
	}
	return out
}

// CheckQuota scans out/ipc safely via os.Root and enforces ADR-017 separate file & byte limits (incl. .tmp*).
func (c *StagedTurnChannel) CheckQuota() (IPCQuotaUsage, error) {
	return InspectIPCQuota(c.workDir, c.quota)
}

// PollNextObservation ignores .tmp* entries, validates directory quota & historical SHA-256 integrity,
// enforces strict monotonic seq == last_acked_obs_seq + 1, updates ledger state, and returns the observation.
func (c *StagedTurnChannel) PollNextObservation(ctx context.Context) (*TurnObservation, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, err := InspectIPCQuota(c.workDir, c.quota); err != nil {
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_quota_exceeded", err)
		return nil, false, err
	}

	names, err := listRegularEntriesRootSafe(c.workDir, ipcOutSubdir, true)
	if err != nil {
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_security_violation", err)
		return nil, false, err
	}

	expectedSeq := c.ledger.LastAckedObsSeq + 1
	var unacked []uint64
	for _, name := range names {
		if strings.HasPrefix(name, ".tmp") {
			continue
		}
		m := obsFilePattern.FindStringSubmatch(name)
		if len(m) != 2 {
			secErr := fmt.Errorf("%w: unexpected filename %q in ipc dir", ErrIPCInvalidPayload, name)
			c.recordSecurityAuditBestEffort(ctx, "execution.ipc_security_violation", secErr)
			return nil, false, secErr
		}
		seq, pErr := strconv.ParseUint(m[1], 10, 64)
		if pErr != nil || seq == 0 {
			secErr := fmt.Errorf("%w: invalid observation sequence in %q", ErrIPCSequenceViolation, name)
			c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", secErr)
			return nil, false, secErr
		}

		// Anti-tamper/replay check on already acknowledged obs_<k>.json files still on disk.
		if seq <= c.ledger.LastAckedObsSeq {
			expectedDigest, known := c.ledger.AckedObsDigests[seq]
			if !known {
				repErr := fmt.Errorf("%w: duplicate/unrecorded historical obs_%d.json detected", ErrIPCSequenceViolation, seq)
				c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", repErr)
				return nil, false, repErr
			}
			raw, _, readErr := openSubdirFileHardened(c.workDir, ipcOutSubdir, name, c.quota.MaxObsBytes)
			if readErr != nil {
				c.recordSecurityAuditBestEffort(ctx, "execution.ipc_security_violation", readErr)
				return nil, false, readErr
			}
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != expectedDigest {
				repErr := fmt.Errorf("%w: mutated replay of acked obs_%d.json detected", ErrIPCSequenceViolation, seq)
				c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", repErr)
				return nil, false, repErr
			}
			continue
		}
		unacked = append(unacked, seq)
	}

	if len(unacked) == 0 {
		return nil, false, nil
	}
	sort.Slice(unacked, func(i, j int) bool { return unacked[i] < unacked[j] })
	if unacked[0] != expectedSeq {
		gapErr := fmt.Errorf("%w: out-of-order obs_%d.json arrived before expected obs_%d.json", ErrIPCSequenceViolation, unacked[0], expectedSeq)
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", gapErr)
		return nil, false, gapErr
	}

	obs, _, err := c.readAndAckObservationLocked(ctx, fmt.Sprintf("obs_%d.json", expectedSeq), expectedSeq)
	if err != nil {
		return nil, false, err
	}
	return obs, true, nil
}

// ProcessObservationFile reads and processes a specific canonical obs_<seq>.json file, rejecting
// duplicate/stale seq <= last_acked_obs_seq or out-of-order seq != last_acked_obs_seq + 1.
func (c *StagedTurnChannel) ProcessObservationFile(ctx context.Context, fileName string) (*TurnObservation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, err := InspectIPCQuota(c.workDir, c.quota); err != nil {
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_quota_exceeded", err)
		return nil, err
	}
	if strings.HasPrefix(fileName, ".tmp") {
		return nil, fmt.Errorf("%w: partial temporary file %q cannot be consumed", ErrIPCInvalidPayload, fileName)
	}
	m := obsFilePattern.FindStringSubmatch(fileName)
	if len(m) != 2 {
		return nil, fmt.Errorf("%w: invalid observation filename %q", ErrIPCInvalidPayload, fileName)
	}
	seq, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil || seq == 0 {
		return nil, fmt.Errorf("%w: invalid observation sequence in %q", ErrIPCSequenceViolation, fileName)
	}
	expectedSeq := c.ledger.LastAckedObsSeq + 1
	if seq <= c.ledger.LastAckedObsSeq {
		repErr := fmt.Errorf("%w: stale or duplicate obs seq %d (last acked=%d)", ErrIPCSequenceViolation, seq, c.ledger.LastAckedObsSeq)
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", repErr)
		return nil, repErr
	}
	if seq != expectedSeq {
		gapErr := fmt.Errorf("%w: out-of-order obs seq %d (expected=%d)", ErrIPCSequenceViolation, seq, expectedSeq)
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", gapErr)
		return nil, gapErr
	}

	obs, _, err := c.readAndAckObservationLocked(ctx, fileName, expectedSeq)
	return obs, err
}

func (c *StagedTurnChannel) readAndAckObservationLocked(ctx context.Context, fileName string, expectedSeq uint64) (*TurnObservation, string, error) {
	raw, _, err := openSubdirFileHardened(c.workDir, ipcOutSubdir, fileName, c.quota.MaxObsBytes)
	if err != nil {
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_security_violation", err)
		return nil, "", err
	}

	obs, err := parseStrictTurnObservation(raw, c.ledger.ExecutionID, c.ledger.AttemptNumber, expectedSeq)
	if err != nil {
		if errors.Is(err, ErrIPCSequenceViolation) {
			c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", err)
		} else {
			c.recordSecurityAuditBestEffort(ctx, "execution.ipc_invalid_payload", err)
		}
		return nil, "", err
	}

	sum := sha256.Sum256(raw)
	obsSHA := hex.EncodeToString(sum[:])
	now := c.nowFn().UTC()

	// Complete previous CMD_ISSUED turn deterministically once subsequent observation arrives.
	if prevRec, ok := c.ledger.Turns[expectedSeq-1]; ok && prevRec.State == TurnStateCmdIssued {
		prevCopy := *prevRec
		prevCopy.ProjectID = c.verified.Job.ProjectID
		if obs.ObservationType == "barrier" {
			prevCopy.State = TurnStateBlocked
		} else {
			prevCopy.State = TurnStateApplied
		}
		prevCopy.CompletedAt = now
		if err := c.persistStoreStrict(ctx, prevCopy); err != nil {
			return nil, "", err
		}
		*prevRec = prevCopy
	}

	nextPages := c.ledger.CurrentPages
	if obs.PagesVisited > nextPages {
		nextPages = obs.PagesVisited
	}
	nextReplans := c.ledger.ReplanCount
	if obs.ReplanCount > nextReplans {
		nextReplans = obs.ReplanCount
	}
	nextRepeats := c.ledger.RepeatStateCount
	if obs.RepeatStateCount > nextRepeats {
		nextRepeats = obs.RepeatStateCount
	}

	rec := &TurnRecord{
		Seq:              expectedSeq,
		ProjectID:        c.verified.Job.ProjectID,
		ObsSeq:           obs.Seq,
		ObsSHA256:        obsSHA,
		ObservedURL:      obs.ObservedURL,
		TurnStateHash:    obs.TurnStateHash,
		State:            TurnStateObserved,
		ReasoningStep:    c.ledger.ReasoningStep,
		ReplanCount:      nextReplans,
		RepeatStateCount: nextRepeats,
		ObservedAt:       now,
	}
	if err := c.persistStoreStrict(ctx, *rec); err != nil {
		return nil, "", err
	}

	c.ledger.Turns[expectedSeq] = rec
	c.ledger.LastAckedObsSeq = expectedSeq
	c.ledger.AckedObsDigests[expectedSeq] = obsSHA
	c.ledger.CurrentPages = nextPages
	c.ledger.ReplanCount = nextReplans
	c.ledger.RepeatStateCount = nextRepeats
	c.ledger.UpdatedAt = now

	if c.store == nil {
		if err := saveTurnLedger(c.workDir, c.ledger); err != nil {
			return nil, "", err
		}
	} else {
		// Mirror only when PostgreSQL is authoritative.
		_ = saveTurnLedger(c.workDir, c.ledger)
	}
	return &obs, obsSHA, nil
}

// WaitForNextObservation waits up to deadline (or ctx cancellation) for the next obs_<seq>.json.
func (c *StagedTurnChannel) WaitForNextObservation(ctx context.Context, deadline time.Duration, pollInterval time.Duration) (*TurnObservation, error) {
	if deadline <= 0 {
		deadline = DefaultTurnIdleDeadline
	}
	if pollInterval <= 0 {
		pollInterval = 25 * time.Millisecond
	}
	waitCtx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		obs, found, err := c.PollNextObservation(waitCtx)
		if err != nil {
			return nil, err
		}
		if found {
			return obs, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: cancelled waiting for observation: %v", ErrIPCTurnTimeout, ctx.Err())
		case <-waitCtx.Done():
			return nil, fmt.Errorf("%w: worker idle timeout (%s) waiting for obs_%d.json",
				ErrIPCTurnTimeout, deadline, c.Ledger().LastAckedObsSeq+1)
		case <-ticker.C:
		}
	}
}

// AuthorizeAndIssueCommand validates approval + ADR-016 AutonomousEnvelope bounds + server-derived
// mutation policy + anti-replay state BEFORE committing CMD_ISSUED to PostgreSQL and staging cmd_<seq>.json.
// Any caller/LLM-supplied cmd.IsMutating value is NEVER trusted and is overwritten with the server-derived result.
func (c *StagedTurnChannel) AuthorizeAndIssueCommand(ctx context.Context, now time.Time, cmd TurnCommand) error {
	return c.AuthorizeAndIssueCommandWithElementRisk(ctx, now, cmd, ElementRiskContext{})
}

// AuthorizeAndIssueCommandWithElementRisk enforces independent server-side mutation and URL risk
// classification using verified DOM/inventory metadata (never untrusted LLM assertions).
func (c *StagedTurnChannel) AuthorizeAndIssueCommandWithElementRisk(
	ctx context.Context,
	now time.Time,
	cmd TurnCommand,
	elemRisk ElementRiskContext,
) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if now.IsZero() {
		now = c.nowFn()
	}
	refNow := now.UTC()

	// 1. Live approval validity check (unrevoked, Approved, non-expired).
	if c.verified.Approval.Status != "Approved" {
		return fmt.Errorf("%w: approval status %q prohibits issuing turn command", ErrDualGateRejected, c.verified.Approval.Status)
	}
	if c.verified.Approval.ExpiresAt == nil || !c.verified.Approval.ExpiresAt.After(refNow) {
		return fmt.Errorf("%w: %w", ErrDualGateRejected, ErrApprovalExpired)
	}

	// 2. Monotonic command sequence & anti-replay check.
	expectedCmdSeq := c.ledger.LastIssuedCmdSeq + 1
	if cmd.Seq == 0 {
		cmd.Seq = expectedCmdSeq
	}
	if cmd.Seq < expectedCmdSeq {
		repErr := fmt.Errorf("%w: cannot replay cmd seq %d (next expected=%d)", ErrIPCReplayForbidden, cmd.Seq, expectedCmdSeq)
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_replay_blocked", repErr)
		return repErr
	}
	if cmd.Seq > expectedCmdSeq {
		seqErr := fmt.Errorf("%w: out-of-order cmd seq %d (next expected=%d)", ErrIPCSequenceViolation, cmd.Seq, expectedCmdSeq)
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_sequence_violation", seqErr)
		return seqErr
	}
	if existing, exists := c.ledger.Turns[cmd.Seq]; exists && existing.ReplayBlocked {
		repErr := fmt.Errorf("%w: turn seq %d locked by post-crash replay guard", ErrIPCReplayForbidden, cmd.Seq)
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_replay_blocked", repErr)
		return repErr
	}
	// If target canonical cmd_<seq>.json already exists on disk, never overwrite/replay it!
	ctrlRoot, rootErr := openSubdirRootSafe(c.workDir, ipcControlSubdir, false)
	if rootErr != nil {
		return rootErr
	}
	cmdFileName := fmt.Sprintf("cmd_%d.json", cmd.Seq)
	_, statErr := ctrlRoot.Lstat(cmdFileName)
	_ = ctrlRoot.Close()
	if statErr == nil {
		repErr := fmt.Errorf("%w: %s already staged on disk", ErrIPCReplayForbidden, cmdFileName)
		c.recordSecurityAuditBestEffort(ctx, "execution.ipc_replay_blocked", repErr)
		return repErr
	}

	// 3. Identity & structural normalization.
	cmd.SchemaVersion = TurnIPCSchemaVersion
	cmd.ExecutionID = c.ledger.ExecutionID
	cmd.AttemptNumber = c.ledger.AttemptNumber
	if cmd.ExpectedObsSeq == 0 && c.ledger.LastAckedObsSeq > 0 {
		cmd.ExpectedObsSeq = c.ledger.LastAckedObsSeq
	}
	if cmd.ExpectedObsSeq > c.ledger.LastAckedObsSeq {
		return fmt.Errorf("%w: command expected_obs_seq %d exceeds last acked %d", ErrIPCSequenceViolation, cmd.ExpectedObsSeq, c.ledger.LastAckedObsSeq)
	}
	if cmd.MaxActionTimeSec <= 0 {
		cmd.MaxActionTimeSec = int(DefaultTurnActionTimeout / time.Second)
	}
	if strings.TrimSpace(cmd.IssuedAt) == "" {
		cmd.IssuedAt = refNow.Format(time.RFC3339Nano)
	}

	if !IsValidTurnAction(cmd.Action) {
		return fmt.Errorf("%w: invalid turn command action %q", ErrIPCInvalidPayload, cmd.Action)
	}

	// 4. Server-derived mutation & URL risk classification (NEVER trust caller/LLM cmd.IsMutating!).
	combinedExcludes := append([]string(nil), c.verified.Snapshot.Scope.ExcludePaths...)
	combinedExcludes = append(combinedExcludes, c.verified.Envelope.ExcludePaths...)
	derivedMutating, endpointRisk, polErr := ClassifyTurnActionMutation(cmd, elemRisk, combinedExcludes, c.verified.Envelope)
	cmd.IsMutating = derivedMutating
	if polErr != nil {
		if errors.Is(polErr, planhash.ErrEnvelopeExpansionRequiresApproval) {
			c.recordSecurityAuditBestEffort(ctx, "execution.envelope_expansion_blocked", polErr)
		}
		return polErr
	}

	// 5. Envelope & Scope enforcement BEFORE persistence (ADR-016 + ADR-017).
	if cmd.Action != "stop" {
		nextStep := c.ledger.ReasoningStep + 1
		method := strings.ToUpper(strings.TrimSpace(cmd.Method))
		if cmd.Action == "goto" && method == "" {
			method = "GET"
		}

		actionCheck := planhash.ActionEnvelopeCheck{
			TargetURL:        firstNonEmptyString(cmd.TargetURL, func() string { if cmd.Action == "goto" { return cmd.Target }; return "" }()),
			Method:           method,
			IsMutating:       derivedMutating,
			AccountID:        cmd.AccountID,
			CurrentPages:     c.ledger.CurrentPages,
			ReasoningStep:    nextStep,
			ReplanCount:      c.ledger.ReplanCount,
			RepeatStateCount: c.ledger.RepeatStateCount,
		}
		envErr := planhash.ValidateActionWithinEnvelope(*c.verified.Envelope, c.verified.Snapshot.Scope, actionCheck)
		if envErr == nil && c.verified.Envelope.MutationPolicy == planhash.MutationPolicyReadOnly &&
			(derivedMutating || (cmd.Action == "goto" && endpointRisk != EndpointRiskSafeReadOnly)) {
			envErr = fmt.Errorf("%w: %s blocked under read_only mutation_policy (risk=%s)",
				planhash.ErrEnvelopeExpansionRequiresApproval, cmd.Action, endpointRisk)
		}
		if envErr != nil {
			var stopRec TurnRecord
			if existing, ok := c.ledger.Turns[cmd.Seq]; ok && existing != nil {
				stopRec = *existing
			} else {
				stopRec = TurnRecord{Seq: cmd.Seq}
			}
			stopRec.ProjectID = c.verified.Job.ProjectID
			stopRec.CmdSeq = cmd.Seq
			stopRec.CmdAction = cmd.Action
			stopRec.CmdTarget = RedactExecutionText(firstNonEmptyString(cmd.TargetURL, cmd.Target), 512)
			stopRec.CmdIsMutating = derivedMutating
			stopRec.State = TurnStateEnvelopeStop
			stopRec.TerminationReason = planhash.ErrCodeEnvelopeExpansionRequiresApproval
			stopRec.ReplayBlocked = true
			stopRec.CompletedAt = refNow
			if pErr := c.persistStoreStrict(ctx, stopRec); pErr != nil {
				c.recordSecurityAuditBestEffort(ctx, "execution.envelope_expansion_blocked", envErr)
				return fmt.Errorf("%w: %v", pErr, envErr)
			}
			rec := c.getOrInitTurnRecordLocked(cmd.Seq)
			*rec = stopRec
			c.ledger.LastIssuedCmdSeq = cmd.Seq
			c.ledger.UpdatedAt = refNow
			_ = saveTurnLedger(c.workDir, c.ledger)
			c.recordSecurityAuditBestEffort(ctx, "execution.envelope_expansion_blocked", envErr)
			return envErr
		}
	}

	rawCmd, err := json.Marshal(cmd)
	if err != nil {
		return fmt.Errorf("%w: marshal turn command: %v", ErrIPCInvalidPayload, err)
	}
	if int64(len(rawCmd)) > c.quota.MaxCmdBytes {
		return fmt.Errorf("%w: cmd_%d.json (%d bytes) exceeds 64 KiB cap", ErrIPCQuotaExceeded, cmd.Seq, len(rawCmd))
	}

	// 5. DB-FIRST persistence ordering: commit CMD_ISSUED to PostgreSQL BEFORE staging cmd_<seq>.json!
	// When no DB store is attached (pure filesystem unit tests), fall back to TurnLedger first.
	var pendingRec TurnRecord
	if existing, ok := c.ledger.Turns[cmd.Seq]; ok && existing != nil {
		pendingRec = *existing
	} else {
		pendingRec = TurnRecord{Seq: cmd.Seq}
	}
	pendingRec.ProjectID = c.verified.Job.ProjectID
	if pendingRec.ObsSeq == 0 && cmd.ExpectedObsSeq > 0 {
		pendingRec.ObsSeq = cmd.ExpectedObsSeq
	}
	pendingRec.CmdSeq = cmd.Seq
	pendingRec.CmdAction = cmd.Action
	pendingRec.CmdTarget = RedactExecutionText(firstNonEmptyString(cmd.TargetURL, cmd.Target), 512)
	pendingRec.CmdIsMutating = cmd.IsMutating
	pendingRec.State = TurnStateCmdIssued
	pendingRec.CmdIssuedAt = refNow
	nextReasoningStep := c.ledger.ReasoningStep
	if cmd.Action != "stop" {
		nextReasoningStep++
	}
	pendingRec.ReasoningStep = nextReasoningStep
	pendingRec.ReplanCount = c.ledger.ReplanCount
	pendingRec.RepeatStateCount = c.ledger.RepeatStateCount

	if c.store != nil {
		if err := c.persistStoreStrict(ctx, pendingRec); err != nil {
			// DB commit failed: NEVER stage cmd_<seq>.json, NEVER advance local ledger!
			return fmt.Errorf("%w: %w", ErrTurnPersistenceFailed, err)
		}
	} else {
		// Store-less unit test mode: keep durable local ledger write before staging.
		nextLedger := c.ledger
		nextLedger.ReasoningStep = nextReasoningStep
		nextLedger.LastIssuedCmdSeq = cmd.Seq
		nextLedger.UpdatedAt = refNow
		prevEntry := c.ledger.Turns[cmd.Seq]
		cpRec := pendingRec
		nextLedger.Turns[cmd.Seq] = &cpRec
		if err := saveTurnLedger(c.workDir, nextLedger); err != nil {
			if prevEntry == nil {
				delete(c.ledger.Turns, cmd.Seq)
			} else {
				c.ledger.Turns[cmd.Seq] = prevEntry
			}
			return err
		}
	}

	// 6. Only AFTER authoritative commit succeeds, atomically stage control/cmd_<seq>.json (0444 inside 0555 dir).
	if err := writeControlCommandAtomic(c.workDir, cmdFileName, rawCmd); err != nil {
		if c.store != nil {
			// Staging failed after DB commit: persist terminal FAILED and permanently block replay of seq.
			failRec := pendingRec
			failRec.State = TurnStateFailed
			failRec.TerminationReason = TerminationCmdStageWriteFailed
			failRec.ReplayBlocked = true
			failRec.CompletedAt = refNow
			_ = c.persistStoreStrict(ctx, failRec)
			rec := c.getOrInitTurnRecordLocked(cmd.Seq)
			*rec = failRec
			c.ledger.ReasoningStep = nextReasoningStep
			c.ledger.LastIssuedCmdSeq = cmd.Seq
			c.ledger.UpdatedAt = refNow
			_ = saveTurnLedger(c.workDir, c.ledger)
			c.recordSecurityAuditBestEffort(ctx, "execution.ipc_cmd_stage_failed", err)
		}
		return err
	}

	// 7. Update in-memory cursor and local TurnLedger mirror (best-effort when DB is authoritative).
	rec := c.getOrInitTurnRecordLocked(cmd.Seq)
	*rec = pendingRec
	c.ledger.ReasoningStep = nextReasoningStep
	c.ledger.LastIssuedCmdSeq = cmd.Seq
	c.ledger.UpdatedAt = refNow
	if c.store != nil {
		_ = saveTurnLedger(c.workDir, c.ledger)
	}
	return nil
}

// RecoverInterruptedTurns reconciles persisted TurnLedger after worker crash or orchestrator restart.
// Any turn stuck in CMD_ISSUED (command already staged and possibly sent to proxy/target) is closed as
// FAILED (INCOMPLETE_TURN) with ReplayBlocked=true, preventing duplicate cmd_<seq>.json replay, and
// failing the execution job atomically. Existing target_contacted=true retry blocks remain untouched.
func (c *StagedTurnChannel) RecoverInterruptedTurns(
	ctx context.Context,
	svc *Service,
	crashClassification string,
) (RecoveryReport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.nowFn().UTC()
	rep := RecoveryReport{
		LastObsSeq: c.ledger.LastAckedObsSeq,
		LastCmdSeq: c.ledger.LastIssuedCmdSeq,
	}

	// Re-seal control directory defensively after any partial crash during write.
	_ = os.Chmod(filepath.Join(c.workDir, ipcControlSubdir), IPCControlDirMode)

	seqs := make([]uint64, 0, len(c.ledger.Turns))
	for seq := range c.ledger.Turns {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	for _, seq := range seqs {
		rec := c.ledger.Turns[seq]
		if rec.State == TurnStateCmdIssued {
			rec.State = TurnStateFailed
			rec.TerminationReason = TerminationIncompleteTurn
			rec.ReplayBlocked = true
			rec.CompletedAt = now
			rep.IncompleteTurnsFound++
			if err := c.persistStoreStrict(ctx, *rec); err != nil {
				return rep, err
			}
		}
	}

	if rep.IncompleteTurnsFound > 0 {
		c.ledger.UpdatedAt = now
		if err := saveTurnLedger(c.workDir, c.ledger); err != nil {
			return rep, err
		}
		c.recordAuditEventBestEffort(ctx, "execution.ipc_incomplete_turn_recovered", map[string]any{
			"attempt_number":         c.ledger.AttemptNumber,
			"last_obs_seq":           rep.LastObsSeq,
			"last_cmd_seq":           rep.LastCmdSeq,
			"incomplete_turns_found": rep.IncompleteTurnsFound,
			"termination_reason":     TerminationIncompleteTurn,
			"replay_blocked":         true,
		})

		if svc != nil {
			fc := strings.TrimSpace(crashClassification)
			if fc == "" || !IsValidFailureClassification(fc) {
				fc = FailureWorkerCrash
			}
			msg := fmt.Sprintf("interrupted autonomous turn while CMD_ISSUED (%s); zero-replay recovery applied", TerminationIncompleteTurn)
			cur, getErr := svc.GetByID(ctx, c.ledger.ExecutionID)
			if getErr == nil && !IsTerminal(cur.Status) {
				_, trErr := svc.Transition(ctx, c.ledger.ExecutionID, StatusFailed, TransitionOptions{
					FailureClassification: &fc,
					ErrorMessage:          &msg,
					Reason:                "ipc_incomplete_turn_recovery",
				})
				if trErr == nil {
					rep.TransitionedFailed = true
				}
			}
		}
	}

	return rep, nil
}

// InspectIPCQuota scans <workDir>/out/ipc safely using os.Root + O_NOFOLLOW|O_NONBLOCK and verifies
// regular-file-only + Nlink==1 + separate IPC file count/byte ceilings (including orphan .tmp* files).
func InspectIPCQuota(workDir string, cfg IPCQuotaConfig) (IPCQuotaUsage, error) {
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = MaxIPCFilesHardCap
	}
	if cfg.MaxFiles > MaxIPCFilesHardCap {
		cfg.MaxFiles = MaxIPCFilesHardCap
	}
	if cfg.MaxTotalBytes <= 0 || cfg.MaxTotalBytes > MaxIPCTotalBytes {
		cfg.MaxTotalBytes = MaxIPCTotalBytes
	}

	ipcRoot, err := openSubdirRootSafe(workDir, ipcOutSubdir, true)
	if err != nil {
		if os.IsNotExist(err) {
			return IPCQuotaUsage{}, nil
		}
		return IPCQuotaUsage{}, err
	}
	defer func() { _ = ipcRoot.Close() }()

	dirFile, err := ipcRoot.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return IPCQuotaUsage{}, fmt.Errorf("%w: open ipc dir: %v", ErrWorkspaceSecurity, err)
	}
	entries, readErr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return IPCQuotaUsage{}, fmt.Errorf("read ipc directory: %w", readErr)
	}

	var usage IPCQuotaUsage
	for _, entry := range entries {
		name := entry.Name()
		if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return usage, fmt.Errorf("%w: illegal ipc entry %q", ErrWorkspaceSecurity, name)
		}
		lInfo, lErr := ipcRoot.Lstat(name)
		if lErr != nil {
			if os.IsNotExist(lErr) && strings.HasPrefix(name, ".tmp") {
				// Concurrent atomic write renamed temp file into canonical obs_<seq>.json cleanly.
				continue
			}
			return usage, lErr
		}
		if lInfo.Mode()&os.ModeSymlink != 0 {
			return usage, fmt.Errorf("%w: symlink %q rejected in ipc directory", ErrWorkspaceSecurity, name)
		}
		if lInfo.IsDir() {
			return usage, fmt.Errorf("%w: nested directory %q prohibited in ipc directory", ErrWorkspaceSecurity, name)
		}
		if !lInfo.Mode().IsRegular() {
			return usage, fmt.Errorf("%w: non-regular entry %q rejected in ipc directory", ErrWorkspaceSecurity, name)
		}
		if lInfo.Mode().Perm()&0o002 != 0 {
			return usage, fmt.Errorf("%w: world-writable file %q prohibited in ipc directory", ErrWorkspaceSecurity, name)
		}
		if sysSt, ok := lInfo.Sys().(*syscall.Stat_t); ok && sysSt.Nlink != 1 {
			return usage, fmt.Errorf("%w: hardlink %q (nlink=%d) rejected in ipc directory", ErrWorkspaceSecurity, name, sysSt.Nlink)
		}

		usage.FileCount++
		if usage.FileCount > cfg.MaxFiles {
			return usage, fmt.Errorf("%w: ipc file count (%d) exceeds limit %d", ErrIPCQuotaExceeded, usage.FileCount, cfg.MaxFiles)
		}
		usage.TotalBytes += lInfo.Size()
		if usage.TotalBytes > cfg.MaxTotalBytes {
			return usage, fmt.Errorf("%w: ipc bytes (%d) exceeds limit %d", ErrIPCQuotaExceeded, usage.TotalBytes, cfg.MaxTotalBytes)
		}
	}
	return usage, nil
}

func (c *StagedTurnChannel) getOrInitTurnRecordLocked(seq uint64) *TurnRecord {
	if existing, ok := c.ledger.Turns[seq]; ok && existing != nil {
		return existing
	}
	rec := &TurnRecord{Seq: seq}
	c.ledger.Turns[seq] = rec
	return rec
}

func (c *StagedTurnChannel) persistStoreStrict(ctx context.Context, rec TurnRecord) error {
	if c.store == nil {
		return nil
	}
	if err := c.store.UpsertTurnTx(ctx, c.ledger.ExecutionID, c.ledger.AttemptNumber, rec); err != nil {
		return fmt.Errorf("%w: %w", ErrTurnPersistenceFailed, err)
	}
	return nil
}

var cmdFilePattern = regexp.MustCompile(`^cmd_([1-9][0-9]*)\.json$`)

func listControlCommandSeqsSafe(workDir string) ([]uint64, error) {
	ctrlRoot, err := openSubdirRootSafe(workDir, ipcControlSubdir, true)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = ctrlRoot.Close() }()

	dirFile, err := ctrlRoot.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open control dir: %v", ErrWorkspaceSecurity, err)
	}
	entries, readErr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return nil, readErr
	}
	var seqs []uint64
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".tmp") {
			continue
		}
		m := cmdFilePattern.FindStringSubmatch(name)
		if len(m) != 2 {
			continue
		}
		seq, pErr := strconv.ParseUint(m[1], 10, 64)
		if pErr == nil && seq > 0 {
			seqs = append(seqs, seq)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	return seqs, nil
}

// ReconcileStartup performs authoritative startup reconciliation using PostgreSQL as the sole
// source of truth and verifies the worker/container is stopped before closing interrupted turns.
// It reconstructs missing/corrupted turn_ledger.json mirrors, rejects unexplained orphan cmd_<seq>.json
// files fail-closed, and never advances LastAckedObsSeq merely because an obs_<seq>.json file exists.
func (c *StagedTurnChannel) ReconcileStartup(
	ctx context.Context,
	svc *Service,
	isWorkerStopped WorkerStopVerifier,
	crashClassification string,
) (RecoveryReport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if isWorkerStopped == nil {
		return RecoveryReport{}, fmt.Errorf("%w: worker stop verifier is required", ErrWorkerStillRunning)
	}
	stopped, vErr := isWorkerStopped(ctx, c.ledger.ExecutionID, c.ledger.AttemptNumber)
	if vErr != nil {
		return RecoveryReport{}, fmt.Errorf("%w: verify worker state failed: %v", ErrWorkerStillRunning, vErr)
	}
	if !stopped {
		return RecoveryReport{}, fmt.Errorf("%w: execution=%s attempt=%d", ErrWorkerStillRunning, c.ledger.ExecutionID, c.ledger.AttemptNumber)
	}

	now := c.nowFn().UTC()
	rep := RecoveryReport{}

	// 1. Re-seal control directory defensively.
	_ = os.Chmod(filepath.Join(c.workDir, ipcControlSubdir), IPCControlDirMode)

	// 2. Load authoritative records strictly from PostgreSQL when AuthoritativeTurnStore is wired.
	authStore, isAuth := c.store.(AuthoritativeTurnStore)
	if isAuth {
		dbTurns, err := authStore.ListTurns(ctx, c.verified.Job.ProjectID, c.ledger.ExecutionID, c.ledger.AttemptNumber)
		if err != nil {
			return rep, err
		}
		rebuilt := TurnLedger{
			ExecutionID:     c.ledger.ExecutionID,
			AttemptNumber:   c.ledger.AttemptNumber,
			AckedObsDigests: make(map[uint64]string),
			Turns:           make(map[uint64]*TurnRecord),
			UpdatedAt:       now,
		}
		for _, r := range dbTurns {
			cp := r
			rebuilt.Turns[r.Seq] = &cp
			if r.ObsSeq > rebuilt.LastAckedObsSeq {
				rebuilt.LastAckedObsSeq = r.ObsSeq
			}
			if r.ObsSeq > 0 && r.ObsSHA256 != "" {
				rebuilt.AckedObsDigests[r.ObsSeq] = r.ObsSHA256
			}
			if r.CmdSeq > rebuilt.LastIssuedCmdSeq {
				rebuilt.LastIssuedCmdSeq = r.CmdSeq
			}
			if r.ReasoningStep > rebuilt.ReasoningStep {
				rebuilt.ReasoningStep = r.ReasoningStep
			}
			if r.ReplanCount > rebuilt.ReplanCount {
				rebuilt.ReplanCount = r.ReplanCount
			}
			if r.RepeatStateCount > rebuilt.RepeatStateCount {
				rebuilt.RepeatStateCount = r.RepeatStateCount
			}
		}
		c.ledger = rebuilt
		if c.ledgerNeedsRebuild {
			rep.LedgerRebuiltFromDB = true
		}
	}

	rep.LastObsSeq = c.ledger.LastAckedObsSeq
	rep.LastCmdSeq = c.ledger.LastIssuedCmdSeq

	// 3. Detect orphan cmd_<seq>.json files on disk without matching authoritative DB records.
	diskCmdSeqs, err := listControlCommandSeqsSafe(c.workDir)
	if err != nil {
		return rep, err
	}
	for _, seq := range diskCmdSeqs {
		rec, ok := c.ledger.Turns[seq]
		if !ok || rec == nil || rec.CmdSeq != seq {
			rep.OrphanCommandsFound = append(rep.OrphanCommandsFound, seq)
			rep.DivergenceDetected = true
			if seq > c.ledger.LastIssuedCmdSeq {
				c.ledger.LastIssuedCmdSeq = seq
			}
		}
	}

	// 4. Inspect unacknowledged obs_<seq>.json files strictly WITHOUT advancing LastAckedObsSeq.
	obsNames, obsErr := listRegularEntriesRootSafe(c.workDir, ipcOutSubdir, true)
	if obsErr == nil {
		for _, name := range obsNames {
			if strings.HasPrefix(name, ".tmp") {
				continue
			}
			m := obsFilePattern.FindStringSubmatch(name)
			if len(m) != 2 {
				rep.InvalidObsFiles = append(rep.InvalidObsFiles, name)
				continue
			}
			seq, pErr := strconv.ParseUint(m[1], 10, 64)
			if pErr != nil || seq <= c.ledger.LastAckedObsSeq {
				continue
			}
			raw, _, rErr := openSubdirFileHardened(c.workDir, ipcOutSubdir, name, c.quota.MaxObsBytes)
			if rErr != nil {
				rep.InvalidObsFiles = append(rep.InvalidObsFiles, name)
				continue
			}
			if _, vErr := parseStrictTurnObservation(raw, c.ledger.ExecutionID, c.ledger.AttemptNumber, seq); vErr != nil {
				rep.InvalidObsFiles = append(rep.InvalidObsFiles, name)
				continue
			}
			rep.ValidUnackedObsSeqs = append(rep.ValidUnackedObsSeqs, seq)
		}
	}

	// 5. Close interrupted CMD_ISSUED turns strictly in PostgreSQL (zero replay).
	if isAuth {
		closed, recErr := authStore.RecoverPendingTurns(ctx, c.ledger.ExecutionID, c.ledger.AttemptNumber, now, TerminationIncompleteTurn)
		if recErr != nil {
			return rep, recErr
		}
		rep.IncompleteTurnsFound = closed
		for _, rec := range c.ledger.Turns {
			if rec.State == TurnStateCmdIssued {
				rec.State = TurnStateFailed
				rec.TerminationReason = TerminationIncompleteTurn
				rec.ReplayBlocked = true
				rec.CompletedAt = now
			}
		}
	} else {
		seqs := make([]uint64, 0, len(c.ledger.Turns))
		for seq := range c.ledger.Turns {
			seqs = append(seqs, seq)
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		for _, seq := range seqs {
			rec := c.ledger.Turns[seq]
			if rec.State == TurnStateCmdIssued {
				rec.State = TurnStateFailed
				rec.TerminationReason = TerminationIncompleteTurn
				rec.ReplayBlocked = true
				rec.CompletedAt = now
				if err := c.persistStoreStrict(ctx, *rec); err != nil {
					return rep, err
				}
				rep.IncompleteTurnsFound++
			}
		}
	}

	rep.LastObsSeq = c.ledger.LastAckedObsSeq
	rep.LastCmdSeq = c.ledger.LastIssuedCmdSeq

	// 6. Persist mirror turn_ledger.json (best-effort reconstruction when DB is authoritative).
	if c.ledgerNeedsRebuild || rep.IncompleteTurnsFound > 0 || rep.DivergenceDetected {
		c.ledger.UpdatedAt = now
		if err := saveTurnLedger(c.workDir, c.ledger); err == nil && c.ledgerNeedsRebuild {
			rep.LedgerRebuiltFromDB = true
			c.ledgerNeedsRebuild = false
		}
	}

	// 7. Fail-closed handling for orphan command divergence (blocks replay & transitions job Failed).
	if rep.DivergenceDetected {
		c.recordAuditEventBestEffort(ctx, "execution.ipc_ledger_divergence", map[string]any{
			"attempt_number":        c.ledger.AttemptNumber,
			"orphan_command_seqs":   rep.OrphanCommandsFound,
			"termination_reason":    TerminationIPCLedgerDivergence,
			"replay_blocked":        true,
		})
		if svc != nil {
			fc := FailureWorkerCrash
			msg := fmt.Sprintf("orphan IPC command files without authoritative DB records (%s): %v", TerminationIPCLedgerDivergence, rep.OrphanCommandsFound)
			if cur, gErr := svc.GetByID(ctx, c.ledger.ExecutionID); gErr == nil && !IsTerminal(cur.Status) {
				if _, trErr := svc.Transition(ctx, c.ledger.ExecutionID, StatusFailed, TransitionOptions{
					FailureClassification: &fc,
					ErrorMessage:          &msg,
					Reason:                "ipc_ledger_divergence",
				}); trErr == nil {
					rep.TransitionedFailed = true
				}
			}
		}
		return rep, fmt.Errorf("%w: orphan cmd seqs=%v", ErrIPCLedgerDivergence, rep.OrphanCommandsFound)
	}

	if rep.IncompleteTurnsFound > 0 {
		c.recordAuditEventBestEffort(ctx, "execution.ipc_incomplete_turn_recovered", map[string]any{
			"attempt_number":         c.ledger.AttemptNumber,
			"last_obs_seq":           rep.LastObsSeq,
			"last_cmd_seq":           rep.LastCmdSeq,
			"incomplete_turns_found": rep.IncompleteTurnsFound,
			"termination_reason":     TerminationIncompleteTurn,
			"replay_blocked":         true,
		})
		if svc != nil {
			fc := strings.TrimSpace(crashClassification)
			if fc == "" || !IsValidFailureClassification(fc) {
				fc = FailureWorkerCrash
			}
			msg := fmt.Sprintf("interrupted autonomous turn while CMD_ISSUED (%s); zero-replay recovery applied", TerminationIncompleteTurn)
			if cur, getErr := svc.GetByID(ctx, c.ledger.ExecutionID); getErr == nil && !IsTerminal(cur.Status) {
				if _, trErr := svc.Transition(ctx, c.ledger.ExecutionID, StatusFailed, TransitionOptions{
					FailureClassification: &fc,
					ErrorMessage:          &msg,
					Reason:                "ipc_incomplete_turn_recovery",
				}); trErr == nil {
					rep.TransitionedFailed = true
				}
			}
		}
	}

	return rep, nil
}

func (c *StagedTurnChannel) recordSecurityAuditBestEffort(ctx context.Context, eventType string, secErr error) {
	if secErr == nil {
		return
	}
	c.recordAuditEventBestEffort(ctx, eventType, map[string]any{
		"attempt_number": c.ledger.AttemptNumber,
		"error_code":     IPCErrorCode(secErr),
		"detail":         RedactExecutionText(secErr.Error(), 256),
	})
}

func (c *StagedTurnChannel) recordAuditEventBestEffort(ctx context.Context, eventType string, meta map[string]any) {
	if c.db == nil || c.audit == nil || c.verified.Job.ProjectID == "" {
		return
	}
	txCtx, cancel := context.WithTimeout(ctx, DefaultTxTimeout)
	defer cancel()
	tx, err := c.db.BeginTx(txCtx, nil)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	projID := c.verified.Job.ProjectID
	if _, err := c.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  eventType,
		EntityType: "execution_jobs",
		EntityID:   c.ledger.ExecutionID,
		ProjectID:  &projID,
		Metadata:   meta,
	}); err != nil {
		return
	}
	_ = tx.Commit()
}

func parseStrictTurnObservation(raw []byte, expectedExecID string, expectedAttempt int, expectedSeq uint64) (TurnObservation, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return TurnObservation{}, fmt.Errorf("%w: observation must be a JSON object", ErrIPCInvalidPayload)
	}
	var rawKeys map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawKeys); err != nil {
		return TurnObservation{}, fmt.Errorf("%w: observation root must be JSON object: %v", ErrIPCInvalidPayload, err)
	}
	for _, reqKey := range []string{"schema_version", "execution_id", "attempt_number", "seq", "observed_url", "turn_state_hash", "observation_type", "observed_at"} {
		if _, ok := rawKeys[reqKey]; !ok {
			return TurnObservation{}, fmt.Errorf("%w: missing required field %q", ErrIPCInvalidPayload, reqKey)
		}
	}

	var obs TurnObservation
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obs); err != nil {
		return TurnObservation{}, fmt.Errorf("%w: decode observation: %v", ErrIPCInvalidPayload, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return TurnObservation{}, fmt.Errorf("%w: trailing content after observation JSON", ErrIPCInvalidPayload)
	}

	if obs.SchemaVersion != TurnIPCSchemaVersion {
		return TurnObservation{}, fmt.Errorf("%w: unsupported observation schema_version %q", ErrIPCInvalidPayload, obs.SchemaVersion)
	}
	normExec, ok := project.NormalizeUUID(obs.ExecutionID)
	if !ok || normExec != expectedExecID {
		return TurnObservation{}, fmt.Errorf("%w: observation execution_id mismatch", ErrIPCSequenceViolation)
	}
	obs.ExecutionID = normExec
	if obs.AttemptNumber != expectedAttempt {
		return TurnObservation{}, fmt.Errorf("%w: observation attempt_number mismatch (%d vs %d)", ErrIPCSequenceViolation, obs.AttemptNumber, expectedAttempt)
	}
	if obs.Seq != expectedSeq {
		return TurnObservation{}, fmt.Errorf("%w: observation payload seq (%d) != expected (%d)", ErrIPCSequenceViolation, obs.Seq, expectedSeq)
	}
	hashLower := strings.ToLower(strings.TrimSpace(obs.TurnStateHash))
	if !sha256HexRegex.MatchString(hashLower) {
		return TurnObservation{}, fmt.Errorf("%w: turn_state_hash must be 64-char sha256 hex", ErrIPCInvalidPayload)
	}
	obs.TurnStateHash = hashLower
	obs.ObservationType = strings.TrimSpace(obs.ObservationType)
	if _, valid := validObservationTypes[obs.ObservationType]; !valid {
		return TurnObservation{}, fmt.Errorf("%w: invalid observation_type %q", ErrIPCInvalidPayload, obs.ObservationType)
	}

	parsedURL, uErr := url.Parse(strings.TrimSpace(obs.ObservedURL))
	if uErr != nil || parsedURL.Host == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return TurnObservation{}, fmt.Errorf("%w: invalid observed_url %q", ErrIPCInvalidPayload, obs.ObservedURL)
	}
	if _, tErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(obs.ObservedAt)); tErr != nil {
		if _, tErr2 := time.Parse(time.RFC3339, strings.TrimSpace(obs.ObservedAt)); tErr2 != nil {
			return TurnObservation{}, fmt.Errorf("%w: observed_at must be RFC3339", ErrIPCInvalidPayload)
		}
	}

	obs.Summary = RedactExecutionText(obs.Summary, 1024)
	obs.PageTitle = RedactExecutionText(obs.PageTitle, 256)
	return obs, nil
}

func ensureHardenedIPCDir(workDir, relSubdir string, finalMode os.FileMode) error {
	cleanRel, err := sanitizeWorkspaceRelPath(relSubdir)
	if err != nil {
		return err
	}
	parts := strings.Split(cleanRel, "/")
	cur := workDir
	for i, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\\x00") {
			return fmt.Errorf("%w: invalid IPC subdir component %q", ErrWorkspaceSecurity, part)
		}
		cur = filepath.Join(cur, part)
		mode := os.FileMode(0o750)
		if i == len(parts)-1 {
			if finalMode == IPCControlDirMode {
				mode = 0o755
			} else {
				mode = finalMode
			}
		}
		if st, lErr := os.Lstat(cur); lErr == nil {
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return fmt.Errorf("%w: IPC path component %q is symlink or non-directory", ErrWorkspaceSecurity, cur)
			}
		} else if os.IsNotExist(lErr) {
			if mErr := os.Mkdir(cur, mode); mErr != nil && !os.IsExist(mErr) {
				return fmt.Errorf("create IPC dir %q: %w", cur, mErr)
			}
		} else {
			return lErr
		}
		if i == len(parts)-1 && finalMode != IPCControlDirMode {
			_ = os.Chmod(cur, finalMode)
		}
	}
	return nil
}

func openSubdirRootSafe(baseDir, relSubdir string, checkWorldWritable bool) (*os.Root, error) {
	cleanRel, err := sanitizeWorkspaceRelPath(relSubdir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Clean(baseDir))
	if err != nil {
		return nil, err
	}
	cur := root
	parts := strings.Split(cleanRel, "/")
	for _, seg := range parts {
		info, lErr := cur.Lstat(seg)
		if lErr != nil {
			_ = cur.Close()
			return nil, lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, fmt.Errorf("%w: directory %q is a symlink", ErrWorkspaceSecurity, seg)
		}
		if !info.IsDir() {
			_ = cur.Close()
			return nil, fmt.Errorf("%w: %q is not a directory", ErrWorkspaceSecurity, seg)
		}
		if checkWorldWritable && info.Mode().Perm()&0o002 != 0 {
			_ = cur.Close()
			return nil, fmt.Errorf("%w: world-writable IPC directory %q prohibited", ErrWorkspaceSecurity, seg)
		}
		next, oErr := cur.OpenRoot(seg)
		_ = cur.Close()
		if oErr != nil {
			return nil, fmt.Errorf("%w: open subdir %q: %v", ErrWorkspaceSecurity, seg, oErr)
		}
		cur = next
	}
	return cur, nil
}

func openSubdirFileHardened(baseDir, relSubdir, fileName string, maxBytes int64) ([]byte, os.FileInfo, error) {
	if strings.TrimSpace(fileName) == "" || strings.ContainsAny(fileName, "/\\\x00") || fileName == "." || fileName == ".." {
		return nil, nil, fmt.Errorf("%w: illegal IPC filename %q", ErrWorkspaceSecurity, fileName)
	}
	dirRoot, err := openSubdirRootSafe(baseDir, relSubdir, true)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = dirRoot.Close() }()

	lInfo, lErr := dirRoot.Lstat(fileName)
	if lErr != nil {
		return nil, nil, lErr
	}
	if lInfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: symlink %q rejected", ErrWorkspaceSecurity, fileName)
	}
	if !lInfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: non-regular file %q rejected", ErrWorkspaceSecurity, fileName)
	}

	f, err := dirRoot.OpenFile(fileName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("%w: symlink refused at %q", ErrWorkspaceSecurity, fileName)
		}
		return nil, nil, fmt.Errorf("%w: open %q: %v", ErrWorkspaceSecurity, fileName, err)
	}
	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: opened fd %q is not a regular file", ErrWorkspaceSecurity, fileName)
	}
	if st.Mode().Perm()&0o002 != 0 {
		return nil, nil, fmt.Errorf("%w: world-writable file %q prohibited", ErrWorkspaceSecurity, fileName)
	}
	if sysSt, ok := st.Sys().(*syscall.Stat_t); ok && sysSt.Nlink != 1 {
		return nil, nil, fmt.Errorf("%w: hardlink %q (nlink=%d) rejected", ErrWorkspaceSecurity, fileName, sysSt.Nlink)
	}
	if maxBytes > 0 && st.Size() > maxBytes {
		return nil, nil, fmt.Errorf("%w: %q size (%d) exceeds limit (%d)", ErrIPCQuotaExceeded, fileName, st.Size(), maxBytes)
	}

	limited := io.LimitReader(f, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, nil, err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, nil, fmt.Errorf("%w: %q exceeds limit (%d)", ErrIPCQuotaExceeded, fileName, maxBytes)
	}
	return data, st, nil
}

func listRegularEntriesRootSafe(baseDir, relSubdir string, checkWorldWritable bool) ([]string, error) {
	dirRoot, err := openSubdirRootSafe(baseDir, relSubdir, checkWorldWritable)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dirRoot.Close() }()

	d, err := dirRoot.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open dir %q: %v", ErrWorkspaceSecurity, relSubdir, err)
	}
	entries, readErr := d.ReadDir(-1)
	_ = d.Close()
	if readErr != nil {
		return nil, readErr
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return nil, fmt.Errorf("%w: illegal directory entry %q", ErrWorkspaceSecurity, name)
		}
		info, lErr := dirRoot.Lstat(name)
		if lErr != nil {
			if os.IsNotExist(lErr) && strings.HasPrefix(name, ".tmp") {
				// Ignore transient .tmp* file that completed atomic rename during directory scan.
				continue
			}
			return nil, lErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: symlink or non-regular entry %q rejected", ErrWorkspaceSecurity, name)
		}
		if sysSt, ok := info.Sys().(*syscall.Stat_t); ok && sysSt.Nlink != 1 {
			return nil, fmt.Errorf("%w: hardlink %q (nlink=%d) rejected", ErrWorkspaceSecurity, name, sysSt.Nlink)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func writeControlCommandAtomic(workDir, cmdFileName string, data []byte) error {
	ctrlPath := filepath.Join(workDir, ipcControlSubdir)
	if err := os.Chmod(ctrlPath, 0o755); err != nil { // #nosec G302 -- transient host write window immediately re-sealed to 0555
		return fmt.Errorf("unseal control dir for atomic write: %w", err)
	}
	defer func() {
		_ = os.Chmod(ctrlPath, IPCControlDirMode)
	}()

	root, err := openSubdirRootSafe(workDir, ipcControlSubdir, true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	return writeAtomicInRoot(root, cmdFileName, data, IPCControlFileMode, true)
}

func saveTurnLedger(workDir string, ledger TurnLedger) error {
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal turn ledger: %w", err)
	}
	root, err := openSubdirRootSafe(workDir, ipcStateSubdir, true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	return writeAtomicInRoot(root, ipcLedgerFile, raw, IPCLedgerFileMode, false)
}

func loadTurnLedger(workDir string) (TurnLedger, bool, error) {
	raw, _, err := openSubdirFileHardened(workDir, ipcStateSubdir, ipcLedgerFile, MaxIPCTotalBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return TurnLedger{}, false, nil
		}
		return TurnLedger{}, false, err
	}
	var ledger TurnLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return TurnLedger{}, false, fmt.Errorf("%w: corrupt turn_ledger.json: %v", ErrIPCInvalidPayload, err)
	}
	return ledger, true, nil
}

func writeAtomicInRoot(root *os.Root, targetName string, data []byte, finalMode os.FileMode, forbidOverwrite bool) error {
	if strings.ContainsAny(targetName, "/\\\x00") || targetName == "" || targetName == "." || targetName == ".." {
		return fmt.Errorf("%w: illegal atomic target %q", ErrWorkspaceSecurity, targetName)
	}
	if existing, lErr := root.Lstat(targetName); lErr == nil {
		if forbidOverwrite {
			return fmt.Errorf("%w: refusing to overwrite immutable %q", ErrIPCReplayForbidden, targetName)
		}
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return fmt.Errorf("%w: refusing to overwrite symlink or non-regular %q", ErrWorkspaceSecurity, targetName)
		}
	} else if !os.IsNotExist(lErr) {
		return lErr
	}

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := fmt.Sprintf(".tmp-%s-%d-%s", targetName, os.Getpid(), hex.EncodeToString(rnd[:]))
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create temp file %q: %w", tmpName, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpName)
		}
	}()

	if n, wErr := f.Write(data); wErr != nil {
		_ = f.Close()
		return wErr
	} else if n != len(data) {
		_ = f.Close()
		return errors.New("short atomic IPC write")
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		return sErr
	}
	if chErr := f.Chmod(finalMode); chErr != nil {
		_ = f.Close()
		return chErr
	}
	if cErr := f.Close(); cErr != nil {
		return cErr
	}

	if rErr := root.Rename(tmpName, targetName); rErr != nil {
		return rErr
	}
	cleanupTmp = false

	// Fsync directory metadata so rename durability survives sudden power/process loss.
	if d, dErr := root.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW, 0); dErr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

var _ = path.Base
