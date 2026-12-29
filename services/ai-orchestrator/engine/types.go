// Package engine implements SENTRIQ's controlled Core AI Orchestrator lifecycle:
// OBSERVE -> THINK -> PLAN -> AUTHORIZE -> ACT -> VERIFY -> REPLAN -> COMPLETE.
//
// It strictly reuses existing orchestrator.Provider and router.Router abstractions and
// delegates all worker execution, envelope verification, and PostgreSQL turn persistence
// through injected interfaces so zero duplicate execution/approval layers are created.
package engine

import (
	"context"
	"errors"
	"time"

	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
	"github.com/sentriq/sentriq/services/ai-orchestrator/router"
)

// ToolCallSchemaVersion identifies the strict JSON decision contract emitted by the LLM.
const ToolCallSchemaVersion = "turn_tool_call.v1"

// LifecyclePhase enumerates the explicit phases of one controlled autonomous orchestration cycle.
type LifecyclePhase string

const (
	PhaseObserve   LifecyclePhase = "OBSERVE"
	PhaseThink     LifecyclePhase = "THINK"
	PhasePlan      LifecyclePhase = "PLAN"
	PhaseAuthorize LifecyclePhase = "AUTHORIZE"
	PhaseAct       LifecyclePhase = "ACT"
	PhaseVerify    LifecyclePhase = "VERIFY"
	PhaseReplan    LifecyclePhase = "REPLAN"
	PhaseComplete  LifecyclePhase = "COMPLETE"
	PhaseBlocked   LifecyclePhase = "BLOCKED"
	PhaseFailed    LifecyclePhase = "FAILED"
)

// TurnState mirrors execution.TurnState and migration 00015 CHECK constraint values.
type TurnState string

const (
	TurnStateObserved     TurnState = "OBSERVED"
	TurnStateCmdIssued    TurnState = "CMD_ISSUED"
	TurnStateApplied      TurnState = "APPLIED"
	TurnStateBlocked      TurnState = "BLOCKED"
	TurnStateEnvelopeStop TurnState = "ENVELOPE_STOP"
	TurnStateFailed       TurnState = "FAILED"
)

// VerificationStatus mirrors migration 00015 verification_status values.
type VerificationStatus string

const (
	VerifyVerified          VerificationStatus = "VERIFIED"
	VerifyRetryableMismatch VerificationStatus = "RETRYABLE_MISMATCH"
	VerifyEnvelopeRejected  VerificationStatus = "ENVELOPE_REJECTED"
	VerifyBarrierBlocked    VerificationStatus = "BARRIER_BLOCKED"
	VerifyFailed            VerificationStatus = "FAILED"
)

// EndpointRisk classifies URL/control side-effect risk identically across Go and TS.
type EndpointRisk string

const (
	RiskSafeReadOnly     EndpointRisk = "SAFE_READ_ONLY"
	RiskSideEffectingGET EndpointRisk = "SIDE_EFFECTING_GET"
	RiskDestructive      EndpointRisk = "DESTRUCTIVE"
	RiskUnknown          EndpointRisk = "UNKNOWN_RISK"
	RiskDeniedPolicy     EndpointRisk = "DENIED_POLICY"
)

// Engine sentinel errors (all fail-closed).
var (
	ErrToolNotAllowed        = errors.New("engine: tool action is not in closed allowlist")
	ErrInvalidModelDecision  = errors.New("engine: malformed or policy-violating model decision")
	ErrEnvelopeDenied        = errors.New("engine: action rejected by immutable autonomous envelope")
	ErrMutationForbidden     = errors.New("engine: mutating action forbidden under read_only policy")
	ErrPlaintextCredential   = errors.New("engine: plaintext credential forbidden in authenticate command")
	ErrInvalidAccount        = errors.New("engine: account_id missing or outside authorized_account_ids")
	ErrBudgetExhausted       = errors.New("engine: autonomous execution budget exhausted")
	ErrPersistenceFailed     = errors.New("engine: authoritative turn persistence failed")
	ErrApprovalInvalid       = errors.New("engine: approval or verified plan_hash invalid")
	ErrReplanRejected        = errors.New("engine: replan exceeds approved envelope or budget")
)

// EnvelopeSnapshot is the immutable approved execution boundary verified by plan_hash 1.3.
// The LLM can never modify any field of this struct.
type EnvelopeSnapshot struct {
	ProjectID            string
	ExecutionID          string
	AttemptNumber        int
	PlanHash             string
	Mode                 string
	MutationPolicy       string // "read_only" | "form_test_bounded"
	AllowedHosts         []string
	IncludePaths         []string
	ExcludePaths         []string
	AllowedMethods       []string
	AuthorizedAccountIDs []string
	MaxPages             int
	MaxReasoningSteps    int
	MaxReplans           int
	RepeatStateLimit     int
	MaxTokensBudget      int64
	Confidential         bool
	SessionID            string
}

// ElementContext carries verified server/DOM element risk metadata (never LLM-supplied).
type ElementContext struct {
	VerifiedRisk   string
	InputType      string
	AccessibleName string
	TextContent    string
	Href           string
	FormAction     string
	InsideForm     bool
}

// ObservationInput represents a validated worker observation arriving on seq.
type ObservationInput struct {
	Seq              uint64
	ObsSHA256        string
	ObservedURL      string
	PageTitle        string
	TurnStateHash    string
	ObservationType  string // ready | action_result | barrier | completed | error
	Summary          string
	LastActionStatus string
	PagesVisited     int
	ObservedAt       time.Time
	ElementMeta      map[string]ElementContext // keyed by verified target/element_uid
}

// ModelDecision is the strict JSON structure parsed from LLM output.
// Note: mutation_policy is intentionally ABSENT (rejected by DisallowUnknownFields),
// and IsMutating is NEVER trusted for policy authorization.
type ModelDecision struct {
	SchemaVersion string `json:"schema_version"`
	PlanStep      string `json:"plan_step"`
	Rationale     string `json:"rationale"`
	Action        string `json:"action"`
	Target        string `json:"target,omitempty"`
	TargetURL     string `json:"target_url,omitempty"`
	Method        string `json:"method,omitempty"`
	IsMutating    bool   `json:"is_mutating,omitempty"` // ignored — always re-derived server-side!
	ValueRef      string `json:"value_ref,omitempty"`
	Value         any    `json:"value,omitempty"`
	AccountID     string `json:"account_id,omitempty"`
	StopReason    string `json:"stop_reason,omitempty"`
}

// AuthorizedCommand is emitted only AFTER Tool Registry + Envelope + DB-first CMD_ISSUED succeed.
type AuthorizedCommand struct {
	Seq              uint64
	ExpectedObsSeq   uint64
	Action           string
	Target           string
	TargetURL        string
	Method           string
	DerivedMutating  bool
	EndpointRisk     EndpointRisk
	ValueRef         string
	Value            any
	AccountID        string
	StopReason       string
	MaxActionTimeSec int
	ToolRetryCount   int
	RetryOfSeq       uint64
	IssuedAt         time.Time
}

// TurnPersistRecord mirrors execution.TurnRecord / autonomous_turns (00015) without importing apps/api.
type TurnPersistRecord struct {
	Seq                uint64
	ProjectID          string
	SessionID          string
	AgentName          string
	State              TurnState
	TerminationReason  string
	ReplayBlocked      bool
	ObsSeq             uint64
	ObsSHA256          string
	ObservedURL        string
	TurnStateHash      string
	CmdSeq             uint64
	CmdAction          string
	CmdTarget          string
	CmdIsMutating      bool
	ReasoningStep      int
	ReplanCount        int
	RepeatStateCount   int
	LLMAttempts        int
	ToolRetryCount     int
	RetryOfSeq         uint64
	ThoughtSummary     string
	VerificationStatus VerificationStatus
	ProviderUsed       string
	ModelUsed          string
	TokensIn           int
	TokensOut          int
	ObservedAt         time.Time
	CmdIssuedAt        time.Time
	CompletedAt        time.Time
}

// AuditEvent is emitted on every important orchestrator decision and security rejection.
type AuditEvent struct {
	EventType   string
	ProjectID   string
	ExecutionID string
	Seq         uint64
	Phase       LifecyclePhase
	Metadata    map[string]any
}

// Completer abstracts *router.Router so existing BYOAI + Privacy Gate is reused directly.
type Completer interface {
	Complete(ctx context.Context, caller router.Caller, sel router.Selection, req orch.ChatRequest) (orch.ChatResponse, router.Usage, error)
}

// TurnStore abstracts AuthoritativeTurnStore (PGAutonomousTurnStore in apps/api).
type TurnStore interface {
	UpsertTurn(ctx context.Context, execID string, attempt int, rec TurnPersistRecord) error
}

// CommandIssuer stages an authorized command to the worker ONLY after TurnStore commits CMD_ISSUED.
type CommandIssuer interface {
	IssueCommand(ctx context.Context, cmd AuthorizedCommand) error
}

// ObservationSource waits for the next validated worker observation.
type ObservationSource interface {
	NextObservation(ctx context.Context, expectedSeq uint64) (ObservationInput, error)
}

// EnvelopeVerifier checks live approval status, expiry, and immutable plan_hash before/during execution.
type EnvelopeVerifier interface {
	VerifyActive(ctx context.Context, env EnvelopeSnapshot) error
}

// AuditSink persists sanitized orchestrator audit events.
type AuditSink interface {
	Emit(ctx context.Context, ev AuditEvent)
}

// RunConfig configures strict timeouts, caller identity, and safety budgets for one run.
type RunConfig struct {
	Caller         router.Caller
	ModelConfigID  string
	Envelope       EnvelopeSnapshot
	ModelTimeout   time.Duration
	ActionTimeout  time.Duration
	MaxLLMRetries  int // hard-capped at 2 (total llm_attempts <= 3)
	NowFn          func() time.Time
}

// RunResult summarizes the controlled termination of an autonomous orchestration run.
type RunResult struct {
	FinalPhase        LifecyclePhase
	TerminationReason string
	TurnsExecuted     int
	ReasoningSteps    int
	ReplansUsed       int
	TotalTokensIn     int
	TotalTokensOut    int
	LastObsSeq        uint64
	LastCmdSeq        uint64
	LastError         string
}
