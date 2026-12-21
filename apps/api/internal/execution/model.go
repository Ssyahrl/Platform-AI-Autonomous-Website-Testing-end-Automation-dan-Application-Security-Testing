// Package execution implements SENTRIQ's execution job domain state machine,
// PostgreSQL job queue (FOR UPDATE SKIP LOCKED), worker heartbeat management,
// approval TTL sweeping, stale job reaping, and frozen test case payload integrity.
package execution

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// Execution job persisted statuses aligned with migration 00009 CHECK constraint.
const (
	// StatusQueued indicates an enqueued job awaiting claim by an execution worker.
	StatusQueued = "Queued"
	// StatusValidating indicates pre-dispatch snapshot verification and container prep.
	StatusValidating = "Validating"
	// StatusRunning indicates an active isolated worker container is executing.
	StatusRunning = "Running"
	// StatusCollecting indicates post-exit evidence collection and SHA-256 verification.
	StatusCollecting = "Collecting"
	// StatusAnalyzing indicates post-execution deterministic/AI result analysis.
	StatusAnalyzing = "Analyzing"
	// StatusCompleted indicates the execution job completed normally.
	StatusCompleted = "Completed"
	// StatusFailed indicates an infrastructure, dispatch, or worker runtime failure.
	StatusFailed = "Failed"
	// StatusTimedOut indicates the job exceeded timeout_seconds and was force-killed.
	StatusTimedOut = "TimedOut"
	// StatusCancelled indicates the job was cancelled by a user or shutdown signal.
	StatusCancelled = "Cancelled"
)

// Execution modules aligned with migration 00009 CHECK constraint.
const (
	// ModuleExploration designates Playwright target exploration jobs.
	ModuleExploration = "exploration"
	// ModuleAutomation designates deterministic Playwright test automation jobs.
	ModuleAutomation = "automation"
	// ModuleSecurity designates OWASP ZAP / Nuclei security scan jobs.
	ModuleSecurity = "security"
	// ModuleSourceAudit designates read-only Gitleaks / Semgrep repository audit jobs.
	ModuleSourceAudit = "source_audit"
)

// Worker types aligned with migration 00009 CHECK constraint.
const (
	// WorkerPlaywright runs exploration and automation modules.
	WorkerPlaywright = "playwright"
	// WorkerZAP runs OWASP ZAP DAST scans.
	WorkerZAP = "zap"
	// WorkerNuclei runs Nuclei template scans.
	WorkerNuclei = "nuclei"
	// WorkerSourceAudit runs read-only repository static/secret analysis.
	WorkerSourceAudit = "source_audit"

	// DispatchSentinelPrefix marks an internal durable PostgreSQL pre-dispatch reservation in
	// execution_jobs.container_id before an actual container ID is committed.
	DispatchSentinelPrefix = "dispatching:"
)

// Failure classifications aligned with migration 00011 CHECK constraint.
const (
	// FailureInfraStartup indicates container/dispatch startup failure before work began.
	FailureInfraStartup = "infra_startup_failure"
	// FailureScopeViolation indicates execution aborted due to target/scope boundary violation.
	FailureScopeViolation = "scope_violation"
	// FailureTimeout indicates timeout_seconds elapsed while running.
	FailureTimeout = "timeout"
	// FailureAssertion indicates functional test assertions failed.
	FailureAssertion = "assertion_failure"
	// FailureTargetUnreach indicates target endpoint was unreachable.
	FailureTargetUnreach = "target_unreachable"
	// FailureCancelled indicates explicit job cancellation.
	FailureCancelled = "cancelled"
	// FailureWorkerCrash indicates worker crash or stale heartbeat loss.
	FailureWorkerCrash = "worker_crash"
)

// Operational defaults for timeouts, leases, and bounded polling.
const (
	// DefaultTimeoutSeconds is the default container timeout when omitted.
	DefaultTimeoutSeconds = 600
	// MinTimeoutSeconds is the minimum allowed execution timeout in schema 00009.
	MinTimeoutSeconds = 30
	// MaxTimeoutSeconds is the maximum allowed execution timeout in schema 00009.
	MaxTimeoutSeconds = 3600
	// MaxWorkerIDLength is the maximum length of worker_id in schema 00011.
	MaxWorkerIDLength = 128
	// MaxReasonLength limits error messages and audit reason strings.
	MaxReasonLength = 1000
	// MinPollInterval enforces a safe lower bound on DB polling intervals.
	MinPollInterval = 500 * time.Millisecond
	// DefaultHeartbeatTimeout is the default inactivity window after last_heartbeat_at.
	DefaultHeartbeatTimeout = 45 * time.Second
	// DefaultStartupGrace is the default grace period before a claimed job sends its first heartbeat.
	DefaultStartupGrace = 60 * time.Second
	// DefaultTxTimeout bounds database transaction duration for queue/heartbeat/reaper ops.
	DefaultTxTimeout = 10 * time.Second
)

var (
	// ErrNilDB indicates a nil *sql.DB handle was provided.
	ErrNilDB = errors.New("execution: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx handle was provided.
	ErrNilTx = errors.New("execution: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logger was provided.
	ErrNilAuditService = errors.New("execution: audit service must not be nil")
	// ErrNilApprovalExpirer indicates no approval TTL expirer was wired when SweepExpiredApprovals is invoked.
	ErrNilApprovalExpirer = errors.New("execution: approval expirer must not be nil")
	// ErrForbidden indicates caller does not own the project or execution resource (HTTP 403).
	ErrForbidden = errors.New("execution: caller does not own execution resource")
	// ErrRetryBlocked indicates zero-contact retry is disallowed by governance, sentinel, or parent state (HTTP 409).
	ErrRetryBlocked = errors.New("execution: zero-contact retry is not eligible")
	// ErrSchedulerAlreadyRunning indicates Start was invoked more than once on the same LifecycleScheduler.
	ErrSchedulerAlreadyRunning = errors.New("execution: lifecycle scheduler is already running")
	// ErrValidation indicates malformed or out-of-range input parameters.
	ErrValidation = errors.New("execution: validation failed")
	// ErrNotFound indicates the requested execution job does not exist.
	ErrNotFound = errors.New("execution: execution job not found")
	// ErrInvalidTransition indicates a disallowed execution job state transition.
	ErrInvalidTransition = errors.New("execution: invalid state transition")
	// ErrJobTerminal indicates the job has already reached a terminal state.
	ErrJobTerminal = errors.New("execution: execution job is already terminal")
	// ErrWorkerMismatch indicates the caller worker_id does not own the active job assignment.
	ErrWorkerMismatch = errors.New("execution: worker_id does not match assigned worker")
	// ErrLateHeartbeat indicates a heartbeat timestamp older than the currently persisted heartbeat.
	ErrLateHeartbeat = errors.New("execution: stale or out-of-order heartbeat timestamp")
	// ErrNoQueuedJobs indicates no eligible Queued job was available to claim.
	ErrNoQueuedJobs = errors.New("execution: no queued job available")
	// ErrFrozenPayloadInvalid indicates frozen_test_cases failed structural JSON validation.
	ErrFrozenPayloadInvalid = errors.New("execution: frozen_test_cases must be a valid array of test case snapshots")
	// ErrFrozenPayloadSecretDetected indicates frozen_test_cases contains forbidden plaintext secret fields or tokens.
	ErrFrozenPayloadSecretDetected = errors.New("execution: plaintext secret or credential material detected in frozen_test_cases")
	// ErrTargetContactedMonotonic indicates an attempt to clear target_contacted from true back to false.
	ErrTargetContactedMonotonic = errors.New("execution: target_contacted cannot revert from true to false")
	// ErrDualGateRejected indicates pre-dispatch Dual Gate #2 verification failed closed.
	ErrDualGateRejected = errors.New("execution: pre-dispatch dual gate verification failed")
	// ErrApprovalExpired indicates the bound approval TTL has elapsed prior to dispatch.
	ErrApprovalExpired = errors.New("execution: bound approval has expired")
	// ErrScopeViolation indicates the execution plan violates target scope or authorization policy.
	ErrScopeViolation = errors.New("execution: plan violates target authorization or scope policy")
	// ErrInvalidSecretRef indicates a symbolic credential reference failed syntax or namespace validation.
	ErrInvalidSecretRef = errors.New("execution: invalid symbolic secret reference")
	// ErrSecretMaterialization indicates Vault decryption, AAD verification, or 0400 staging failed.
	ErrSecretMaterialization = errors.New("execution: secret materialization failed")
	// ErrDoubleDispatch indicates an execution job is already dispatched or currently dispatching.
	ErrDoubleDispatch = errors.New("execution: job is already dispatched or dispatch is in flight")
	// ErrDispatchFailed indicates the configured dispatcher returned an execution launch error.
	ErrDispatchFailed = errors.New("execution: worker dispatch failed")
	// ErrDispatchBeforeLaunch indicates dispatch failed provably before creating any worker container.
	ErrDispatchBeforeLaunch = errors.New("execution: worker dispatch failed prior to container launch")
	// ErrDispatchOutcomeUnknown indicates dispatch may have launched a container and must not auto-retry.
	ErrDispatchOutcomeUnknown = errors.New("execution: worker dispatch outcome is unknown; reconciliation required")
	// ErrSecretFilesystemNotTmpfs indicates the secret staging directory is not mounted on tmpfs.
	ErrSecretFilesystemNotTmpfs = errors.New("execution: secret staging directory must reside on tmpfs")
	// ErrInvalidResultPayload indicates worker-result.v1 payload failed schema or semantic validation.
	ErrInvalidResultPayload = errors.New("execution: invalid worker-result.v1 payload")
	// ErrConflictingResult indicates a terminal execution already recorded a different result.
	ErrConflictingResult = errors.New("execution: conflicting result submitted for terminal execution")
)

var validStatuses = map[string]struct{}{
	StatusQueued:     {},
	StatusValidating: {},
	StatusRunning:    {},
	StatusCollecting: {},
	StatusAnalyzing:  {},
	StatusCompleted:  {},
	StatusFailed:     {},
	StatusTimedOut:   {},
	StatusCancelled:  {},
}

var validFailureClassifications = map[string]struct{}{
	FailureInfraStartup:   {},
	FailureScopeViolation: {},
	FailureTimeout:        {},
	FailureAssertion:      {},
	FailureTargetUnreach:  {},
	FailureCancelled:      {},
	FailureWorkerCrash:    {},
}

var forbiddenSecretKeys = []string{
	"password",
	"passwd",
	"secret",
	"api_key",
	"apikey",
	"access_token",
	"refresh_token",
	"id_token",
	"bearer",
	"private_key",
	"client_secret",
	"credential",
	"credentials",
	"authorization",
	"cookie",
	"session_key",
}

var forbiddenSecretPrefixes = []string{
	"sk-",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"aiza",
	"glpat-",
	"xoxb-",
	"xoxp-",
	"bearer ",
	"-----begin ",
}

// Job mirrors a row in PostgreSQL execution_jobs (migrations 00009 + 00011).
type Job struct {
	ID                    string          `json:"id"`
	ParentExecutionID     *string         `json:"parent_execution_id"`
	AttemptNumber         int             `json:"attempt_number"`
	IdempotencyKey        *string         `json:"idempotency_key,omitempty"`
	ProjectID             string          `json:"project_id"`
	TestPlanID            string          `json:"test_plan_id"`
	ApprovalID            string          `json:"approval_id"`
	VerifiedPlanHash      string          `json:"verified_plan_hash"`
	TargetContacted       bool            `json:"target_contacted"`
	Module                string          `json:"module"`
	WorkerType            string          `json:"worker_type"`
	Status                string          `json:"status"`
	ContainerID           *string         `json:"container_id,omitempty"`
	WorkerID              *string         `json:"worker_id"`
	LastHeartbeatAt       *time.Time      `json:"last_heartbeat_at"`
	FailureClassification *string         `json:"failure_classification"`
	FrozenTestCases       json.RawMessage `json:"frozen_test_cases"`
	TimeoutSeconds        int             `json:"timeout_seconds"`
	ResourceLimits        json.RawMessage `json:"resource_limits"`
	ErrorMessage          *string         `json:"error_message"`
	TriggeredBy           string          `json:"triggered_by"`
	QueuedAt              time.Time       `json:"queued_at"`
	StartedAt             *time.Time      `json:"started_at"`
	FinishedAt            *time.Time      `json:"finished_at"`
}

// FrozenTestCase captures an immutable test case payload frozen on execution_jobs at enqueue time.
type FrozenTestCase = planhash.TestCaseSnapshot

// AuditEventSpec describes an immutable audit_logs entry emitted by an execution transition.
type AuditEventSpec struct {
	EventType  string
	EntityType string
	EntityID   string
	ProjectID  string
	ActorID    *string
	Metadata   map[string]any
}

// TransitionResult bundles an updated Job and its audit event.
type TransitionResult struct {
	Job        Job
	AuditEvent AuditEventSpec
}

// CreateJobInput specifies fields required to insert a Queued job under PostgreSQL approval gate triggers.
type CreateJobInput struct {
	ID                string
	ParentExecutionID *string
	AttemptNumber     int
	IdempotencyKey    *string
	ProjectID         string
	TestPlanID        string
	ApprovalID        string
	VerifiedPlanHash  string
	Module            string
	WorkerType        string
	FrozenTestCases   json.RawMessage
	TimeoutSeconds    int
	ResourceLimits    json.RawMessage
	TriggeredBy       string
}

// Pagination carries list page metadata matching OpenAPI PaginationMeta.
type Pagination struct {
	Page       int `json:"page"`
	Limit      int `json:"limit"`
	TotalItems int `json:"total_items"`
	TotalPages int `json:"total_pages"`
}

// ListFilter filters execution jobs owned by the authenticated caller.
type ListFilter struct {
	ProjectID *string
	Module    *string
	Status    *string
	Page      int
	Limit     int
}

// ListResult holds one page of execution jobs and pagination metadata.
type ListResult struct {
	Items      []Job
	Pagination Pagination
}

// ResultSummary mirrors execution_results summary metadata without internal raw paths.
type ResultSummary struct {
	ID                  string          `json:"id"`
	ExecutionJobID      string          `json:"execution_job_id"`
	Outcome             string          `json:"outcome"`
	SummaryMetrics      json.RawMessage `json:"summary_metrics"`
	AIAnalysisSessionID *string         `json:"ai_analysis_session_id"`
	AISummary           string          `json:"ai_summary"`
	DurationMs          int64           `json:"duration_ms"`
	CreatedAt           time.Time       `json:"created_at"`
}

// Detail combines an execution job and its optional execution result.
type Detail struct {
	Job    Job
	Result *ResultSummary
}

// ActorContext identifies the authenticated user and client IP performing a mutation.
type ActorContext struct {
	UserID  string
	ActorIP *string
}

// EnqueueInput specifies optional parameters when enqueueing from an Approved approval.
type EnqueueInput struct {
	IdempotencyKey *string
}

// RetryInput specifies the mandatory rationale for zero-contact attempt 2 retry.
type RetryInput struct {
	Reason string
}

// CancelInput specifies optional cancellation rationale.
type CancelInput struct {
	Reason string
}

// DefaultPage and DefaultLimit bound list pagination consistent with other SENTRIQ services.
const (
	// DefaultPage is page 1.
	DefaultPage = 1
	// DefaultLimit is 20 items per page.
	DefaultLimit = 20
	// MaxLimit caps list page size at 100.
	MaxLimit = 100
	// MinRetryReasonLength matches OpenAPI RetryExecutionRequest minLength.
	MinRetryReasonLength = 3
	// MaxRetryReasonLength matches OpenAPI RetryExecutionRequest maxLength.
	MaxRetryReasonLength = 500
)

// NormalizeListFilter validates pagination and optional project/module/status filters.
func NormalizeListFilter(in ListFilter) (ListFilter, error) {
	out := ListFilter{
		Page:  in.Page,
		Limit: in.Limit,
	}
	if out.Page == 0 {
		out.Page = DefaultPage
	}
	if out.Limit == 0 {
		out.Limit = DefaultLimit
	}
	if out.Page < 1 || out.Limit < 1 || out.Limit > MaxLimit {
		return ListFilter{}, ErrValidation
	}
	if in.ProjectID != nil {
		id, ok := project.NormalizeUUID(*in.ProjectID)
		if !ok {
			return ListFilter{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
		}
		out.ProjectID = &id
	}
	if in.Module != nil {
		m := strings.TrimSpace(*in.Module)
		if m != ModuleExploration && m != ModuleAutomation && m != ModuleSecurity && m != ModuleSourceAudit {
			return ListFilter{}, fmt.Errorf("%w: invalid module filter", ErrValidation)
		}
		out.Module = &m
	}
	if in.Status != nil {
		s := strings.TrimSpace(*in.Status)
		if !IsValidStatus(s) {
			return ListFilter{}, fmt.Errorf("%w: invalid status filter", ErrValidation)
		}
		out.Status = &s
	}
	return out, nil
}

// ReapReport summarizes jobs transitioned to Failed by StaleJobReaper.
type ReapReport struct {
	ReapedJobs []Job
}

// IsValidStatus reports whether s is allowed by migration 00009 execution_jobs.status constraint.
func IsValidStatus(s string) bool {
	_, ok := validStatuses[s]
	return ok
}

// IsValidFailureClassification reports whether fc is allowed by migration 00011 constraint.
func IsValidFailureClassification(fc string) bool {
	_, ok := validFailureClassifications[fc]
	return ok
}

// NewDispatchSentinel creates a globally unique durable pre-dispatch reservation marker
// stored in execution_jobs.container_id prior to invoking the worker dispatcher.
func NewDispatchSentinel() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate dispatch sentinel: %w", err)
	}
	return DispatchSentinelPrefix + hex.EncodeToString(raw[:]), nil
}

// IsDispatchSentinel reports whether containerID holds an internal durable pre-dispatch reservation sentinel.
func IsDispatchSentinel(containerID *string) bool {
	return containerID != nil && strings.HasPrefix(strings.TrimSpace(*containerID), DispatchSentinelPrefix)
}

// PublicContainerID masks internal durable reservation sentinels so API responses and audit logs
// never treat or expose a dispatching sentinel as an actual container ID.
func PublicContainerID(containerID *string) *string {
	if containerID == nil || IsDispatchSentinel(containerID) {
		return nil
	}
	trimmed := strings.TrimSpace(*containerID)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

// SanitizedForAPI returns a copy of Job with any internal dispatch sentinel masked out of ContainerID.
func (j Job) SanitizedForAPI() Job {
	copyJob := j
	copyJob.ContainerID = PublicContainerID(j.ContainerID)
	return copyJob
}

// IsZeroContactRetryEligible reports whether a Failed job is provably eligible for attempt_number=2
// retry: dispatch never happened (container_id IS NULL, failure_classification=infra_startup_failure)
// and target_contacted is strictly false.
func IsZeroContactRetryEligible(job Job) bool {
	return job.AttemptNumber == 1 &&
		job.Status == StatusFailed &&
		!job.TargetContacted &&
		job.ContainerID == nil &&
		job.FailureClassification != nil &&
		*job.FailureClassification == FailureInfraStartup
}

// NormalizeWorkerID validates and trims a worker runtime identifier (1..128 non-control chars).
func NormalizeWorkerID(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: invalid UTF-8 worker_id", ErrValidation)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > MaxWorkerIDLength {
		return "", fmt.Errorf("%w: worker_id must be 1..%d characters", ErrValidation, MaxWorkerIDLength)
	}
	for _, r := range trimmed {
		if r <= 0x1F || r == 0x7F {
			return "", fmt.Errorf("%w: worker_id must not contain control characters", ErrValidation)
		}
	}
	return trimmed, nil
}

// ValidateModuleWorkerPair verifies the schema constraint coupling module and worker_type.
func ValidateModuleWorkerPair(module, workerType string) bool {
	switch module {
	case ModuleExploration, ModuleAutomation:
		return workerType == WorkerPlaywright
	case ModuleSecurity:
		return workerType == WorkerZAP || workerType == WorkerNuclei
	case ModuleSourceAudit:
		return workerType == WorkerSourceAudit
	default:
		return false
	}
}

// ValidateFrozenTestCases verifies that raw is a well-formed JSON array of test case
// snapshots containing no plaintext credentials, tokens, or secrets.
// Note: verifying that frozen_test_cases hashes to plan_snapshot.plan.test_cases_digest
// at enqueue/dispatch is additionally enforced by the E4-T04-D snapshot verifier.
func ValidateFrozenTestCases(raw json.RawMessage) ([]FrozenTestCase, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return []FrozenTestCase{}, nil
	}

	var rawItems []json.RawMessage
	if err := json.Unmarshal(raw, &rawItems); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFrozenPayloadInvalid, err)
	}
	if rawItems == nil {
		return nil, fmt.Errorf("%w: null is not a valid array", ErrFrozenPayloadInvalid)
	}

	var decoded []any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFrozenPayloadInvalid, err)
	}
	if err := scanValueForSecrets(decoded); err != nil {
		return nil, err
	}

	out := make([]FrozenTestCase, 0, len(rawItems))
	for i, itemBytes := range rawItems {
		var objCheck map[string]any
		if err := json.Unmarshal(itemBytes, &objCheck); err != nil || objCheck == nil {
			return nil, fmt.Errorf("%w: element[%d] must be a JSON object", ErrFrozenPayloadInvalid, i)
		}
		var tc FrozenTestCase
		if err := json.Unmarshal(itemBytes, &tc); err != nil {
			return nil, fmt.Errorf("%w: element[%d]: %v", ErrFrozenPayloadInvalid, i, err)
		}
		normID, ok := project.NormalizeUUID(tc.ID)
		if !ok {
			return nil, fmt.Errorf("%w: element[%d].id must be a valid UUID", ErrFrozenPayloadInvalid, i)
		}
		normTargetID, ok := project.NormalizeUUID(tc.TargetID)
		if !ok {
			return nil, fmt.Errorf("%w: element[%d].target_id must be a valid UUID", ErrFrozenPayloadInvalid, i)
		}
		if strings.TrimSpace(tc.Title) == "" {
			return nil, fmt.Errorf("%w: element[%d].title must not be empty", ErrFrozenPayloadInvalid, i)
		}
		tc.ID = normID
		tc.TargetID = normTargetID
		out = append(out, tc)
	}
	return out, nil
}

func scanValueForSecrets(v any) error {
	switch typed := v.(type) {
	case map[string]any:
		for k, val := range typed {
			lowerKey := strings.ToLower(strings.TrimSpace(k))
			for _, forbidden := range forbiddenSecretKeys {
				// Allow safe symbolic reference keys ending in _ref while rejecting plaintext secret keys.
				if strings.HasSuffix(lowerKey, "_ref") {
					continue
				}
				if lowerKey == forbidden || strings.Contains(lowerKey, forbidden) {
					if strVal, ok := val.(string); ok && strings.TrimSpace(strVal) == "" {
						continue
					}
					return fmt.Errorf("%w: forbidden key %q", ErrFrozenPayloadSecretDetected, k)
				}
			}
			if err := scanValueForSecrets(val); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range typed {
			if err := scanValueForSecrets(elem); err != nil {
				return err
			}
		}
	case string:
		lowerVal := strings.ToLower(strings.TrimSpace(typed))
		for _, prefix := range forbiddenSecretPrefixes {
			if strings.HasPrefix(lowerVal, prefix) {
				return fmt.Errorf("%w: secret token prefix detected", ErrFrozenPayloadSecretDetected)
			}
		}
	}
	return nil
}
