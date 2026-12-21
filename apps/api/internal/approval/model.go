// Package approval implements SENTRIQ's governance approval domain model and
// deterministic state machine aligned with migration 00009 (approvals table),
// ADR-006 (24h TTL, single-use max_executions=1), and RFC 8785 plan_hash binding.
package approval

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// ApprovalTTL is the mandatory 24-hour validity window from decision time (ADR-006).
	ApprovalTTL = 24 * time.Hour

	// DefaultMaxExecutions enforces single-use approval quota in migration 00009.
	DefaultMaxExecutions = 1

	// StatusDraft represents a pre-submission draft approval row (schema-compatible).
	StatusDraft = "Draft"
	// StatusPendingApproval represents an active approval awaiting QA Engineer decision.
	StatusPendingApproval = "Pending Approval"
	// StatusApproved represents a granted, single-use, 24h-TTL approval.
	StatusApproved = "Approved"
	// StatusRejected represents a terminally rejected approval request.
	StatusRejected = "Rejected"
	// StatusInvalidated represents an approval invalidated due to material plan/target/scope edits.
	StatusInvalidated = "Invalidated"
	// StatusExpired represents an Approved approval whose 24-hour TTL has elapsed.
	StatusExpired = "Expired"

	// EffectiveStateConsumed is the derived runtime lifecycle state when an Approved
	// approval has consumed its single-use quota (status='Approved' AND executions_used=1).
	// Migration 00009 retains persisted status='Approved' so zero-contact attempt_number=2
	// retries can still satisfy trg_exec_jobs_approval_gate while preventing new attempt_number=1 jobs.
	EffectiveStateConsumed = "Consumed"

	// MinRejectNoteLength is the minimum trimmed rune length for Reject decision notes.
	MinRejectNoteLength = 3
	// MaxDecisionNoteLength is the maximum rune length for decision notes.
	MaxDecisionNoteLength = 1000
	// MaxReasonLength is the maximum rune length for invalidation reason strings.
	MaxReasonLength = 500
)

var (
	// ErrNilDB indicates a nil *sql.DB was supplied.
	ErrNilDB = errors.New("approval: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx was supplied.
	ErrNilTx = errors.New("approval: transaction handle must not be nil")
	// ErrNilAuditService indicates a nil audit logging service was supplied.
	ErrNilAuditService = errors.New("approval: audit service must not be nil")
	// ErrValidation indicates syntactic input validation failure (HTTP 400).
	ErrValidation = errors.New("approval: validation failed")
	// ErrNotFound indicates the requested approval or plan does not exist (HTTP 404).
	ErrNotFound = errors.New("approval: resource not found")
	// ErrForbidden indicates the authenticated caller does not own the project/approval (HTTP 403).
	ErrForbidden = errors.New("approval: caller does not own approval")
	// ErrInvalidTransition indicates a disallowed approval state machine transition (HTTP 409).
	ErrInvalidTransition = errors.New("approval: invalid state transition")
	// ErrAlreadyConsumed indicates the single-use execution quota (executions_used=1) is exhausted (HTTP 409).
	ErrAlreadyConsumed = errors.New("approval: single-use quota already consumed")
	// ErrAlreadyExpired indicates the 24-hour approval TTL has elapsed (HTTP 409).
	ErrAlreadyExpired = errors.New("approval: approval TTL has expired")
	// ErrPlanHashMismatch indicates expected_plan_hash or live plan_hash diverges from the locked approval hash (HTTP 409).
	ErrPlanHashMismatch = errors.New("approval: plan_hash mismatch; re-approval required")
	// ErrInvalidSnapshot indicates the canonical plan_snapshot does not hash to plan_hash or is not a JSON object.
	ErrInvalidSnapshot = errors.New("approval: immutable plan_snapshot failed RFC 8785 hash verification")
	// ErrMissingDecisionNote indicates rejection requires a non-empty rationale (3..1000 chars).
	ErrMissingDecisionNote = errors.New("approval: reject decision requires a decision_note (3..1000 chars)")
)

// Approval mirrors a row of the PostgreSQL approvals table from migration 00009.
type Approval struct {
	ID                 string          `json:"id"`
	ProjectID          string          `json:"project_id"`
	TestPlanID         string          `json:"test_plan_id"`
	PlanVersion        int             `json:"plan_version"`
	PlanHash           string          `json:"plan_hash"`
	PlanSnapshot       json.RawMessage `json:"plan_snapshot"`
	Status             string          `json:"status"`
	RequestedBy        string          `json:"requested_by"`
	DecidedBy          *string         `json:"decided_by"`
	DecisionNote       string          `json:"decision_note"`
	MaxExecutions      int             `json:"max_executions"`
	ExecutionsUsed     int             `json:"executions_used"`
	RequestedAt        time.Time       `json:"requested_at"`
	DecidedAt          *time.Time      `json:"decided_at"`
	ExpiresAt          *time.Time      `json:"expires_at"`
	InvalidatedAt      *time.Time      `json:"invalidated_at"`
	InvalidationReason *string         `json:"invalidation_reason,omitempty"`
}

// AuditEventSpec describes the immutable audit_logs event produced by a state transition.
type AuditEventSpec struct {
	EventType  string
	EntityType string
	EntityID   string
	ProjectID  string
	ActorID    *string
	Metadata   map[string]any
}

// TransitionResult bundles the updated Approval state and its mandatory audit event metadata.
type TransitionResult struct {
	Approval   Approval
	AuditEvent AuditEventSpec
}

var validPersistedStatuses = map[string]struct{}{
	StatusDraft:           {},
	StatusPendingApproval: {},
	StatusApproved:        {},
	StatusRejected:        {},
	StatusInvalidated:     {},
	StatusExpired:         {},
}

// IsValidPersistedStatus reports whether s is allowed by approvals.status CHECK constraint.
func IsValidPersistedStatus(s string) bool {
	_, ok := validPersistedStatuses[s]
	return ok
}

// IsConsumed reports whether the single-use execution quota has been consumed.
func (a Approval) IsConsumed() bool {
	return a.MaxExecutions > 0 && a.ExecutionsUsed >= a.MaxExecutions
}

// IsExpiredAt reports whether an Approved approval's TTL has elapsed at reference time now.
func (a Approval) IsExpiredAt(now time.Time) bool {
	if a.Status == StatusExpired {
		return true
	}
	if a.Status != StatusApproved || a.ExpiresAt == nil {
		return false
	}
	return !a.ExpiresAt.After(now.UTC())
}

// EffectiveState returns the runtime lifecycle view:
//   - "Consumed" when status == "Approved" and executions_used >= max_executions
//   - "Expired" when status == "Approved" and expires_at <= now (and not consumed)
//   - otherwise the persisted approvals.status
func (a Approval) EffectiveState(now time.Time) string {
	if a.Status == StatusApproved {
		if a.IsConsumed() {
			return EffectiveStateConsumed
		}
		if a.IsExpiredAt(now) {
			return StatusExpired
		}
	}
	return a.Status
}

// NormalizeDecisionNote trims and validates a decision note within [minLen, MaxDecisionNoteLength].
func NormalizeDecisionNote(raw string, minLen int) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrValidation
	}
	for _, r := range raw {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return "", ErrValidation
		}
	}
	trimmed := strings.TrimSpace(raw)
	length := utf8.RuneCountInString(trimmed)
	if length < minLen || length > MaxDecisionNoteLength {
		if minLen > 0 {
			return "", ErrMissingDecisionNote
		}
		return "", ErrValidation
	}
	return trimmed, nil
}

// NormalizeReason trims and validates an invalidation/system reason string.
func NormalizeReason(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrValidation
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", ErrValidation
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > MaxReasonLength {
		return "", ErrValidation
	}
	return trimmed, nil
}

func validatePlanBinding(projectID, testPlanID string, planVersion int, planHash string, snapshot []byte) (string, []byte, error) {
	if strings.TrimSpace(projectID) == "" || strings.TrimSpace(testPlanID) == "" {
		return "", nil, ErrValidation
	}
	if planVersion < 1 {
		return "", nil, fmt.Errorf("%w: plan_version must be >= 1", ErrValidation)
	}
	if !isCanonicalJSONObject(snapshot) {
		return "", nil, ErrInvalidSnapshot
	}
	return strings.TrimSpace(planHash), append([]byte(nil), snapshot...), nil
}

func isCanonicalJSONObject(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	var obj map[string]any
	return json.Unmarshal(raw, &obj) == nil && obj != nil
}
