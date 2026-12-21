package execution

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

var allowedTransitions = map[string]map[string]struct{}{
	StatusQueued: {
		StatusValidating: {},
		StatusCancelled:  {},
		StatusFailed:     {},
	},
	StatusValidating: {
		StatusRunning:   {},
		StatusFailed:    {},
		StatusTimedOut:  {},
		StatusCancelled: {},
	},
	StatusRunning: {
		StatusCollecting: {},
		StatusFailed:     {},
		StatusTimedOut:   {},
		StatusCancelled:  {},
	},
	StatusCollecting: {
		StatusAnalyzing: {},
		StatusCompleted: {},
		StatusFailed:    {},
		StatusTimedOut:  {},
	},
	StatusAnalyzing: {
		StatusCompleted: {},
		StatusFailed:    {},
		StatusTimedOut:  {},
	},
	StatusCompleted: {},
	StatusFailed:    {},
	StatusTimedOut:  {},
	StatusCancelled: {},
}

// CanTransition reports whether transitioning an execution job from `from` to `to`
// is allowed by the SENTRIQ execution state machine.
func CanTransition(from, to string) bool {
	targets, ok := allowedTransitions[from]
	if !ok {
		return false
	}
	_, allowed := targets[to]
	return allowed
}

// IsTerminal reports whether status is an immutable terminal execution state.
func IsTerminal(status string) bool {
	switch status {
	case StatusCompleted, StatusFailed, StatusTimedOut, StatusCancelled:
		return true
	default:
		return false
	}
}

// IsActive reports whether status represents an in-flight claimed worker stage.
func IsActive(status string) bool {
	switch status {
	case StatusValidating, StatusRunning, StatusCollecting, StatusAnalyzing:
		return true
	default:
		return false
	}
}

// CanHeartbeat reports whether an assigned worker may emit heartbeats in status.
func CanHeartbeat(status string) bool {
	return IsActive(status)
}

// TransitionOptions carries optional metadata for explicit state transitions.
type TransitionOptions struct {
	ActorID               *string
	ContainerID           *string
	FailureClassification *string
	ErrorMessage          *string
	Reason                string
}

// Claim transitions a Queued job into Validating and binds it to workerID.
// LastHeartbeatAt intentionally remains nil until the assigned worker emits its first heartbeat.
func Claim(cur Job, workerID string, now time.Time) (TransitionResult, error) {
	normWorker, err := NormalizeWorkerID(workerID)
	if err != nil {
		return TransitionResult{}, err
	}
	if IsTerminal(cur.Status) {
		return TransitionResult{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, cur.Status)
	}
	if !CanTransition(cur.Status, StatusValidating) {
		return TransitionResult{}, fmt.Errorf("%w: cannot claim job from status %q", ErrInvalidTransition, cur.Status)
	}
	if _, err := ValidateFrozenTestCases(cur.FrozenTestCases); err != nil {
		return TransitionResult{}, err
	}

	ts := now.UTC()
	next := cur
	next.Status = StatusValidating
	next.WorkerID = &normWorker
	next.StartedAt = &ts
	next.LastHeartbeatAt = nil
	next.FailureClassification = nil
	next.ErrorMessage = nil

	return TransitionResult{
		Job: next,
		AuditEvent: AuditEventSpec{
			EventType:  "execution.claimed",
			EntityType: "execution_jobs",
			EntityID:   next.ID,
			ProjectID:  next.ProjectID,
			Metadata: map[string]any{
				"test_plan_id":       next.TestPlanID,
				"approval_id":        next.ApprovalID,
				"attempt_number":     next.AttemptNumber,
				"verified_plan_hash": next.VerifiedPlanHash,
				"worker_id":          normWorker,
				"previous_status":    cur.Status,
				"status":             next.Status,
			},
		},
	}, nil
}

// ApplyHeartbeat validates worker ownership, active status, and timestamp monotonicity
// and returns the updated Job without altering status or frozen payload.
func ApplyHeartbeat(cur Job, workerID string, at time.Time) (Job, error) {
	normWorker, err := NormalizeWorkerID(workerID)
	if err != nil {
		return Job{}, err
	}
	if IsTerminal(cur.Status) {
		return Job{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, cur.Status)
	}
	if !CanHeartbeat(cur.Status) {
		return Job{}, fmt.Errorf("%w: heartbeat disallowed in status %q", ErrInvalidTransition, cur.Status)
	}
	if cur.WorkerID == nil || *cur.WorkerID != normWorker {
		return Job{}, ErrWorkerMismatch
	}
	ts := at.UTC()
	if cur.LastHeartbeatAt != nil && ts.Before(cur.LastHeartbeatAt.UTC()) {
		return Job{}, ErrLateHeartbeat
	}

	next := cur
	next.LastHeartbeatAt = &ts
	return next, nil
}

// Transition validates and produces the next Job state plus its audit event.
func Transition(cur Job, nextStatus string, opts TransitionOptions, now time.Time) (TransitionResult, error) {
	if !IsValidStatus(nextStatus) {
		return TransitionResult{}, fmt.Errorf("%w: unknown status %q", ErrValidation, nextStatus)
	}
	if IsTerminal(cur.Status) {
		return TransitionResult{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, cur.Status)
	}
	if !CanTransition(cur.Status, nextStatus) {
		return TransitionResult{}, fmt.Errorf("%w: cannot transition %s -> %s", ErrInvalidTransition, cur.Status, nextStatus)
	}

	var normActor *string
	if opts.ActorID != nil {
		trimmedActor := strings.TrimSpace(*opts.ActorID)
		if trimmedActor != "" {
			aid, ok := project.NormalizeUUID(trimmedActor)
			if !ok {
				return TransitionResult{}, fmt.Errorf("%w: invalid actor_id", ErrValidation)
			}
			normActor = &aid
		}
	}

	ts := now.UTC()
	next := cur
	next.Status = nextStatus

	if opts.ContainerID != nil {
		cid := strings.TrimSpace(*opts.ContainerID)
		if cid == "" || len(cid) > 128 || strings.HasPrefix(cid, DispatchSentinelPrefix) {
			return TransitionResult{}, fmt.Errorf("%w: container_id must be a valid non-sentinel identifier (1..128 chars)", ErrValidation)
		}
		next.ContainerID = &cid
	}

	if opts.FailureClassification != nil {
		fc := strings.TrimSpace(*opts.FailureClassification)
		if !IsValidFailureClassification(fc) {
			return TransitionResult{}, fmt.Errorf("%w: invalid failure_classification %q", ErrValidation, fc)
		}
		if nextStatus != StatusFailed && nextStatus != StatusTimedOut && nextStatus != StatusCancelled {
			return TransitionResult{}, fmt.Errorf("%w: failure_classification only allowed on Failed/TimedOut/Cancelled", ErrValidation)
		}
		next.FailureClassification = &fc
	}

	if opts.ErrorMessage != nil {
		msg := normalizeMessage(*opts.ErrorMessage)
		if msg != "" {
			next.ErrorMessage = &msg
		}
	}

	switch nextStatus {
	case StatusRunning:
		if next.StartedAt == nil {
			next.StartedAt = &ts
		}
	case StatusCompleted:
		next.FinishedAt = &ts
		next.FailureClassification = nil
		next.ErrorMessage = nil
	case StatusFailed:
		next.FinishedAt = &ts
		if next.FailureClassification == nil {
			fc := FailureInfraStartup
			if cur.ContainerID != nil || (cur.Status != StatusQueued && (cur.Status != StatusValidating || cur.LastHeartbeatAt != nil || cur.TargetContacted)) {
				fc = FailureWorkerCrash
			}
			next.FailureClassification = &fc
		}
	case StatusTimedOut:
		next.FinishedAt = &ts
		if next.FailureClassification == nil {
			fc := FailureTimeout
			next.FailureClassification = &fc
		}
	case StatusCancelled:
		next.FinishedAt = &ts
		if next.FailureClassification == nil {
			fc := FailureCancelled
			next.FailureClassification = &fc
		}
	}

	eventType := transitionAuditEvent(nextStatus)
	meta := map[string]any{
		"test_plan_id":       next.TestPlanID,
		"approval_id":        next.ApprovalID,
		"attempt_number":     next.AttemptNumber,
		"verified_plan_hash": next.VerifiedPlanHash,
		"previous_status":    cur.Status,
		"status":             next.Status,
		"target_contacted":   next.TargetContacted,
	}
	if next.WorkerID != nil {
		meta["worker_id"] = *next.WorkerID
	}
	if next.FailureClassification != nil {
		meta["failure_classification"] = *next.FailureClassification
	}
	if strings.TrimSpace(opts.Reason) != "" {
		meta["reason"] = normalizeMessage(opts.Reason)
	}

	return TransitionResult{
		Job: next,
		AuditEvent: AuditEventSpec{
			EventType:  eventType,
			EntityType: "execution_jobs",
			EntityID:   next.ID,
			ProjectID:  next.ProjectID,
			ActorID:    normActor,
			Metadata:   meta,
		},
	}, nil
}

// ReapStale evaluates whether an active job has exceeded either heartbeatTimeout
// (when last_heartbeat_at is present) or startupGrace (when last_heartbeat_at is nil).
// If stale, it transitions the job to Failed with a deterministic failure_classification
// while preserving target_contacted and frozen_test_cases untouched.
func ReapStale(
	cur Job,
	now time.Time,
	heartbeatTimeout time.Duration,
	startupGrace time.Duration,
) (TransitionResult, bool, error) {
	if !IsActive(cur.Status) {
		return TransitionResult{}, false, nil
	}
	if heartbeatTimeout <= 0 {
		heartbeatTimeout = DefaultHeartbeatTimeout
	}
	if startupGrace <= 0 {
		startupGrace = DefaultStartupGrace
	}

	refNow := now.UTC()
	var stale bool
	var fc string
	var msg string
	outcomeUnknown := IsDispatchSentinel(cur.ContainerID)

	if cur.LastHeartbeatAt != nil {
		cutoff := refNow.Add(-heartbeatTimeout)
		if !cur.LastHeartbeatAt.UTC().After(cutoff) {
			stale = true
			fc = FailureWorkerCrash
			msg = fmt.Sprintf("worker heartbeat timed out (last_heartbeat_at=%s)", cur.LastHeartbeatAt.UTC().Format(time.RFC3339))
		}
	} else {
		baseTime := cur.QueuedAt
		if cur.StartedAt != nil {
			baseTime = *cur.StartedAt
		}
		graceCutoff := refNow.Add(-startupGrace)
		if !baseTime.UTC().After(graceCutoff) {
			stale = true
			if outcomeUnknown {
				fc = FailureWorkerCrash
				msg = fmt.Sprintf("stale validating job has durable dispatch reservation; dispatch outcome unknown (started_at=%s)", baseTime.UTC().Format(time.RFC3339))
			} else if cur.ContainerID != nil {
				fc = FailureWorkerCrash
				msg = fmt.Sprintf("worker missing heartbeat past grace period for assigned container (started_at=%s)", baseTime.UTC().Format(time.RFC3339))
			} else if cur.Status == StatusValidating && !cur.TargetContacted {
				fc = FailureInfraStartup
				msg = fmt.Sprintf("worker startup grace exceeded without initial heartbeat (started_at=%s)", baseTime.UTC().Format(time.RFC3339))
			} else {
				fc = FailureWorkerCrash
				msg = fmt.Sprintf("worker missing heartbeat past grace period (base_time=%s)", baseTime.UTC().Format(time.RFC3339))
			}
		}
	}

	if !stale {
		return TransitionResult{}, false, nil
	}

	reason := "stale_job_reaped"
	if outcomeUnknown {
		reason = "dispatch_outcome_unknown"
	}
	res, err := Transition(cur, StatusFailed, TransitionOptions{
		FailureClassification: &fc,
		ErrorMessage:          &msg,
		Reason:                reason,
	}, refNow)
	if err != nil {
		return TransitionResult{}, false, err
	}
	if outcomeUnknown {
		res.AuditEvent.EventType = "execution.dispatch_outcome_unknown"
		res.AuditEvent.Metadata["dispatch_outcome_unknown"] = true
	} else {
		res.AuditEvent.EventType = "execution.stale_reaped"
	}
	return res, true, nil
}

func transitionAuditEvent(status string) string {
	switch status {
	case StatusValidating:
		return "execution.validating"
	case StatusRunning:
		return "execution.running"
	case StatusCollecting:
		return "execution.collecting"
	case StatusAnalyzing:
		return "execution.analyzing"
	case StatusCompleted:
		return "execution.completed"
	case StatusFailed:
		return "execution.failed"
	case StatusTimedOut:
		return "execution.timed_out"
	case StatusCancelled:
		return "execution.cancelled"
	default:
		return "execution.updated"
	}
}

func normalizeMessage(raw string) string {
	if !utf8.ValidString(raw) {
		raw = strings.ToValidUTF8(raw, "")
	}
	trimmed := strings.TrimSpace(raw)
	if utf8.RuneCountInString(trimmed) > MaxReasonLength {
		runes := []rune(trimmed)
		trimmed = string(runes[:MaxReasonLength])
	}
	return trimmed
}
