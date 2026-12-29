package execution

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
)

const (
	// MultiToolStatusPartialFailure indicates at least one approved tool completed
	// while at least one other tool failed, timed out, or was cancelled.
	MultiToolStatusPartialFailure = "PartialFailure"
)

// MultiToolTarget binds one approved security tool to its single-use approval and optional idempotency key.
type MultiToolTarget struct {
	Tool           string
	ApprovalID     string
	IdempotencyKey string
}

// ToolRunOutcome reports the traceable execution identity and outcome of one tool in a multi-tool run.
type ToolRunOutcome struct {
	Tool           string   `json:"tool"`
	WorkerType     string   `json:"worker_type"`
	ApprovalID     string   `json:"approval_id"`
	ExecutionJobID string   `json:"execution_job_id,omitempty"`
	Status         string   `json:"status"`
	ErrorMessage   string   `json:"error_message,omitempty"`
	EvidenceRefs   []string `json:"evidence_refs,omitempty"`
}

// MultiToolRunResult aggregates deterministic execution outcomes across all approved security tools.
// OverallStatus is StatusCompleted ONLY when every approved tool completed cleanly.
type MultiToolRunResult struct {
	OverallStatus string           `json:"overall_status"`
	Tools         []ToolRunOutcome `json:"tools"`
}

// MultiToolJobLauncher abstracts execution.Service + Manager lifecycle for multi-tool orchestration.
type MultiToolJobLauncher interface {
	EnqueueApprovedToolJob(ctx context.Context, actorUserID, approvalID, idempotencyKey string) (Job, error)
	AwaitJobTerminal(ctx context.Context, jobID string) (Job, []string, error)
	CancelJob(ctx context.Context, actorUserID, jobID, reason string) error
}

// ApprovalToolVerifier verifies that approvalID authorizes executing tool on module=security.
type ApprovalToolVerifier func(ctx context.Context, approvalID, tool string) (projectID string, err error)

// NewPolicyBoundToolVerifier builds an ApprovalToolVerifier backed by PostgreSQL that
// loads the authoritative approval/plan/target rows and enforces secassessment.EnforceAndLoadApprovalPolicy.
func NewPolicyBoundToolVerifier(db *sql.DB, audit secassessment.AuditEventSink, actorUserID string) ApprovalToolVerifier {
	return func(ctx context.Context, approvalID, tool string) (string, error) {
		if db == nil {
			return "", fmt.Errorf("%w: nil policy database", secassessment.ErrApprovalInvalid)
		}
		var (
			projectID string
			planHash  string
			snapBytes []byte
			toolsJSON []byte
			scanMode  string
		)
		err := db.QueryRowContext(ctx, `
			SELECT a.project_id::text, a.plan_hash, a.plan_snapshot, tp.tools, tp.scan_mode
			  FROM approvals a
			  JOIN test_plans tp ON tp.id = a.test_plan_id AND tp.project_id = a.project_id
			 WHERE a.id = $1::uuid`, strings.TrimSpace(approvalID)).
			Scan(&projectID, &planHash, &snapBytes, &toolsJSON, &scanMode)
		if err != nil {
			return "", fmt.Errorf("%w: load approval for tool %q: %v", ErrScopeViolation, tool, err)
		}
		var snap planhash.PlanSnapshot
		if err := json.Unmarshal(snapBytes, &snap); err != nil {
			return "", fmt.Errorf("%w: decode plan_snapshot: %v", ErrScopeViolation, err)
		}
		var planTools []string
		_ = json.Unmarshal(toolsJSON, &planTools)
		toolMatched := false
		for _, pt := range planTools {
			if strings.EqualFold(strings.TrimSpace(pt), strings.TrimSpace(tool)) {
				toolMatched = true
				break
			}
		}
		if !toolMatched {
			return "", fmt.Errorf("%w: tool %q not present in approved plan tools", ErrScopeViolation, tool)
		}
		mode := secassessment.ModeSafeValidation
		env := secassessment.EnvProduction
		if snap.Target.IsPrivateLab {
			env = secassessment.EnvIsolatedLab
		}
		if strings.EqualFold(strings.TrimSpace(scanMode), "active") {
			mode = secassessment.ModeDeepExploitation
		}
		var actorPtr *string
		if strings.TrimSpace(actorUserID) != "" {
			a := strings.TrimSpace(actorUserID)
			actorPtr = &a
		}
		req := secassessment.PolicyRequest{
			Mode:                       mode,
			Environment:                env,
			PlanHash:                   planHash,
			ApprovalID:                 approvalID,
			Snapshot:                   snap,
			EvidenceCollectionRequired: true,
		}
		dec, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, audit, secassessment.ApprovalBindingInput{
			ProjectID:  projectID,
			ApprovalID: approvalID,
			Request:    req,
			ActorID:    actorPtr,
		})
		if err != nil {
			return "", err
		}
		if err := secassessment.ValidateTargetActionAudited(ctx, audit, actorPtr, dec, req, snap.Target.CanonicalURL, "GET"); err != nil {
			return "", err
		}
		return projectID, nil
	}
}

// MultiToolSecurityOrchestrator executes multiple approved single-tool security jobs
// (e.g. ZAP and Nuclei) deterministically under immutable single-job-per-approval governance
// (migration 00009), enforcing pre-flight approval binding, image digest lock, cancellation
// propagation, idempotent retries, and accurate partial-failure aggregation.
type MultiToolSecurityOrchestrator struct {
	Launcher      MultiToolJobLauncher
	LockedDigests map[string]string
	WorkerImages  map[string]string
	VerifyTool    ApprovalToolVerifier
	Audit         func(ctx context.Context, entry auditlog.EntryInput) error

	mu         sync.Mutex
	activeJobs []string
}

func canonicalToolOrder(tool string) int {
	switch tool {
	case WorkerZAP:
		return 1
	case WorkerNuclei:
		return 2
	default:
		return 99
	}
}

// Run executes all approved targets in canonical deterministic order (zap -> nuclei).
// Pre-flight checks (tool validity, approval-to-tool binding, and deploy/images.lock digest
// match) MUST succeed for ALL targets before any worker job is enqueued.
func (o *MultiToolSecurityOrchestrator) Run(
	ctx context.Context,
	actorUserID string,
	targets []MultiToolTarget,
) (MultiToolRunResult, error) {
	if o.Launcher == nil {
		return MultiToolRunResult{}, errors.New("multitool orchestrator: nil MultiToolJobLauncher")
	}
	if strings.TrimSpace(actorUserID) == "" {
		return MultiToolRunResult{}, fmt.Errorf("%w: actorUserID is required", ErrValidation)
	}
	if len(targets) == 0 {
		return MultiToolRunResult{}, fmt.Errorf("%w: at least one approved tool target is required", ErrValidation)
	}

	// Normalize, deduplicate-check, and sort targets deterministically.
	normalized := make([]MultiToolTarget, 0, len(targets))
	seenTools := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		tool := strings.ToLower(strings.TrimSpace(t.Tool))
		if tool != WorkerZAP && tool != WorkerNuclei {
			return MultiToolRunResult{}, fmt.Errorf("%w: unsupported security tool %q", ErrValidation, t.Tool)
		}
		if _, dup := seenTools[tool]; dup {
			return MultiToolRunResult{}, fmt.Errorf("%w: duplicate tool %q in multi-tool run", ErrValidation, tool)
		}
		if strings.TrimSpace(t.ApprovalID) == "" {
			return MultiToolRunResult{}, fmt.Errorf("%w: approval_id required for tool %q", ErrValidation, tool)
		}
		seenTools[tool] = struct{}{}
		normalized = append(normalized, MultiToolTarget{
			Tool:           tool,
			ApprovalID:     strings.TrimSpace(t.ApprovalID),
			IdempotencyKey: strings.TrimSpace(t.IdempotencyKey),
		})
	}
	sort.Slice(normalized, func(i, j int) bool {
		return canonicalToolOrder(normalized[i].Tool) < canonicalToolOrder(normalized[j].Tool)
	})

	// Pre-flight 1: verify approval strictly authorizes each requested tool.
	var projectID string
	if o.VerifyTool == nil {
		return MultiToolRunResult{}, fmt.Errorf("%w: approval tool verifier not configured", ErrScopeViolation)
	}
	for _, t := range normalized {
		pID, err := o.VerifyTool(ctx, t.ApprovalID, t.Tool)
		if err != nil {
			return MultiToolRunResult{}, fmt.Errorf("%w: tool %q not authorized by approval %s: %v", ErrScopeViolation, t.Tool, t.ApprovalID, err)
		}
		if projectID == "" {
			projectID = pID
		} else if pID != "" && projectID != pID {
			return MultiToolRunResult{}, fmt.Errorf("%w: multi-tool approvals span different projects", ErrScopeViolation)
		}
	}

	// Pre-flight 2: verify EVERY tool's pinned image digest matches deploy/images.lock before starting ANY tool.
	for _, t := range normalized {
		imgRef := strings.TrimSpace(o.WorkerImages[t.Tool])
		if err := VerifyImageMatchesLock(t.Tool, imgRef, o.LockedDigests); err != nil {
			o.emitAudit(ctx, projectID, "security_orchestration.digest_rejected", t.ApprovalID, map[string]any{
				"tool":        t.Tool,
				"worker_type": t.Tool,
				"error":       err.Error(),
			})
			return MultiToolRunResult{}, err
		}
	}

	toolNames := make([]string, len(normalized))
	for i, t := range normalized {
		toolNames[i] = t.Tool
	}
	o.emitAudit(ctx, projectID, "security_orchestration.started", normalized[0].ApprovalID, map[string]any{
		"tools":      toolNames,
		"tool_count": len(normalized),
	})

	outcomes := make([]ToolRunOutcome, 0, len(normalized))
	cancelled := false

	for _, t := range normalized {
		if ctx.Err() != nil {
			cancelled = true
			outcomes = append(outcomes, ToolRunOutcome{
				Tool:         t.Tool,
				WorkerType:   t.Tool,
				ApprovalID:   t.ApprovalID,
				Status:       StatusCancelled,
				ErrorMessage: "orchestration cancelled before tool dispatch",
			})
			continue
		}

		job, err := o.Launcher.EnqueueApprovedToolJob(ctx, actorUserID, t.ApprovalID, t.IdempotencyKey)
		if err != nil {
			if ctx.Err() != nil {
				cancelled = true
				outcomes = append(outcomes, ToolRunOutcome{
					Tool:         t.Tool,
					WorkerType:   t.Tool,
					ApprovalID:   t.ApprovalID,
					Status:       StatusCancelled,
					ErrorMessage: "orchestration cancelled during enqueue",
				})
				continue
			}
			out := ToolRunOutcome{
				Tool:         t.Tool,
				WorkerType:   t.Tool,
				ApprovalID:   t.ApprovalID,
				Status:       StatusFailed,
				ErrorMessage: err.Error(),
			}
			outcomes = append(outcomes, out)
			o.emitAudit(ctx, projectID, "security_orchestration.tool_finished", t.ApprovalID, map[string]any{
				"tool":   t.Tool,
				"status": out.Status,
			})
			continue
		}

		o.mu.Lock()
		o.activeJobs = append(o.activeJobs, job.ID)
		o.mu.Unlock()

		doneJob, evRefs, waitErr := o.Launcher.AwaitJobTerminal(ctx, job.ID)
		if waitErr != nil {
			cancelled = true
			o.cancelAllActive(actorUserID, "multitool_orchestration_cancelled")
			out := ToolRunOutcome{
				Tool:           t.Tool,
				WorkerType:     t.Tool,
				ApprovalID:     t.ApprovalID,
				ExecutionJobID: job.ID,
				Status:         StatusCancelled,
				ErrorMessage:   waitErr.Error(),
			}
			outcomes = append(outcomes, out)
			o.emitAudit(ctx, projectID, "security_orchestration.tool_finished", job.ID, map[string]any{
				"tool":             t.Tool,
				"execution_job_id": job.ID,
				"status":           out.Status,
			})
			continue
		}

		errMsg := ""
		if doneJob.ErrorMessage != nil {
			errMsg = *doneJob.ErrorMessage
		}
		out := ToolRunOutcome{
			Tool:           t.Tool,
			WorkerType:     t.Tool,
			ApprovalID:     t.ApprovalID,
			ExecutionJobID: doneJob.ID,
			Status:         doneJob.Status,
			ErrorMessage:   errMsg,
			EvidenceRefs:   evRefs,
		}
		outcomes = append(outcomes, out)
		o.emitAudit(ctx, projectID, "security_orchestration.tool_finished", doneJob.ID, map[string]any{
			"tool":             t.Tool,
			"execution_job_id": doneJob.ID,
			"status":           doneJob.Status,
			"evidence_count":   len(evRefs),
		})
	}

	overall := aggregateMultiToolStatus(outcomes, cancelled)
	result := MultiToolRunResult{
		OverallStatus: overall,
		Tools:         outcomes,
	}
	o.emitAudit(ctx, projectID, "security_orchestration.finished", normalized[0].ApprovalID, map[string]any{
		"overall_status": overall,
		"tools":          toolNames,
		"tool_count":     len(outcomes),
	})
	return result, nil
}

func (o *MultiToolSecurityOrchestrator) cancelAllActive(actorUserID, reason string) {
	o.mu.Lock()
	jobs := append([]string(nil), o.activeJobs...)
	o.mu.Unlock()
	for _, jobID := range jobs {
		_ = o.Launcher.CancelJob(context.Background(), actorUserID, jobID, reason)
	}
}

func aggregateMultiToolStatus(outcomes []ToolRunOutcome, cancelled bool) string {
	completed := 0
	failedOrTimedOut := 0
	cancelledCnt := 0
	for _, out := range outcomes {
		switch out.Status {
		case StatusCompleted:
			completed++
		case StatusCancelled:
			cancelledCnt++
		default:
			failedOrTimedOut++
		}
	}
	switch {
	case len(outcomes) > 0 && completed == len(outcomes):
		return StatusCompleted
	case completed > 0:
		return MultiToolStatusPartialFailure
	case cancelled && cancelledCnt > 0 && failedOrTimedOut == 0:
		return StatusCancelled
	default:
		return StatusFailed
	}
}

func (o *MultiToolSecurityOrchestrator) emitAudit(ctx context.Context, projectID, eventType, entityID string, meta map[string]any) {
	if o.Audit == nil {
		return
	}
	var projPtr *string
	if strings.TrimSpace(projectID) != "" {
		p := projectID
		projPtr = &p
	}
	_ = o.Audit(ctx, auditlog.EntryInput{
		EventType:  eventType,
		EntityType: "security_orchestration",
		EntityID:   entityID,
		ProjectID:  projPtr,
		Metadata:   meta,
	})
}

// ServiceMultiToolLauncher adapts *Service directly to MultiToolJobLauncher.
type ServiceMultiToolLauncher struct {
	ServiceJobLauncher
}

func (l *ServiceMultiToolLauncher) EnqueueApprovedToolJob(ctx context.Context, actorUserID, approvalID, idempotencyKey string) (Job, error) {
	var in EnqueueInput
	if strings.TrimSpace(idempotencyKey) != "" {
		key := strings.TrimSpace(idempotencyKey)
		in.IdempotencyKey = &key
	}
	return l.Svc.EnqueueFromApproval(ctx, ActorContext{UserID: actorUserID}, approvalID, in)
}
