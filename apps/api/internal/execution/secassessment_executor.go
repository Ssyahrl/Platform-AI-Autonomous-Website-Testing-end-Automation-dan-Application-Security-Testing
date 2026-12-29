package execution

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
)

var (
	// ErrImageDigestMismatch indicates a worker image digest does not match deploy/images.lock.
	ErrImageDigestMismatch = errors.New("execution: worker image digest mismatch against deploy/images.lock")
	// ErrToolNotMapped indicates a requested secassessment tool has no registered worker.
	ErrToolNotMapped = errors.New("execution: no worker registered for assessment tool")
)

// MapAssessmentToolToWorker maps a vetted E7-T01 tool ID to its concrete SENTRIQ worker and module.
func MapAssessmentToolToWorker(toolID string) (workerType, module, scanMode string, err error) {
	switch strings.ToLower(strings.TrimSpace(toolID)) {
	case "zap":
		return WorkerZAP, ModuleSecurity, "passive", nil
	case "nuclei":
		return WorkerNuclei, ModuleSecurity, "passive", nil
	case "gitleaks", "semgrep":
		return WorkerSourceAudit, ModuleSourceAudit, "static_ai", nil
	default:
		return "", "", "", fmt.Errorf("%w: %q", ErrToolNotMapped, toolID)
	}
}

// LoadLockedImageDigests reads pinned sha256 digests from deploy/images.lock keyed by section name
// (e.g., "security_zap", "security_nuclei", "source_audit", "egress_proxy", "automation_playwright").
func LoadLockedImageDigests(lockPath string) (map[string]string, error) {
	f, err := os.Open(lockPath)
	if err != nil {
		return nil, fmt.Errorf("open images.lock: %w", err)
	}
	defer func() { _ = f.Close() }()

	out := make(map[string]string)
	curSection := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[images.") && strings.HasSuffix(line, "]") {
			curSection = strings.TrimSuffix(strings.TrimPrefix(line, "[images."), "]")
			continue
		}
		if curSection != "" && strings.HasPrefix(line, "digest") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				val := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
				if strings.HasPrefix(val, "sha256:") && len(val) == 71 {
					out[curSection] = val
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan images.lock: %w", err)
	}
	return out, nil
}

// WorkerZAPActiveImageKey is the WorkerImages map key for the isolated-lab ZAP SAFE_ACTIVE image.
const WorkerZAPActiveImageKey = "zap_active"

// ResolveWorkerImageKey selects the exact pinned WorkerImages key for spec, preventing passive jobs
// from running active worker images and preventing active jobs from running passive-only images.
func ResolveWorkerImageKey(spec JobSpec) string {
	wt := strings.TrimSpace(spec.WorkerType)
	if wt == WorkerZAP {
		scanMode := ""
		if spec.Parameters != nil {
			if raw, ok := spec.Parameters["scan_mode"].(string); ok {
				scanMode = strings.TrimSpace(raw)
			}
		}
		if strings.EqualFold(scanMode, "active") {
			return WorkerZAPActiveImageKey
		}
		return WorkerZAP
	}
	return wt
}

// VerifyImageMatchesLock fails closed unless imageRef contains the exact pinned digest in images.lock.
func VerifyImageMatchesLock(workerType, imageRef string, locked map[string]string) error {
	var lockKey string
	switch workerType {
	case WorkerZAP:
		lockKey = "security_zap"
	case WorkerZAPActiveImageKey:
		lockKey = "security_zap_active"
	case WorkerNuclei:
		lockKey = "security_nuclei"
	case WorkerSourceAudit:
		lockKey = "source_audit"
	case WorkerPlaywright:
		lockKey = "automation_playwright"
	default:
		return fmt.Errorf("%w: unknown worker_type %q", ErrImageDigestMismatch, workerType)
	}
	expected, ok := locked[lockKey]
	if !ok || expected == "" {
		return fmt.Errorf("%w: lock entry [images.%s] missing", ErrImageDigestMismatch, lockKey)
	}
	if !strings.Contains(strings.TrimSpace(imageRef), expected) {
		return fmt.Errorf("%w: worker %s image %q does not match locked digest %s", ErrImageDigestMismatch, workerType, imageRef, expected)
	}
	return nil
}

// VerifyCommandImageCompatibility fails closed if a resolved command references a worker entrypoint
// that belongs to a different worker image profile (e.g., passive vs safe-active ZAP).
func VerifyCommandImageCompatibility(imageKey string, cmd []string) error {
	joined := strings.Join(cmd, " ")
	usesZAPActive := strings.Contains(joined, "zap_safe_active_worker.py")
	usesZAPPassive := strings.Contains(joined, "zap_passive_worker.py")
	if usesZAPActive && imageKey != WorkerZAPActiveImageKey {
		return fmt.Errorf("%w: zap_safe_active_worker.py requires %s image, got %q", ErrScopeViolation, WorkerZAPActiveImageKey, imageKey)
	}
	if usesZAPPassive && imageKey != WorkerZAP {
		return fmt.Errorf("%w: zap_passive_worker.py requires %s image, got %q", ErrScopeViolation, WorkerZAP, imageKey)
	}
	return nil
}

// DispatchTargetContext binds one approved assessment procedure to its authorized SENTRIQ approval.
type DispatchTargetContext struct {
	ActorUserID string
	ApprovalID  string
	ProjectID   string
	PlanHash    string
}

// WorkerJobLauncher abstracts execution.Service + Manager polling so WorkerDispatchProcedureExecutor
// reuses SENTRIQ's single existing worker orchestration pipeline without duplicating it.
type WorkerJobLauncher interface {
	EnqueueApprovedJob(ctx context.Context, actorUserID, approvalID string) (Job, error)
	AwaitJobTerminal(ctx context.Context, jobID string) (Job, []string, error)
	CancelJob(ctx context.Context, actorUserID, jobID, reason string) error
	CleanupJob(ctx context.Context, jobID string) error
}

// NewAuthoritativeApprovalLookup builds an ApprovalLookup backed by PostgreSQL that calls
// secassessment.EnforceAndLoadApprovalPolicy and secassessment.ValidateTargetActionAudited
// before allowing any procedure dispatch.
func NewAuthoritativeApprovalLookup(
	db *sql.DB,
	audit secassessment.AuditEventSink,
	resolve func(procedureID string) (DispatchTargetContext, secassessment.PolicyRequest, string, string, error),
) func(procedureID string) (DispatchTargetContext, error) {
	return func(procedureID string) (DispatchTargetContext, error) {
		if db == nil {
			return DispatchTargetContext{}, fmt.Errorf("%w: nil policy database", secassessment.ErrApprovalInvalid)
		}
		dCtx, req, targetURL, method, err := resolve(procedureID)
		if err != nil {
			return DispatchTargetContext{}, err
		}
		var actorPtr *string
		if strings.TrimSpace(dCtx.ActorUserID) != "" {
			a := strings.TrimSpace(dCtx.ActorUserID)
			actorPtr = &a
		}
		dec, err := secassessment.EnforceAndLoadApprovalPolicy(context.Background(), db, audit, secassessment.ApprovalBindingInput{
			ProjectID:  dCtx.ProjectID,
			ApprovalID: dCtx.ApprovalID,
			Request:    req,
			ActorID:    actorPtr,
		})
		if err != nil {
			return DispatchTargetContext{}, err
		}
		if strings.TrimSpace(targetURL) != "" {
			if strings.TrimSpace(method) == "" {
				method = "GET"
			}
			if err := secassessment.ValidateTargetActionAudited(context.Background(), audit, actorPtr, dec, req, targetURL, method); err != nil {
				return DispatchTargetContext{}, err
			}
		}
		return dCtx, nil
	}
}

// WorkerDispatchProcedureExecutor implements secassessment.ProcedureExecutor by delegating
// strictly to SENTRIQ's existing approval-gated execution service and worker manager.
type WorkerDispatchProcedureExecutor struct {
	Launcher       WorkerJobLauncher
	LockedDigests  map[string]string
	WorkerImages   map[string]string
	ApprovalLookup func(procedureID string) (DispatchTargetContext, error)
	Audit          func(ctx context.Context, entry auditlog.EntryInput) error
	activeJobs     []string
}

// ExecuteProcedure dispatches a single approved passive assessment procedure through the existing
// worker manager. Passive scanners NEVER report Reproduced=true (cannot auto-CONFIRM findings).
func (e *WorkerDispatchProcedureExecutor) ExecuteProcedure(
	ctx context.Context,
	proc secassessment.VerificationProcedure,
	egress secassessment.EgressPolicyConfig,
) (secassessment.ProcedureOutcome, error) {
	if e.Launcher == nil {
		return secassessment.ProcedureOutcome{}, errors.New("secassessment executor: nil WorkerJobLauncher")
	}
	if strings.TrimSpace(proc.RawShellCommand) != "" {
		return secassessment.ProcedureOutcome{}, fmt.Errorf("%w: procedure %q", secassessment.ErrArbitraryCommand, proc.ID)
	}
	workerType, module, scanMode, err := MapAssessmentToolToWorker(proc.ToolID)
	if err != nil {
		return secassessment.ProcedureOutcome{ProcedureID: proc.ID, Blocked: true, BlockedReason: err.Error()}, fmt.Errorf("%w: %v", secassessment.ErrToolForbidden, err)
	}
	if workerType != WorkerSourceAudit && (!egress.ProxyOnly || egress.DirectAllowed) {
		return secassessment.ProcedureOutcome{}, fmt.Errorf("%w: network worker %s requires proxy-only egress", secassessment.ErrPolicyDenied, workerType)
	}

	// Verify immutable digest against deploy/images.lock before dispatch.
	imgRef := e.WorkerImages[workerType]
	if err := VerifyImageMatchesLock(workerType, imgRef, e.LockedDigests); err != nil {
		e.emitAudit(ctx, "", "secassessment.digest_rejected", proc.ID, map[string]any{
			"worker_type": workerType,
			"error":       err.Error(),
		})
		return secassessment.ProcedureOutcome{ProcedureID: proc.ID, Blocked: true, BlockedReason: err.Error()}, err
	}

	if e.ApprovalLookup == nil {
		return secassessment.ProcedureOutcome{}, fmt.Errorf("%w: approval lookup not configured", secassessment.ErrApprovalInvalid)
	}
	authCtx, err := e.ApprovalLookup(proc.ID)
	if err != nil || strings.TrimSpace(authCtx.ApprovalID) == "" || strings.TrimSpace(authCtx.ActorUserID) == "" {
		return secassessment.ProcedureOutcome{ProcedureID: proc.ID, Blocked: true, BlockedReason: "unapproved assessment procedure"}, fmt.Errorf("%w: missing approval for %q", secassessment.ErrApprovalInvalid, proc.ID)
	}

	e.emitAudit(ctx, authCtx.ProjectID, "secassessment.dispatch_requested", proc.ID, map[string]any{
		"worker_type": workerType,
		"module":      module,
		"scan_mode":   scanMode,
		"approval_id": authCtx.ApprovalID,
		"plan_hash":   authCtx.PlanHash,
	})

	job, err := e.Launcher.EnqueueApprovedJob(ctx, authCtx.ActorUserID, authCtx.ApprovalID)
	if err != nil {
		return secassessment.ProcedureOutcome{ProcedureID: proc.ID, Executed: false, Blocked: true, BlockedReason: err.Error()}, err
	}
	e.activeJobs = append(e.activeJobs, job.ID)

	doneJob, evidenceRefs, waitErr := e.Launcher.AwaitJobTerminal(ctx, job.ID)
	if waitErr != nil {
		_ = e.Launcher.CancelJob(context.Background(), authCtx.ActorUserID, job.ID, "context_cancelled_or_timeout")
		return secassessment.ProcedureOutcome{ProcedureID: proc.ID, Executed: false, Blocked: true, BlockedReason: waitErr.Error()}, waitErr
	}

	outcome := secassessment.ProcedureOutcome{
		ProcedureID:  proc.ID,
		Executed:     doneJob.Status == StatusCompleted,
		Blocked:      doneJob.Status == StatusCancelled || doneJob.Status == StatusTimedOut,
		Reproduced:   false, // Passive scanners never serve as exploit verifiers; findings stay POTENTIAL.
		EvidenceRefs: evidenceRefs,
	}
	if doneJob.Status != StatusCompleted {
		if doneJob.ErrorMessage != nil {
			outcome.BlockedReason = *doneJob.ErrorMessage
		} else {
			outcome.BlockedReason = "worker terminated with status " + doneJob.Status
		}
	} else {
		outcome.EvidenceSnippet = fmt.Sprintf("Passive %s worker completed (job=%s, evidence=%d)", workerType, doneJob.ID, len(evidenceRefs))
	}

	e.emitAudit(ctx, authCtx.ProjectID, "secassessment.dispatch_finished", proc.ID, map[string]any{
		"execution_job_id": job.ID,
		"worker_type":      workerType,
		"status":           doneJob.Status,
		"evidence_count":   len(evidenceRefs),
	})
	return outcome, nil
}

// Cleanup triggers idempotent cleanup on all jobs launched by this executor instance.
func (e *WorkerDispatchProcedureExecutor) Cleanup(ctx context.Context, _ string) error {
	for _, jobID := range e.activeJobs {
		_ = e.Launcher.CleanupJob(ctx, jobID)
	}
	return nil
}

func (e *WorkerDispatchProcedureExecutor) emitAudit(ctx context.Context, projectID, eventType, entityID string, meta map[string]any) {
	if e.Audit == nil {
		return
	}
	var projPtr *string
	if strings.TrimSpace(projectID) != "" {
		p := projectID
		projPtr = &p
	}
	_ = e.Audit(ctx, auditlog.EntryInput{
		EventType:  eventType,
		EntityType: "security_assessment_dispatch",
		EntityID:   entityID,
		ProjectID:  projPtr,
		Metadata:   meta,
	})
}

// ServiceJobLauncher adapts SENTRIQ's real *Service (EnqueueFromApproval + Cancel + polling)
// to WorkerJobLauncher so zero duplicate executor infrastructure is created.
type ServiceJobLauncher struct {
	Svc          *Service
	PollInterval time.Duration
	CleanupFn    func(ctx context.Context, jobID string) error
}

func (l *ServiceJobLauncher) EnqueueApprovedJob(ctx context.Context, actorUserID, approvalID string) (Job, error) {
	return l.Svc.EnqueueFromApproval(ctx, ActorContext{UserID: actorUserID}, approvalID, EnqueueInput{})
}

func (l *ServiceJobLauncher) AwaitJobTerminal(ctx context.Context, jobID string) (Job, []string, error) {
	interval := l.PollInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		job, err := l.Svc.GetByID(ctx, jobID)
		if err == nil {
			switch job.Status {
			case StatusCompleted, StatusFailed, StatusTimedOut, StatusCancelled:
				var evIDs []string
				if l.Svc.db != nil {
					rows, qErr := l.Svc.db.QueryContext(ctx, `
						SELECT e.id::text
						  FROM evidence e
						  JOIN execution_results er ON er.id = e.execution_result_id
						 WHERE er.execution_job_id = $1::uuid
						 ORDER BY e.created_at ASC`, jobID)
					if qErr == nil {
						for rows.Next() {
							var id string
							if sErr := rows.Scan(&id); sErr == nil && id != "" {
								evIDs = append(evIDs, id)
							}
						}
						_ = rows.Close()
					}
				}
				return job, evIDs, nil
			}
		}
		select {
		case <-ctx.Done():
			return Job{}, nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (l *ServiceJobLauncher) CancelJob(ctx context.Context, actorUserID, jobID, reason string) error {
	_, err := l.Svc.Cancel(ctx, ActorContext{UserID: actorUserID}, jobID, CancelInput{Reason: reason})
	return err
}

func (l *ServiceJobLauncher) CleanupJob(ctx context.Context, jobID string) error {
	if l.CleanupFn != nil {
		return l.CleanupFn(ctx, jobID)
	}
	return nil
}
