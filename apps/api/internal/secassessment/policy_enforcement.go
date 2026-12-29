package secassessment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

func classifyPolicyReason(err error) string {
	switch {
	case err == nil:
		return "allowed"
	case errors.Is(err, ErrUnauthorizedTarget):
		return "unauthorized_target"
	case errors.Is(err, ErrDeepModeForbidden):
		return "deep_mode_forbidden"
	case errors.Is(err, ErrScopeViolation):
		return "scope_violation"
	case errors.Is(err, ErrApprovalInvalid):
		return "approval_invalid"
	case errors.Is(err, ErrDestructiveAction):
		return "destructive_action_denied"
	case errors.Is(err, ErrToolForbidden):
		return "tool_forbidden"
	case errors.Is(err, ErrArbitraryCommand):
		return "arbitrary_command_denied"
	case errors.Is(err, ErrLLMCannotConfirm):
		return "forbidden_authority_actor"
	default:
		return "policy_denied"
	}
}

func emitPolicyAudit(ctx context.Context, audit AuditEventSink, projectID, entityType, entityID, eventType string, actorUserID *string, meta map[string]any) {
	if audit == nil {
		return
	}
	var pid *string
	if strings.TrimSpace(projectID) != "" {
		p := strings.TrimSpace(projectID)
		pid = &p
	}
	eid := strings.TrimSpace(entityID)
	if eid == "" {
		eid = "policy-eval"
	}
	// Never allow arbitrary user input to forge audit event types or leak secrets.
	safeMeta := make(map[string]any, len(meta))
	for k, v := range meta {
		if s, ok := v.(string); ok {
			safeMeta[k] = evidence.RedactText(s)
		} else {
			safeMeta[k] = v
		}
	}
	_ = audit(ctx, auditlog.EntryInput{
		ActorID:    actorUserID,
		EventType:  eventType,
		EntityType: entityType,
		EntityID:   eid,
		ProjectID:  pid,
		Metadata:   safeMeta,
	})
}

// EvaluateAssessmentPolicyAudited evaluates req fail-closed and emits a redacted,
// tamper-safe audit event (secassessment.policy_allowed or secassessment.policy_denied).
func EvaluateAssessmentPolicyAudited(ctx context.Context, audit AuditEventSink, actorUserID *string, req PolicyRequest) (PolicyDecision, error) {
	dec, err := EvaluateAssessmentPolicy(req)
	eventType := "secassessment.policy_allowed"
	if err != nil {
		eventType = "secassessment.policy_denied"
	}
	emitPolicyAudit(ctx, audit, req.Snapshot.ProjectID, "approval", req.ApprovalID, eventType, actorUserID, map[string]any{
		"mode":        string(req.Mode),
		"environment": string(req.Environment),
		"target_id":   req.Snapshot.Target.ID,
		"plan_hash":   req.PlanHash,
		"reason_code": classifyPolicyReason(err),
		"detail": func() string {
			if err == nil {
				return "policy_approved"
			}
			return err.Error()
		}(),
	})
	return dec, err
}

// ValidateTargetActionAudited checks rawURL+method against decision and emits
// secassessment.policy_action_denied with redacted URL metadata upon violation.
func ValidateTargetActionAudited(ctx context.Context, audit AuditEventSink, actorUserID *string, decision PolicyDecision, req PolicyRequest, rawURL, method string) error {
	err := ValidateTargetAction(decision, req.Snapshot, rawURL, method)
	if err != nil {
		emitPolicyAudit(ctx, audit, req.Snapshot.ProjectID, "policy_action", decision.ApprovalID, "secassessment.policy_action_denied", actorUserID, map[string]any{
			"mode":        string(decision.Mode),
			"method":      strings.ToUpper(strings.TrimSpace(method)),
			"target_url":  evidence.RedactText(rawURL),
			"reason_code": classifyPolicyReason(err),
			"detail":      err.Error(),
		})
	}
	return err
}

// ApprovalBindingInput identifies a real PostgreSQL approval row to load and enforce.
type ApprovalBindingInput struct {
	ProjectID  string
	ApprovalID string
	Request    PolicyRequest
	ActorID    *string
}

// EnforceAndLoadApprovalPolicy loads the authoritative PostgreSQL approval, test_plan, and
// project_targets rows (strictly scoped by project_id), binds status/TTL/quota/hash/target/module,
// runs EvaluateAssessmentPolicyAudited, and emits a tamper-safe audit record.
func EnforceAndLoadApprovalPolicy(ctx context.Context, db *sql.DB, audit AuditEventSink, in ApprovalBindingInput) (PolicyDecision, error) {
	normProj, ok := project.NormalizeUUID(in.ProjectID)
	if !ok {
		return PolicyDecision{}, fmt.Errorf("%w: invalid project_id", ErrPolicyDenied)
	}
	normApp, ok := project.NormalizeUUID(in.ApprovalID)
	if !ok {
		return PolicyDecision{}, fmt.Errorf("%w: invalid approval_id", ErrApprovalInvalid)
	}

	var (
		status       string
		planHash     string
		expiresAt    sql.NullTime
		execUsed     int
		maxExec      int
		targetID     string
		module       string
		authStatus   string
		reqSnapshot  = in.Request
	)
	err := db.QueryRowContext(ctx, `
		SELECT a.status, a.plan_hash, a.expires_at, a.executions_used, a.max_executions,
		       tp.target_id::text, tp.module, pt.authorization_status
		  FROM approvals a
		  JOIN test_plans tp ON tp.id = a.test_plan_id AND tp.project_id = a.project_id
		  JOIN project_targets pt ON pt.id = tp.target_id AND pt.project_id = a.project_id
		 WHERE a.id = $1::uuid AND a.project_id = $2::uuid`, normApp, normProj).
		Scan(&status, &planHash, &expiresAt, &execUsed, &maxExec, &targetID, &module, &authStatus)
	if errors.Is(err, sql.ErrNoRows) {
		denErr := fmt.Errorf("%w: approval not found in project (cross-tenant or missing)", ErrApprovalInvalid)
		emitPolicyAudit(ctx, audit, normProj, "approval", normApp, "secassessment.policy_denied", in.ActorID, map[string]any{
			"reason_code": "approval_not_found_or_cross_tenant",
			"detail":      denErr.Error(),
		})
		return PolicyDecision{}, denErr
	}
	if err != nil {
		return PolicyDecision{}, err
	}

	reqSnapshot.ApprovalID = normApp
	reqSnapshot.ApprovalStatus = status
	reqSnapshot.ApprovedPlanHash = planHash
	reqSnapshot.ApprovedProjectID = normProj
	reqSnapshot.ApprovedTargetID = targetID
	reqSnapshot.ApprovedModule = module
	reqSnapshot.ExecutionsUsed = execUsed
	reqSnapshot.MaxExecutions = maxExec
	if expiresAt.Valid {
		reqSnapshot.ApprovalExpiresAt = expiresAt.Time
	} else {
		reqSnapshot.ApprovalExpiresAt = time.Time{}
	}
	reqSnapshot.Snapshot.ProjectID = normProj
	// Migration 00006/00017 allow: 'declared_authorized', 'verified', 'pending_verification', 'revoked'.
	// Only 'verified' or 'declared_authorized' (paired with an Approved DB approval row) map to verified.
	normDBAuth := strings.ToLower(strings.TrimSpace(authStatus))
	if normDBAuth != "declared_authorized" && normDBAuth != "verified" {
		reqSnapshot.Snapshot.Target.AuthorizationStatus = authStatus
	} else {
		reqSnapshot.Snapshot.Target.AuthorizationStatus = "verified"
	}
	if reqSnapshot.Snapshot.Target.ID == "" {
		reqSnapshot.Snapshot.Target.ID = targetID
	}

	return EvaluateAssessmentPolicyAudited(ctx, audit, in.ActorID, reqSnapshot)
}
