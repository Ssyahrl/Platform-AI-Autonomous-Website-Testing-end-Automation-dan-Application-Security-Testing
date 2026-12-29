package secassessment_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/secassessment"
	"github.com/sentriq/sentriq/services/ai-orchestrator/vulnintel"
)

func policyLabSnapshot(projID, tgtID string) planhash.PlanSnapshot {
	return planhash.PlanSnapshot{
		SchemaVersion: planhash.SchemaVersion,
		ProjectID:     projID,
		Target: planhash.TargetSnapshot{
			ID:                  tgtID,
			TargetType:          "web",
			CanonicalURL:        "http://dummy-shop.lab:3000/",
			IsPrivateLab:        true,
			PrivateLabEndpoints: []planhash.LabEndpointSnapshot{{Host: "dummy-shop.lab", IP: "172.29.0.69", Port: 3000}},
			AuthorizationStatus: "verified",
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:      []string{"dummy-shop.lab:3000"},
			IncludePaths:      []string{"/*"},
			ExcludePaths:      []string{"/admin/*"},
			AllowedMethods:    []string{"GET", "HEAD", "POST"},
			AllowActiveScan:   true,
			MaxRequestsPerSec: 10,
			MaxCrawlDepth:     2,
		},
	}
}

func TestPolicyEnforcement_AdversarialBindingsAndInternalBlocks(t *testing.T) {
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	projID := "11111111-1111-4111-8111-111111111111"
	tgtID := "22222222-2222-4222-8222-222222222222"
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)

	validReq := func() secassessment.PolicyRequest {
		return secassessment.PolicyRequest{
			Mode:                       secassessment.ModeDeepExploitation,
			Environment:                secassessment.EnvIsolatedLab,
			PlanHash:                   hashA,
			ApprovalID:                 "33333333-3333-4333-8333-333333333333",
			ApprovalExpiresAt:          now.Add(time.Hour),
			ApprovalStatus:             "Approved",
			ApprovedPlanHash:           hashA,
			ApprovedProjectID:          projID,
			ApprovedTargetID:           tgtID,
			ApprovedModule:             "security",
			ExecutionsUsed:             0,
			MaxExecutions:              1,
			Now:                        now,
			Snapshot:                   policyLabSnapshot(projID, tgtID),
			CleanupRequired:            true,
			EvidenceCollectionRequired: true,
		}
	}

	// 1. Positive baseline + proxy-only egress config.
	var events []auditlog.EntryInput
	auditSink := func(_ context.Context, e auditlog.EntryInput) error {
		events = append(events, e)
		return nil
	}
	actor := "44444444-4444-4444-8444-444444444444"
	dec, err := secassessment.EvaluateAssessmentPolicyAudited(context.Background(), auditSink, &actor, validReq())
	if err != nil {
		t.Fatalf("expected valid policy approved, got %v", err)
	}
	eg := secassessment.BuildEgressPolicyConfig(dec, true)
	if !eg.ProxyOnly || eg.DirectAllowed || !eg.AllowActiveScan {
		t.Fatalf("unexpected egress policy: %+v", eg)
	}
	if len(events) != 1 || events[0].EventType != "secassessment.policy_allowed" {
		t.Fatalf("expected policy_allowed audit event, got %+v", events)
	}

	// 2. Approval lifecycle, binding & prohibition rejections.
	badCases := []struct {
		name    string
		mutate  func(*secassessment.PolicyRequest)
		wantErr error
	}{
		{"draft_approval", func(r *secassessment.PolicyRequest) { r.ApprovalStatus = "Draft" }, secassessment.ErrApprovalInvalid},
		{"pending_approval", func(r *secassessment.PolicyRequest) { r.ApprovalStatus = "Pending Approval" }, secassessment.ErrApprovalInvalid},
		{"rejected_approval", func(r *secassessment.PolicyRequest) { r.ApprovalStatus = "Rejected" }, secassessment.ErrApprovalInvalid},
		{"invalidated_approval", func(r *secassessment.PolicyRequest) { r.ApprovalStatus = "Invalidated" }, secassessment.ErrApprovalInvalid},
		{"expired_approval", func(r *secassessment.PolicyRequest) { r.ApprovalStatus = "Expired" }, secassessment.ErrApprovalInvalid},
		{"expiry_boundary_eq", func(r *secassessment.PolicyRequest) { r.ApprovalExpiresAt = now }, secassessment.ErrApprovalInvalid},
		{"consumed_approval", func(r *secassessment.PolicyRequest) { r.ExecutionsUsed = 1; r.MaxExecutions = 1 }, secassessment.ErrApprovalInvalid},
		{"plan_hash_mismatch", func(r *secassessment.PolicyRequest) { r.ApprovedPlanHash = hashB }, secassessment.ErrApprovalInvalid},
		{"cross_tenant_approval", func(r *secassessment.PolicyRequest) { r.ApprovedProjectID = "99999999-9999-4999-8999-999999999999" }, secassessment.ErrPolicyDenied},
		{"cross_target_approval", func(r *secassessment.PolicyRequest) { r.ApprovedTargetID = "88888888-8888-4888-8888-888888888888" }, secassessment.ErrScopeViolation},
		{"wrong_module_automation", func(r *secassessment.PolicyRequest) { r.ApprovedModule = "automation" }, secassessment.ErrPolicyDenied},
		{"unauthorized_declared", func(r *secassessment.PolicyRequest) { r.Snapshot.Target.AuthorizationStatus = "declared_authorized" }, secassessment.ErrUnauthorizedTarget},
		{"internal_db_access_flag", func(r *secassessment.PolicyRequest) { r.AllowInternalDBAccess = true }, secassessment.ErrPolicyDenied},
		{"credential_theft_flag", func(r *secassessment.PolicyRequest) { r.AllowCredentialTheft = true }, secassessment.ErrPolicyDenied},
		{"dos_flag", func(r *secassessment.PolicyRequest) { r.AllowDenialOfService = true }, secassessment.ErrPolicyDenied},
		{"destructive_flag", func(r *secassessment.PolicyRequest) { r.AllowDataDestruction = true }, secassessment.ErrPolicyDenied},
		{"metadata_host_allowed", func(r *secassessment.PolicyRequest) { r.Snapshot.Scope.AllowedHosts = []string{"169.254.169.254"} }, secassessment.ErrScopeViolation},
		{"metadata_dns_allowed", func(r *secassessment.PolicyRequest) { r.Snapshot.Scope.AllowedHosts = []string{"metadata.google.internal"} }, secassessment.ErrScopeViolation},
		{"postgres_port_5432", func(r *secassessment.PolicyRequest) { r.Snapshot.Scope.AllowedHosts = []string{"db.lab:5432"} }, secassessment.ErrScopeViolation},
		{"dev_postgres_port_5433", func(r *secassessment.PolicyRequest) { r.Snapshot.Scope.AllowedHosts = []string{"db.lab:5433"} }, secassessment.ErrScopeViolation},
		{"redis_port_6379", func(r *secassessment.PolicyRequest) { r.Snapshot.Scope.AllowedHosts = []string{"cache.lab:6379"} }, secassessment.ErrScopeViolation},
		{"ollama_port_11434", func(r *secassessment.PolicyRequest) { r.Snapshot.Scope.AllowedHosts = []string{"ai.lab:11434"} }, secassessment.ErrScopeViolation},
		{"docker_port_2375", func(r *secassessment.PolicyRequest) { r.Snapshot.Scope.AllowedHosts = []string{"docker.lab:2375"} }, secassessment.ErrScopeViolation},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			r := validReq()
			tc.mutate(&r)
			_, err := secassessment.EvaluateAssessmentPolicyAudited(context.Background(), auditSink, &actor, r)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: want %v, got %v", tc.name, tc.wantErr, err)
			}
		})
	}

	// 3. Target action violations & secret redaction in audit event.
	vr := validReq()
	beforeLen := len(events)
	for _, bad := range []struct {
		url    string
		method string
	}{
		{"http://evil.example/api?token=sk-SECRET-POL-LEAK", "GET"},
		{"http://dummy-shop.lab:3000/admin/users", "GET"},
		{"file:///etc/passwd", "GET"},
		{"http://dummy-shop.lab:5433/db", "GET"},
		{"http://dummy-shop.lab:3000/items", "DELETE"},
	} {
		if err := secassessment.ValidateTargetActionAudited(context.Background(), auditSink, &actor, dec, vr, bad.url, bad.method); err == nil {
			t.Fatalf("expected action denied for %s %s", bad.method, bad.url)
		}
	}
	if len(events)-beforeLen != 5 {
		t.Fatalf("expected 5 policy_action_denied events, got %d", len(events)-beforeLen)
	}
	for _, ev := range events[beforeLen:] {
		if ev.EventType != "secassessment.policy_action_denied" {
			t.Fatalf("unexpected audit event type: %s", ev.EventType)
		}
		if s, ok := ev.Metadata["target_url"].(string); ok && strings.Contains(s, "sk-SECRET-POL-LEAK") {
			t.Fatalf("secret leaked in policy_action_denied audit URL: %s", s)
		}
	}

	// 4. Proof of Impact rejects escalating SAFE_VALIDATION policy into active lab mode.
	reg, _ := vulnintel.NewDefaultRegistry()
	safeSnap := policyLabSnapshot(projID, tgtID)
	safeSnap.Scope.AllowActiveScan = false
	safeSnap.Scope.AllowedMethods = []string{"GET"}
	safeReq := validReq()
	safeReq.Mode = secassessment.ModeSafeValidation
	safeReq.Snapshot = safeSnap
	safeReq.CleanupRequired = false
	safeDec, err := secassessment.EvaluateAssessmentPolicy(safeReq)
	if err != nil {
		t.Fatalf("SAFE_VALIDATION baseline failed: %v", err)
	}
	efXSS := enrichForClass(t, reg, projID, "CWE-79", "XSS", "Unescaped", "<script>x</script>", []string{"ev-1"})
	if _, err := secassessment.AssessProofOfImpact(reg, secassessment.ProofOfImpactRequest{
		ProjectID: projID, Finding: efXSS, RawFindingIntegrity: secassessment.DigestIntegrityMatch,
		ValidatorActor: "qa_lead", ValidationMode: secassessment.ValidationModeAuthorizedLab,
		PolicyDecision: &safeDec, AuthorizedScopeVerified: true, ApprovalVerified: true, NonDestructiveOnly: true,
	}); !errors.Is(err, secassessment.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied escalating SAFE_VALIDATION policy, got %v", err)
	}
}

func TestEnforceAndLoadApprovalPolicy_DisposablePG(t *testing.T) {
	_, db := openDisposablePG(t)
	ctx := context.Background()
	fx := seedFixtures(ctx, t, db, "pol4")

	// Confirm project_targets seed starts as 'declared_authorized' (per migration 00006 enum).
	var tgtID, appID, autoPlanID, autoAppID string
	if err := db.QueryRowContext(ctx, `SELECT id::text FROM project_targets WHERE project_id = $1::uuid LIMIT 1`, fx.projectA).Scan(&tgtID); err != nil {
		t.Fatalf("lookup target: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE project_targets SET authorization_status = 'declared_authorized' WHERE id = $1::uuid`, tgtID); err != nil {
		t.Fatalf("set target declared_authorized: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT id::text FROM approvals WHERE project_id = $1::uuid LIMIT 1`, fx.projectA).Scan(&appID); err != nil {
		t.Fatalf("lookup approval: %v", err)
	}

	var audited []auditlog.EntryInput
	sink := func(_ context.Context, e auditlog.EntryInput) error {
		audited = append(audited, e)
		return nil
	}
	now := time.Now().UTC()
	baseReq := secassessment.PolicyRequest{
		Mode:                       secassessment.ModeSafeValidation,
		Environment:                secassessment.EnvStaging,
		PlanHash:                   strings.Repeat("a", 64),
		Now:                        now,
		Snapshot:                   policyLabSnapshot(fx.projectA, tgtID),
		EvidenceCollectionRequired: true,
	}
	baseReq.Snapshot.Scope.AllowedMethods = []string{"GET", "HEAD"}

	// 1. Valid Approved security approval -> ALLOWED.
	if dec, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, sink, secassessment.ApprovalBindingInput{
		ProjectID: fx.projectA, ApprovalID: appID, Request: baseReq, ActorID: &fx.userA,
	}); err != nil || !dec.ProxyOnly || dec.ActiveScanPermitted {
		t.Fatalf("expected valid SAFE_VALIDATION allowed, got err=%v dec=%+v", err, dec)
	}

	// 2. Cross-tenant lookup (projectB requesting projectA's approval) -> DENIED.
	if _, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, sink, secassessment.ApprovalBindingInput{
		ProjectID: fx.projectB, ApprovalID: appID, Request: baseReq, ActorID: &fx.userB,
	}); !errors.Is(err, secassessment.ErrApprovalInvalid) {
		t.Fatalf("expected cross-tenant approval denied, got %v", err)
	}

	// 3. Mismatched plan_hash -> DENIED.
	badHashReq := baseReq
	badHashReq.PlanHash = strings.Repeat("f", 64)
	if _, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, sink, secassessment.ApprovalBindingInput{
		ProjectID: fx.projectA, ApprovalID: appID, Request: badHashReq, ActorID: &fx.userA,
	}); !errors.Is(err, secassessment.ErrApprovalInvalid) {
		t.Fatalf("expected plan_hash mismatch denied, got %v", err)
	}

	// 4. Consumed approval -> DENIED.
	if _, err := db.ExecContext(ctx, `UPDATE approvals SET executions_used = max_executions WHERE id = $1::uuid`, appID); err != nil {
		t.Fatalf("consume approval: %v", err)
	}
	if _, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, sink, secassessment.ApprovalBindingInput{
		ProjectID: fx.projectA, ApprovalID: appID, Request: baseReq, ActorID: &fx.userA,
	}); !errors.Is(err, secassessment.ErrApprovalInvalid) {
		t.Fatalf("expected consumed approval denied, got %v", err)
	}

	// 5. Rejected / Invalidated / Expired approvals -> DENIED.
	for _, tc := range []struct {
		status string
		sql    string
	}{
		{"Rejected", `UPDATE approvals SET executions_used = 0, status = 'Rejected', decision_note = 'denied by QA' WHERE id = $1::uuid`},
		{"Invalidated", `UPDATE approvals SET executions_used = 0, status = 'Invalidated', invalidated_at = NOW() WHERE id = $1::uuid`},
		{"Expired", `UPDATE approvals SET executions_used = 0, status = 'Expired', invalidated_at = NULL WHERE id = $1::uuid`},
	} {
		if _, err := db.ExecContext(ctx, tc.sql, appID); err != nil {
			t.Fatalf("set approval status %s: %v", tc.status, err)
		}
		if _, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, sink, secassessment.ApprovalBindingInput{
			ProjectID: fx.projectA, ApprovalID: appID, Request: baseReq, ActorID: &fx.userA,
		}); !errors.Is(err, secassessment.ErrApprovalInvalid) {
			t.Fatalf("expected %s approval denied, got %v", tc.status, err)
		}
	}

	// 6. Pending or revoked target -> DENIED.
	_, _ = db.ExecContext(ctx, `UPDATE approvals SET status = 'Approved', executions_used = 0 WHERE id = $1::uuid`, appID)
	for _, badAuth := range []string{"pending_verification", "revoked"} {
		if _, err := db.ExecContext(ctx, `UPDATE project_targets SET authorization_status = $1 WHERE id = $2::uuid`, badAuth, tgtID); err != nil {
			t.Fatalf("set authorization_status %s: %v", badAuth, err)
		}
		if _, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, sink, secassessment.ApprovalBindingInput{
			ProjectID: fx.projectA, ApprovalID: appID, Request: baseReq, ActorID: &fx.userA,
		}); !errors.Is(err, secassessment.ErrUnauthorizedTarget) {
			t.Fatalf("expected %s target denied, got %v", badAuth, err)
		}
	}

	// 7. Automation approval reused for security validation -> DENIED.
	_, _ = db.ExecContext(ctx, `UPDATE project_targets SET authorization_status = 'declared_authorized' WHERE id = $1::uuid`, tgtID)
	if err := db.QueryRowContext(ctx, `
		INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		VALUES ($1::uuid, $2::uuid, 'auto plan', 'automation', 'functional', '["playwright"]'::jsonb, '{}'::jsonb, repeat('d',64), 'ready', $3::uuid)
		RETURNING id::text`, fx.projectA, tgtID, fx.userA).Scan(&autoPlanID); err != nil {
		t.Fatalf("seed auto plan: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO approvals (project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status, requested_by, decided_by, decided_at, expires_at)
		VALUES ($1::uuid, $2::uuid, 1, repeat('d',64), '{}'::jsonb, 'Approved', $3::uuid, $3::uuid, NOW(), NOW() + interval '24 hours')
		RETURNING id::text`, fx.projectA, autoPlanID, fx.userA).Scan(&autoAppID); err != nil {
		t.Fatalf("seed auto approval: %v", err)
	}
	autoReq := baseReq
	autoReq.PlanHash = strings.Repeat("d", 64)
	if _, err := secassessment.EnforceAndLoadApprovalPolicy(ctx, db, sink, secassessment.ApprovalBindingInput{
		ProjectID: fx.projectA, ApprovalID: autoAppID, Request: autoReq, ActorID: &fx.userA,
	}); !errors.Is(err, secassessment.ErrPolicyDenied) {
		t.Fatalf("expected automation approval denied for security validation, got %v", err)
	}

	// Confirm audit events emitted (1 allowed + 9 denied = 10).
	allowedCnt, deniedCnt := 0, 0
	for _, ev := range audited {
		switch ev.EventType {
		case "secassessment.policy_allowed":
			allowedCnt++
		case "secassessment.policy_denied":
			deniedCnt++
		}
	}
	if allowedCnt != 1 || deniedCnt != 9 {
		t.Fatalf("expected 1 allowed + 9 denied audit events, got allowed=%d denied=%d", allowedCnt, deniedCnt)
	}
}
