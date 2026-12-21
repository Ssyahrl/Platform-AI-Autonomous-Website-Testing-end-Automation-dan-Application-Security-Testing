package execution_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

func seedApprovedExplorationPlan(t *testing.T, ctx context.Context, h *execHarness, suffix string) seededPlanBundle {
	t.Helper()

	var userID, projID, tgtID, planID string
	email := fmt.Sprintf("qa-exp-%s@sentriq.local", suffix)
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, role, account_status)
		 VALUES ($1, 'QA Explorer', 'qa_engineer', 'active')
		 ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name
		 RETURNING id::text`,
		email,
	).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, $2) RETURNING id::text`,
		userID, "Explore Project "+suffix,
	).Scan(&projID); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		 VALUES ($1, $2, 'web_url', 'http://dummy-shop.lab:3000', 'declared_authorized') RETURNING id::text`,
		projID, "Target "+suffix,
	).Scan(&tgtID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, max_requests_per_sec, max_crawl_depth, updated_by)
		 VALUES ($1, '["dummy-shop.lab:3000"]'::jsonb, '["/*"]'::jsonb, '[]'::jsonb, '["GET","POST"]'::jsonb, 10, 3, $2)`,
		tgtID, userID,
	); err != nil {
		t.Fatalf("seed scope: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1, $2, $3, 'exploration', 'exploration', '["playwright"]'::jsonb, '{"timeout_seconds":600}'::jsonb, $4, 'ready', $5) RETURNING id::text`,
		projID, tgtID, "Exploration Plan "+suffix, strings.Repeat("0", 64), userID,
	).Scan(&planID); err != nil {
		t.Fatalf("seed exploration plan: %v", err)
	}

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin canonicalize tx: %v", err)
	}
	tgtState, err := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load target: %v", err)
	}
	sc, err := scRepo.GetForUpdateTx(ctx, tx, tgtID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load scope: %v", err)
	}
	res, _, err := plan.BuildCanonicalSnapshot(
		projID, planID, 1, plan.ModuleExploration, plan.ScanModeExploration,
		[]string{"playwright"}, map[string]any{"timeout_seconds": float64(600)},
		tgtState.Target, sc, nil,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $2 WHERE id = $1::uuid`, planID, res.PlanHash); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update plan_hash: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit plan hash update: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: userID}, planID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: userID}, reqApp.ID, reqApp.PlanHash, "Approve exploration plan")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	return seededPlanBundle{
		UserID:    userID,
		ProjectID: projID,
		TargetID:  tgtID,
		PlanID:    planID,
		Approval:  app,
	}
}

func TestExplorationLifecycleIngestionIdempotencyAndFailurePolicies(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx := context.Background()
	svc, issuer, store, _ := setupIngestionService(t, h)
	expRepo, err := exploration.NewRepository(h.db)
	if err != nil {
		t.Fatalf("exploration.NewRepository: %v", err)
	}

	// 1. Enqueue exploration plan -> creates exploration row in QUEUED.
	bundle := seedApprovedExplorationPlan(t, ctx, h, "exp-main")
	job, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, bundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(exploration): %v", err)
	}

	listQueued, err := expRepo.ListByProject(ctx, bundle.ProjectID, exploration.ListFilter{Page: 1, Limit: 10})
	if err != nil || len(listQueued.Items) != 1 {
		t.Fatalf("expected 1 queued exploration row, got len=%d err=%v", len(listQueued.Items), err)
	}
	if listQueued.Items[0].Status != exploration.StatusQueued || listQueued.Items[0].ExecutionJobID != job.ID {
		t.Fatalf("unexpected initial exploration state: %+v", listQueued.Items[0])
	}

	// 2. Claim + transition Validating -> Running syncs exploration QUEUED -> RUNNING.
	claimed, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-exp-1"})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	cid := "cid-exp-1"
	if _, err := svc.Transition(ctx, claimed.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &cid}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	expDetailRunning, _, err := expRepo.GetDetailWithOwner(ctx, listQueued.Items[0].ID)
	if err != nil {
		t.Fatalf("GetDetailWithOwner Running: %v", err)
	}
	if expDetailRunning.Status != exploration.StatusRunning || expDetailRunning.StartedAt == nil {
		t.Fatalf("expected RUNNING with started_at, got %+v", expDetailRunning)
	}

	tok, err := svc.IssueWorkerTokenForActiveJob(ctx, claimed.ID, "pw-exp-1")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	claims, err := issuer.Verifier().ParseAndVerify(tok.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("ParseAndVerify: %v", err)
	}

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'E', 'X', 'P'}
	domBytes := []byte(`<html><title>Login</title><form id="login"><input type="password" value="supersecret"/></form></html>`)
	if _, err := svc.StageWorkerEvidence(ctx, claims, "screenshots/obs-1.png", evidence.TypeScreenshot, "image/png", mustSHA256Hex(pngBytes), bytes.NewReader(pngBytes)); err != nil {
		t.Fatalf("StageWorkerEvidence png: %v", err)
	}
	if _, err := svc.StageWorkerEvidence(ctx, claims, "dom/obs-1.html", evidence.TypeDOMSnapshot, "text/html", mustSHA256Hex(domBytes), bytes.NewReader(domBytes)); err != nil {
		t.Fatalf("StageWorkerEvidence dom: %v", err)
	}

	explorePayload := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 3100,
		"metrics": {"pages_visited": 4, "forms_detected": 2},
		"items": [{
			"status": "COMPLETED",
			"pages_visited": 4,
			"forms_detected": 2,
			"summary": "Explored dummy shop with token Bearer secret_tok_987654321",
			"blocked_reason": null,
			"observations": [
				{
					"observation_type": "auth_flow",
					"observed_url": "http://dummy-shop.lab:3000/login",
					"page_title": "Dummy Shop Login",
					"dom_selector_candidates": ["form#login", "input[name=email]"],
					"form_fields": [{"name": "email", "type": "email"}],
					"observation_notes": "Login form detected",
					"observed_at": "2026-12-17T11:00:10Z",
					"screenshot_relative_path": "screenshots/obs-1.png",
					"dom_snapshot_relative_path": "dom/obs-1.html"
				},
				{
					"observation_type": "register_flow",
					"observed_url": "http://dummy-shop.lab:3000/register",
					"page_title": "Register Account",
					"dom_selector_candidates": ["form#register"],
					"form_fields": [{"name": "username", "type": "text"}],
					"observation_notes": "Registration route observed",
					"observed_at": "2026-12-17T11:00:12Z"
				}
			]
		}],
		"artifacts": [
			{"evidence_type": "screenshot", "relative_path": "screenshots/obs-1.png", "mime_type": "image/png"},
			{"evidence_type": "dom_snapshot", "relative_path": "dom/obs-1.html", "mime_type": "text/html"}
		]
	}`, claimed.ID)

	// 3. Failing ingestion attempt (before valid commit) e.g. missing artifact -> exploration remains RUNNING (not deleted or FAILED).
	badMissingArt := strings.Replace(explorePayload, `"dom/obs-1.html"`, `"dom/missing.html"`, 2)
	if _, err := svc.IngestWorkerResult(ctx, claims, strings.NewReader(badMissingArt)); !errors.Is(err, evidence.ErrStagedArtifactMissing) {
		t.Fatalf("expected ErrStagedArtifactMissing, got %v", err)
	}
	stillRunningExp, _, _ := expRepo.GetDetailWithOwner(ctx, listQueued.Items[0].ID)
	if stillRunningExp.Status != exploration.StatusRunning {
		t.Fatalf("failed ingestion attempt must leave exploration RUNNING, got %s", stillRunningExp.Status)
	}

	// 4. Concurrent valid submission -> exactly 1 fresh persist + 1 idempotent replay, 2 observations persisted, zero duplicates!
	var wg sync.WaitGroup
	outs := make([]execution.IngestResultOutput, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outs[idx], errs[idx] = svc.IngestWorkerResult(ctx, claims, strings.NewReader(explorePayload))
		}(i)
	}
	wg.Wait()
	fresh, idemp := 0, 0
	for i := 0; i < 2; i++ {
		if errs[i] != nil {
			t.Fatalf("IngestWorkerResult[%d] err = %v", i, errs[i])
		}
		if outs[i].Idempotent {
			idemp++
		} else {
			fresh++
		}
	}
	if fresh != 1 || idemp != 1 {
		t.Fatalf("expected 1 fresh + 1 idempotent, got fresh=%d idemp=%d", fresh, idemp)
	}
	if outs[0].ExplorationID == nil || outs[0].ExplorationObservationsCount != 2 {
		t.Fatalf("unexpected exploration ingest output: %+v", outs[0])
	}
	if outs[1].ExplorationID == nil || outs[1].ExplorationObservationsCount != 2 {
		t.Fatalf("unexpected exploration replay output: %+v", outs[1])
	}

	// Verify persisted exploration, redacted summary, observation ordering, and linked evidence IDs.
	expFinal, _, err := expRepo.GetDetailWithOwner(ctx, *outs[0].ExplorationID)
	if err != nil {
		t.Fatalf("GetDetailWithOwner final: %v", err)
	}
	if expFinal.Status != exploration.StatusCompleted || expFinal.PagesVisited != 4 || expFinal.FormsDetected != 2 {
		t.Fatalf("unexpected exploration detail: %+v", expFinal)
	}
	if strings.Contains(expFinal.Summary, "secret_tok_987654321") {
		t.Fatalf("secret token leaked into exploration summary: %s", expFinal.Summary)
	}

	obsPage, err := expRepo.ListObservationsByExploration(ctx, bundle.ProjectID, expFinal.ID, exploration.ObservationFilter{Page: 1, Limit: 10})
	if err != nil || len(obsPage.Items) != 2 {
		t.Fatalf("expected 2 observations, got len=%d err=%v", len(obsPage.Items), err)
	}
	if obsPage.Items[0].ScreenshotEvidenceID == nil || obsPage.Items[0].DOMSnapshotEvidenceID == nil {
		t.Fatalf("expected screenshot & dom_snapshot evidence IDs linked on observation 0: %+v", obsPage.Items[0])
	}
	if obsPage.Items[1].ScreenshotEvidenceID != nil || obsPage.Items[1].DOMSnapshotEvidenceID != nil {
		t.Fatalf("expected nil optional evidence IDs on observation 1: %+v", obsPage.Items[1])
	}

	// Failed/conflicting re-ingestion on COMPLETED exploration MUST NOT erase valid observations!
	conflicting := strings.Replace(explorePayload, `"pages_visited": 4`, `"pages_visited": 99`, 1)
	if _, err := svc.IngestWorkerResult(ctx, claims, strings.NewReader(conflicting)); !errors.Is(err, execution.ErrConflictingResult) {
		t.Fatalf("expected ErrConflictingResult on conflicting replay, got %v", err)
	}
	obsAfterConflict, _ := expRepo.ListObservationsByExploration(ctx, bundle.ProjectID, expFinal.ID, exploration.ObservationFilter{Page: 1, Limit: 10})
	if len(obsAfterConflict.Items) != 2 {
		t.Fatalf("valid exploration observations were wiped on failed/conflicting replay: len=%d", len(obsAfterConflict.Items))
	}
	_ = store

	// 5. Partial failure / timeout MUST persist exploration as FAILED (never COMPLETED) while keeping partial observations if emitted.
	timeoutBundle := seedApprovedExplorationPlan(t, ctx, h, "exp-timeout")
	timeoutJob, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: timeoutBundle.UserID}, timeoutBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(timeout): %v", err)
	}
	claimedTO, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-exp-to"})
	if err != nil || !ok || claimedTO.ID != timeoutJob.ID {
		t.Fatalf("ClaimNextJob timeout: ok=%v err=%v", ok, err)
	}
	cidTO := "cid-exp-to"
	if _, err := svc.Transition(ctx, claimedTO.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &cidTO}); err != nil {
		t.Fatalf("Transition Running timeout: %v", err)
	}
	toTok, err := svc.IssueWorkerTokenForActiveJob(ctx, claimedTO.ID, "pw-exp-to")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob timeout: %v", err)
	}
	toClaims, _ := issuer.Verifier().ParseAndVerify(toTok.Token, h.clock.Now())

	partialTimeoutPayload := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Error",
		"failure_classification": "timeout",
		"error_detail": "timed out after visiting 1 route",
		"duration_ms": 600000,
		"metrics": {"pages_visited": 1, "forms_detected": 0},
		"items": [{
			"status": "FAILED",
			"pages_visited": 1,
			"forms_detected": 0,
			"summary": "Partial crawl before timeout",
			"blocked_reason": null,
			"observations": [{
				"observation_type": "route",
				"observed_url": "http://dummy-shop.lab:3000/",
				"page_title": "Home",
				"dom_selector_candidates": [],
				"form_fields": [],
				"observation_notes": "Reached home route before timeout",
				"observed_at": "2026-12-17T11:10:00Z"
			}]
		}],
		"artifacts": []
	}`, claimedTO.ID)

	toOut, err := svc.IngestWorkerResult(ctx, toClaims, strings.NewReader(partialTimeoutPayload))
	if err != nil {
		t.Fatalf("IngestWorkerResult(timeout partial): %v", err)
	}
	if toOut.Job.Status != execution.StatusTimedOut {
		t.Fatalf("expected job TimedOut, got %s", toOut.Job.Status)
	}
	toExp, _, err := expRepo.GetDetailWithOwner(ctx, *toOut.ExplorationID)
	if err != nil {
		t.Fatalf("GetDetailWithOwner timeout: %v", err)
	}
	if toExp.Status != exploration.StatusFailed || toExp.ObservationsCount != 1 {
		t.Fatalf("timeout exploration must be FAILED with 1 partial observation, got status=%s obs=%d", toExp.Status, toExp.ObservationsCount)
	}

	// 6. Cancel and StaleJobReap MUST transition exploration to FAILED as well.
	cancelBundle := seedApprovedExplorationPlan(t, ctx, h, "exp-cancel")
	cancelJob, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: cancelBundle.UserID}, cancelBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(cancel): %v", err)
	}
	if _, err := svc.Cancel(ctx, execution.ActorContext{UserID: cancelBundle.UserID}, cancelJob.ID, execution.CancelInput{Reason: "stop"}); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	cancelList, _ := expRepo.ListByProject(ctx, cancelBundle.ProjectID, exploration.ListFilter{})
	if len(cancelList.Items) != 1 || cancelList.Items[0].Status != exploration.StatusFailed {
		t.Fatalf("cancelled exploration must be FAILED, got %+v", cancelList.Items)
	}

	reapBundle := seedApprovedExplorationPlan(t, ctx, h, "exp-reap")
	reapJob, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: reapBundle.UserID}, reapBundle.Approval.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval(reap): %v", err)
	}
	if _, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-exp-reap"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob reap: ok=%v err=%v", ok, err)
	}
	h.clock.Advance(2 * time.Minute)
	rep, err := svc.ReapStaleJobs(ctx, execution.ReapConfig{HeartbeatTimeout: 30 * time.Second, StartupGrace: 30 * time.Second})
	if err != nil || len(rep.ReapedJobs) == 0 {
		t.Fatalf("ReapStaleJobs: err=%v count=%d", err, len(rep.ReapedJobs))
	}
	reapList, _ := expRepo.ListByProject(ctx, reapBundle.ProjectID, exploration.ListFilter{ExecutionJobID: &reapJob.ID})
	if len(reapList.Items) != 1 || reapList.Items[0].Status != exploration.StatusFailed {
		t.Fatalf("reaped exploration must be FAILED, got %+v", reapList.Items)
	}
}
