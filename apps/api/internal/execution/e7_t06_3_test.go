package execution_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
)

type stubMultiToolLauncher struct {
	mu          sync.Mutex
	order       []string
	results     map[string]execution.Job
	enqueueErr  map[string]error
	blockTool   string
	cancelCalls []string
	appToTool   map[string]string
	jobCounter  atomic.Int32
}

func (s *stubMultiToolLauncher) EnqueueApprovedToolJob(_ context.Context, _, approvalID, _ string) (execution.Job, error) {
	tool := s.appToTool[approvalID]
	if err := s.enqueueErr[tool]; err != nil {
		return execution.Job{}, err
	}
	s.mu.Lock()
	s.order = append(s.order, tool)
	s.mu.Unlock()
	id := "00000000-0000-4000-8000-00000000000" + string(rune('1'+s.jobCounter.Add(1)-1))
	return execution.Job{ID: id, WorkerType: tool, Status: execution.StatusQueued}, nil
}

func (s *stubMultiToolLauncher) AwaitJobTerminal(ctx context.Context, jobID string) (execution.Job, []string, error) {
	s.mu.Lock()
	tool := ""
	if len(s.order) > 0 {
		tool = s.order[len(s.order)-1]
	}
	s.mu.Unlock()
	if s.blockTool == tool {
		<-ctx.Done()
		return execution.Job{}, nil, ctx.Err()
	}
	if j, ok := s.results[tool]; ok {
		j.ID = jobID
		return j, []string{"ev-" + tool}, nil
	}
	return execution.Job{ID: jobID, WorkerType: tool, Status: execution.StatusCompleted}, []string{"ev-" + tool}, nil
}

func (s *stubMultiToolLauncher) CancelJob(_ context.Context, _, jobID, _ string) error {
	s.mu.Lock()
	s.cancelCalls = append(s.cancelCalls, jobID)
	s.mu.Unlock()
	return nil
}

func TestMultiToolSecurityOrchestrator_AllScenarios(t *testing.T) {
	t.Parallel()
	locked, err := execution.LoadLockedImageDigests(filepath.Join("..", "..", "..", "..", "deploy", "images.lock"))
	if err != nil {
		t.Fatalf("LoadLockedImageDigests: %v", err)
	}
	validImages := map[string]string{
		execution.WorkerZAP:    "sentriq/security-zap:0.1.0@" + locked["security_zap"],
		execution.WorkerNuclei: "sentriq/security-nuclei:0.1.0@" + locked["security_nuclei"],
	}
	appToTool := map[string]string{
		"apr-zap":    execution.WorkerZAP,
		"apr-nuclei": execution.WorkerNuclei,
	}
	verify := func(_ context.Context, approvalID, tool string) (string, error) {
		if appToTool[approvalID] != tool {
			return "", errors.New("tool not authorized by approval")
		}
		return "proj-1", nil
	}

	failMsg := "worker failed"
	cases := []struct {
		name        string
		targets     []execution.MultiToolTarget
		images      map[string]string
		results     map[string]execution.Job
		wantOverall string
		wantOrder   []string
		wantErr     error
	}{
		{
			name:        "zap_only",
			targets:     []execution.MultiToolTarget{{Tool: "zap", ApprovalID: "apr-zap"}},
			images:      validImages,
			wantOverall: execution.StatusCompleted,
			wantOrder:   []string{"zap"},
		},
		{
			name:        "nuclei_only",
			targets:     []execution.MultiToolTarget{{Tool: "nuclei", ApprovalID: "apr-nuclei"}},
			images:      validImages,
			wantOverall: execution.StatusCompleted,
			wantOrder:   []string{"nuclei"},
		},
		{
			name: "zap_and_nuclei_deterministic_order",
			targets: []execution.MultiToolTarget{
				{Tool: "nuclei", ApprovalID: "apr-nuclei"}, // intentionally reversed input
				{Tool: "zap", ApprovalID: "apr-zap"},
			},
			images:      validImages,
			wantOverall: execution.StatusCompleted,
			wantOrder:   []string{"zap", "nuclei"},
		},
		{
			name: "zap_ok_nuclei_fail_partial",
			targets: []execution.MultiToolTarget{
				{Tool: "zap", ApprovalID: "apr-zap"},
				{Tool: "nuclei", ApprovalID: "apr-nuclei"},
			},
			images: validImages,
			results: map[string]execution.Job{
				"zap":    {Status: execution.StatusCompleted},
				"nuclei": {Status: execution.StatusFailed, ErrorMessage: &failMsg},
			},
			wantOverall: execution.MultiToolStatusPartialFailure,
			wantOrder:   []string{"zap", "nuclei"},
		},
		{
			name: "zap_fail_nuclei_ok_partial",
			targets: []execution.MultiToolTarget{
				{Tool: "zap", ApprovalID: "apr-zap"},
				{Tool: "nuclei", ApprovalID: "apr-nuclei"},
			},
			images: validImages,
			results: map[string]execution.Job{
				"zap":    {Status: execution.StatusFailed, ErrorMessage: &failMsg},
				"nuclei": {Status: execution.StatusCompleted},
			},
			wantOverall: execution.MultiToolStatusPartialFailure,
			wantOrder:   []string{"zap", "nuclei"},
		},
		{
			name: "both_fail",
			targets: []execution.MultiToolTarget{
				{Tool: "zap", ApprovalID: "apr-zap"},
				{Tool: "nuclei", ApprovalID: "apr-nuclei"},
			},
			images: validImages,
			results: map[string]execution.Job{
				"zap":    {Status: execution.StatusFailed, ErrorMessage: &failMsg},
				"nuclei": {Status: execution.StatusFailed, ErrorMessage: &failMsg},
			},
			wantOverall: execution.StatusFailed,
			wantOrder:   []string{"zap", "nuclei"},
		},
		{
			name: "digest_mismatch_nuclei_aborts_before_zap",
			targets: []execution.MultiToolTarget{
				{Tool: "zap", ApprovalID: "apr-zap"},
				{Tool: "nuclei", ApprovalID: "apr-nuclei"},
			},
			images: map[string]string{
				execution.WorkerZAP:    validImages[execution.WorkerZAP],
				execution.WorkerNuclei: "sentriq/security-nuclei:evil@sha256:" + strings.Repeat("0", 64),
			},
			wantErr: execution.ErrImageDigestMismatch,
		},
		{
			name: "approval_only_zap_cannot_run_nuclei",
			targets: []execution.MultiToolTarget{
				{Tool: "zap", ApprovalID: "apr-zap"},
				{Tool: "nuclei", ApprovalID: "apr-zap"}, // wrong approval!
			},
			images:  validImages,
			wantErr: execution.ErrScopeViolation,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			launcher := &stubMultiToolLauncher{appToTool: appToTool, results: tc.results}
			var audits atomic.Int32
			orch := &execution.MultiToolSecurityOrchestrator{
				Launcher:      launcher,
				LockedDigests: locked,
				WorkerImages:  tc.images,
				VerifyTool:    verify,
				Audit: func(_ context.Context, _ auditlog.EntryInput) error {
					audits.Add(1)
					return nil
				},
			}
			res, err := orch.Run(context.Background(), "u-1", tc.targets)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, err)
				}
				if len(launcher.order) != 0 {
					t.Fatalf("preflight failure must launch 0 jobs, launched %v", launcher.order)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.OverallStatus != tc.wantOverall {
				t.Fatalf("OverallStatus=%q, want %q (tools=%+v)", res.OverallStatus, tc.wantOverall, res.Tools)
			}
			if strings.Join(launcher.order, ",") != strings.Join(tc.wantOrder, ",") {
				t.Fatalf("execution order=%v, want %v", launcher.order, tc.wantOrder)
			}
		})
	}

	// Cancellation mid-run cancels active tool and marks remaining unstarted tool Cancelled.
	t.Run("cancel_during_zap_stops_run", func(t *testing.T) {
		launcher := &stubMultiToolLauncher{appToTool: appToTool, blockTool: "zap"}
		orch := &execution.MultiToolSecurityOrchestrator{
			Launcher:      launcher,
			LockedDigests: locked,
			WorkerImages:  validImages,
			VerifyTool:    verify,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		res, err := orch.Run(ctx, "u-1", []execution.MultiToolTarget{
			{Tool: "zap", ApprovalID: "apr-zap"},
			{Tool: "nuclei", ApprovalID: "apr-nuclei"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.OverallStatus != execution.StatusCancelled {
			t.Fatalf("expected OverallStatus=Cancelled, got %q (%+v)", res.OverallStatus, res.Tools)
		}
		if len(launcher.cancelCalls) == 0 {
			t.Fatal("expected CancelJob called on active tool")
		}
		if len(res.Tools) != 2 || res.Tools[0].Status != execution.StatusCancelled || res.Tools[1].Status != execution.StatusCancelled {
			t.Fatalf("expected both tools Cancelled, got %+v", res.Tools)
		}
	})
}

func TestEnqueueFromApproval_RejectsMultiToolSecurityPlan(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, _, _ = setupIngestionService(t, h)
	ctx := context.Background()
	bundle := seedApprovedExplorationPlan(t, ctx, h, "e7t06-3-mt")
	// Rebuild plan as module=security, scan_mode=passive, tools=["zap","nuclei"] and re-approve.
	_, app := rebuildAndApproveSecurityPlan(t, ctx, h, bundle, []string{"zap", "nuclei"})
	_, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if !errors.Is(err, execution.ErrMultiToolPlanRequiresOrchestrator) {
		t.Fatalf("expected ErrMultiToolPlanRequiresOrchestrator, got %v", err)
	}
}

func TestFindingsPersistenceIntegrity_AtomicityRollbackAndRetry(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, _, _ = setupIngestionService(t, h)
	ctx := context.Background()

	bundle, app := seedApprovedSingleToolSecurityApproval(t, ctx, h, "e7t06-3-p14", "172.29.0.88", "zap")
	job, err := h.execSvc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app.ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval: %v", err)
	}
	workerID := "p14-worker-1"
	claimed, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: workerID, WorkerTypes: []string{execution.WorkerZAP}})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	if claimed.ID != job.ID {
		t.Fatalf("claimed wrong job %s != %s", claimed.ID, job.ID)
	}
	if _, err := h.execSvc.Transition(ctx, claimed.ID, execution.StatusRunning, execution.TransitionOptions{Reason: "start p14 test"}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	claims := execution.WorkerTokenClaims{
		ExecutionID:   claimed.ID,
		WorkerID:      workerID,
		AttemptNumber: claimed.AttemptNumber,
		VerifiedPlanHash: claimed.VerifiedPlanHash,
		ExpiresAt:     time.Now().UTC().Add(5 * time.Minute).Unix(),
	}

	resultPayload := []byte(`{
		"schema_version":"1.0",
		"execution_id":"` + claimed.ID + `",
		"outcome":"Passed",
		"duration_ms":500,
		"metrics":{"alerts":2},
		"artifacts":[],
		"items":[
			{"tool":"zap","pluginid":"10021","name":"Missing XCTO","riskcode":"1","confidence":"2","cweid":"693","instances":[{"uri":"http://dummy-shop.lab:3000/","method":"GET","evidence":"nosniff"}]},
			{"tool":"zap","pluginid":"10038","name":"Missing CSP","riskcode":"2","confidence":"2","cweid":"693","instances":[{"uri":"http://dummy-shop.lab:3000/","method":"GET","evidence":"csp"}]}
		]
	}`)

	// 1. Failure BEFORE insert -> rollback, NOT Completed, 0 findings, durable audit event.
	h.execSvc.SetFindingsPersistHookForTest(func(_ context.Context, _ *sql.Tx, _ execution.Job, _ string, _ []byte) error {
		return errors.New("simulated pre-insert DB outage")
	})
	if _, err := h.execSvc.IngestWorkerResult(ctx, claims, bytes.NewReader(resultPayload)); !errors.Is(err, execution.ErrFindingsPersistenceFailed) {
		t.Fatalf("expected ErrFindingsPersistenceFailed (pre-insert), got %v", err)
	}
	assertJobAndFindingsState(t, ctx, h, claimed.ID, bundle.ProjectID, execution.StatusRunning, 0)

	// 2. Failure MID-BATCH (inserts 1st row into tx then fails) -> rollback ALL (0 partial rows!).
	secRepo, _ := securityfinding.NewRepository(h.db)
	h.execSvc.SetFindingsPersistHookForTest(func(hCtx context.Context, tx *sql.Tx, j execution.Job, erID string, _ []byte) error {
		_, _, insErr := secRepo.UpsertTx(hCtx, tx, securityfinding.CreateInput{
			ProjectID:         j.ProjectID,
			ExecutionResultID: erID,
			ToolSource:        securityfinding.ToolZAP,
			RuleOrTemplateID:  "partial-rule",
			Title:             "Should Be Rolled Back",
			Severity:          "Low",
			Confidence:        "Low",
			AffectedURL:       "http://dummy-shop.lab:3000/",
			EvidenceSnippet:   "partial",
		})
		if insErr != nil {
			return insErr
		}
		return errors.New("simulated mid-batch DB failure")
	})
	if _, err := h.execSvc.IngestWorkerResult(ctx, claims, bytes.NewReader(resultPayload)); !errors.Is(err, execution.ErrFindingsPersistenceFailed) {
		t.Fatalf("expected ErrFindingsPersistenceFailed (mid-batch), got %v", err)
	}
	assertJobAndFindingsState(t, ctx, h, claimed.ID, bundle.ProjectID, execution.StatusRunning, 0)

	// Verify durable failure audit event recorded even after rollback.
	var failAuditCnt int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_logs WHERE project_id = $1::uuid AND entity_id = $2 AND event_type = 'execution.findings_persistence_failed'`,
		bundle.ProjectID, claimed.ID,
	).Scan(&failAuditCnt); err != nil || failAuditCnt < 2 {
		t.Fatalf("expected >= 2 durable execution.findings_persistence_failed audit events, got %d (err=%v)", failAuditCnt, err)
	}

	// 3. Transient failure cleared -> retry succeeds atomically with 2 findings + Completed.
	h.execSvc.SetFindingsPersistHookForTest(nil)
	out, err := h.execSvc.IngestWorkerResult(ctx, claims, bytes.NewReader(resultPayload))
	if err != nil {
		t.Fatalf("retry IngestWorkerResult failed: %v", err)
	}
	if out.Job.Status != execution.StatusCompleted {
		t.Fatalf("expected Completed on retry, got %s", out.Job.Status)
	}
	assertJobAndFindingsState(t, ctx, h, claimed.ID, bundle.ProjectID, execution.StatusCompleted, 2)

	// 4. Duplicate ingestion is idempotent (0 duplicate findings).
	dupOut, err := h.execSvc.IngestWorkerResult(ctx, claims, bytes.NewReader(resultPayload))
	if err != nil || !dupOut.Idempotent {
		t.Fatalf("expected idempotent duplicate ingestion, got out=%+v err=%v", dupOut, err)
	}
	assertJobAndFindingsState(t, ctx, h, claimed.ID, bundle.ProjectID, execution.StatusCompleted, 2)
	_ = evidence.TypeExecutionLog
}

func assertJobAndFindingsState(t *testing.T, ctx context.Context, h *execHarness, jobID, projID, wantStatus string, wantFindings int) {
	t.Helper()
	j, err := h.execSvc.GetByID(ctx, jobID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if j.Status != wantStatus {
		t.Fatalf("job status=%s, want %s", j.Status, wantStatus)
	}
	var cnt int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_findings WHERE project_id = $1::uuid`, projID).Scan(&cnt); err != nil {
		t.Fatalf("count security_findings: %v", err)
	}
	if cnt != wantFindings {
		t.Fatalf("security_findings count=%d, want %d", cnt, wantFindings)
	}
}
