package execution_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

var safeExecTestDBIdent = regexp.MustCompile(`^sentriq_it_exec_[0-9a-f]{12}$`)

type testClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newTestClock(start time.Time) *testClock {
	return &testClock{now: start.UTC()}
}

func (c *testClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type execHarness struct {
	db          *sql.DB
	clock       *testClock
	auditSvc    *auditlog.Service
	planRepo    *plan.Repository
	approvalSvc *approval.Service
	execRepo    *execution.Repository
	execSvc     *execution.Service
}

func resolveTestDBDSN() string {
	for _, key := range []string{"SENTRIQ_TEST_DB_DSN", "SENTRIQ_DB_DSN"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	f, err := os.Open("../../../../.env")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "SENTRIQ_DB_DSN=") {
			val := strings.TrimPrefix(line, "SENTRIQ_DB_DSN=")
			return strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return ""
}

func setupExecutionHarness(t *testing.T) *execHarness {
	t.Helper()

	baseDSN := resolveTestDBDSN()
	if baseDSN == "" {
		t.Fatal("PostgreSQL integration test requires SENTRIQ_TEST_DB_DSN, SENTRIQ_DB_DSN, or local .env SENTRIQ_DB_DSN")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDB, err := database.Open(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect PostgreSQL admin DB: %v", err)
	}

	randBytes := make([]byte, 6)
	if _, err := rand.Read(randBytes); err != nil {
		_ = adminDB.Close()
		t.Fatalf("rand.Read: %v", err)
	}
	dbName := "sentriq_it_exec_" + hex.EncodeToString(randBytes)
	if !safeExecTestDBIdent.MatchString(dbName) {
		_ = adminDB.Close()
		t.Fatalf("invalid temp db name %q", dbName)
	}

	// #nosec G202 -- dbName matches ^sentriq_it_exec_[0-9a-f]{12}$.
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create isolated test DB %s: %v", dbName, err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_ = adminDB.Close()
		t.Fatalf("parse base DSN: %v", err)
	}
	parsed.Path = "/" + dbName
	tempDSN := parsed.String()

	if err := database.RunMigration(ctx, tempDSN, database.CommandUp); err != nil {
		// #nosec G202 -- dbName matches ^sentriq_it_exec_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("goose up failed: %v", err)
	}

	db, err := database.Open(ctx, tempDSN)
	if err != nil {
		// #nosec G202 -- dbName matches ^sentriq_it_exec_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
		t.Fatalf("open test DB pool: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		// #nosec G202 -- dbName matches ^sentriq_it_exec_[0-9a-f]{12}$.
		_, _ = adminDB.ExecContext(cleanCtx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_ = adminDB.Close()
	})

	clk := newTestClock(time.Now().UTC().Truncate(time.Second))
	auditSvc, err := auditlog.New(db)
	if err != nil {
		t.Fatalf("auditlog.New: %v", err)
	}
	appRepo, err := approval.NewRepository(db)
	if err != nil {
		t.Fatalf("approval.NewRepository: %v", err)
	}
	planRepo, err := plan.NewRepository(db)
	if err != nil {
		t.Fatalf("plan.NewRepository: %v", err)
	}
	tgtRepo, err := target.NewRepository(db)
	if err != nil {
		t.Fatalf("target.NewRepository: %v", err)
	}
	scRepo, err := scope.NewRepository(db)
	if err != nil {
		t.Fatalf("scope.NewRepository: %v", err)
	}
	appSvc, err := approval.NewService(
		db, appRepo, planRepo, tgtRepo, scRepo, auditSvc,
		approval.WithClock(clk.Now),
	)
	if err != nil {
		t.Fatalf("approval.NewService: %v", err)
	}
	execRepo, err := execution.NewRepository(db)
	if err != nil {
		t.Fatalf("execution.NewRepository: %v", err)
	}
	execSvc, err := execution.NewService(
		db, execRepo, auditSvc,
		execution.WithNowFunc(clk.Now),
		execution.WithApprovalExpirer(appSvc),
	)
	if err != nil {
		t.Fatalf("execution.NewService: %v", err)
	}

	return &execHarness{
		db:          db,
		clock:       clk,
		auditSvc:    auditSvc,
		planRepo:    planRepo,
		approvalSvc: appSvc,
		execRepo:    execRepo,
		execSvc:     execSvc,
	}
}

type seededPlanBundle struct {
	UserID     string
	ProjectID  string
	TargetID   string
	PlanID     string
	TestCaseID string
	Approval   approval.Approval
	FrozenRaw  json.RawMessage
}

func seedApprovedAutomationPlan(t *testing.T, ctx context.Context, h *execHarness, suffix string) seededPlanBundle {
	t.Helper()

	var userID, projID, tgtID, planID, tcID string
	email := fmt.Sprintf("qa-%s@sentriq.local", suffix)
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, role, account_status)
		 VALUES ($1, 'QA Engineer', 'qa_engineer', 'active')
		 ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name
		 RETURNING id::text`,
		email,
	).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, $2) RETURNING id::text`,
		userID, "Project "+suffix,
	).Scan(&projID); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		 VALUES ($1, $2, 'web_url', 'https://app.example.test', 'declared_authorized') RETURNING id::text`,
		projID, "Target "+suffix,
	).Scan(&tgtID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, updated_by)
		 VALUES ($1, '["app.example.test"]'::jsonb, '["/*"]'::jsonb, '[]'::jsonb, '["GET","POST"]'::jsonb, $2)`,
		tgtID, userID,
	); err != nil {
		t.Fatalf("seed scope: %v", err)
	}

	zeroHash := strings.Repeat("0", 64)
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1, $2, $3, 'automation', 'functional', '["playwright"]'::jsonb, '{"timeout_seconds":600}'::jsonb, $4, 'ready', $5) RETURNING id::text`,
		projID, tgtID, "Plan "+suffix, zeroHash, userID,
	).Scan(&planID); err != nil {
		t.Fatalf("seed plan: %v", err)
	}

	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_cases (
			project_id, target_id, test_plan_id, test_case_code, classification,
			title, objective, source_type, review_status, preconditions, test_data,
			steps, expected_result, assertions, dependencies, is_enabled, order_index,
			created_by
		) VALUES (
			$1, $2, $3, $4, 'Positive',
			$5, 'Verify login redirects to dashboard', 'manual', 'approved',
			'User exists', '{"username_ref":"account.primary"}'::jsonb,
			'[{"action":"goto","target":"/login","expected":"login page"}]'::jsonb,
			'User lands on /dashboard', '[{"type":"url_contains","value":"/dashboard"}]'::jsonb,
			'[]'::jsonb, TRUE, 1, $6
		) RETURNING id::text`,
		projID, tgtID, planID, "TC-"+suffix, "Original Frozen Title "+suffix, userID,
	).Scan(&tcID); err != nil {
		t.Fatalf("seed test_case: %v", err)
	}

	// Build true canonical plan_hash matching live target + scope + approved test case.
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
	tcSnaps, err := h.planRepo.GetTestCasesByPlanTx(ctx, tx, projID, planID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("load test_cases: %v", err)
	}
	res, _, err := plan.BuildCanonicalSnapshot(
		projID, planID, 1, plan.ModuleAutomation, plan.ScanModeFunctional,
		[]string{"playwright"}, map[string]any{"timeout_seconds": 600},
		tgtState.Target, sc, tcSnaps,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $1 WHERE id = $2`, res.PlanHash, planID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update canonical plan_hash: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit plan_hash: %v", err)
	}

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: userID}, planID)
	if err != nil {
		t.Fatalf("RequestForPlan: %v", err)
	}
	app, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: userID}, reqApp.ID, reqApp.PlanHash, "Approved for execution")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	frozenBytes, err := json.Marshal(tcSnaps)
	if err != nil {
		t.Fatalf("marshal frozen test cases: %v", err)
	}

	return seededPlanBundle{
		UserID:     userID,
		ProjectID:  projID,
		TargetID:   tgtID,
		PlanID:     planID,
		TestCaseID: tcID,
		Approval:   app,
		FrozenRaw:  frozenBytes,
	}
}

func enqueuePrimaryJob(t *testing.T, ctx context.Context, h *execHarness, b seededPlanBundle) execution.Job {
	t.Helper()

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin enqueue tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, tx, approval.ActorContext{UserID: b.UserID}, b.Approval.ID, b.Approval.PlanHash); err != nil {
		t.Fatalf("ConsumeForPrimaryExecutionTx: %v", err)
	}
	job, err := h.execSvc.CreateQueuedTx(ctx, tx, execution.CreateJobInput{
		AttemptNumber:    1,
		ProjectID:        b.ProjectID,
		TestPlanID:       b.PlanID,
		ApprovalID:       b.Approval.ID,
		VerifiedPlanHash: b.Approval.PlanHash,
		Module:           execution.ModuleAutomation,
		WorkerType:       execution.WorkerPlaywright,
		FrozenTestCases:  b.FrozenRaw,
		TimeoutSeconds:   600,
		TriggeredBy:      b.UserID,
	})
	if err != nil {
		t.Fatalf("CreateQueuedTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit enqueue tx: %v", err)
	}
	return job
}

type failingAudit struct{}

func (failingAudit) RecordTx(_ context.Context, _ *sql.Tx, _ auditlog.EntryInput) (auditlog.Entry, error) {
	return auditlog.Entry{}, errors.New("audit write failure")
}

func TestExecutionQueueClaimFrozenPayloadHeartbeatAndTriggersIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	bundle := seedApprovedAutomationPlan(t, ctx, h, "single")
	job := enqueuePrimaryJob(t, ctx, h, bundle)

	// 1. Mutate live test_cases row after enqueue: ClaimNextJob MUST preserve frozen_test_cases untouched!
	if _, err := h.db.ExecContext(ctx, `UPDATE test_cases SET title = 'MUTATED_LIVE_TITLE' WHERE id = $1`, bundle.TestCaseID); err != nil {
		t.Fatalf("mutate live test_case: %v", err)
	}

	// Empty worker ID must be rejected.
	if _, _, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "   "}); !errors.Is(err, execution.ErrValidation) {
		t.Fatalf("empty worker claim err = %v, want ErrValidation", err)
	}

	claimed, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{
		WorkerID:    "pw-worker-alpha",
		Modules:     []string{execution.ModuleAutomation},
		WorkerTypes: []string{execution.WorkerPlaywright},
	})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob failed: ok=%v err=%v", ok, err)
	}
	if claimed.ID != job.ID || claimed.Status != execution.StatusValidating || claimed.WorkerID == nil || *claimed.WorkerID != "pw-worker-alpha" {
		t.Fatalf("unexpected claimed job: %+v", claimed)
	}
	if claimed.LastHeartbeatAt != nil {
		t.Fatalf("expected nil last_heartbeat_at immediately on claim (grace period), got %v", claimed.LastHeartbeatAt)
	}

	var frozen []planhash.TestCaseSnapshot
	if err := json.Unmarshal(claimed.FrozenTestCases, &frozen); err != nil || len(frozen) != 1 {
		t.Fatalf("unmarshal claimed frozen_test_cases: len=%d err=%v", len(frozen), err)
	}
	if !strings.HasPrefix(frozen[0].Title, "Original Frozen Title") {
		t.Fatalf("frozen_test_cases leaked mutable live title: %q", frozen[0].Title)
	}

	// 2. Heartbeat ownership, unknown job, late timestamp, and status preservation.
	if _, err := h.execSvc.RecordHeartbeat(ctx, "99999999-9999-4999-8999-999999999999", "pw-worker-alpha", h.clock.Now()); !errors.Is(err, execution.ErrNotFound) {
		t.Fatalf("missing job heartbeat err = %v, want ErrNotFound", err)
	}
	if _, err := h.execSvc.RecordHeartbeat(ctx, job.ID, "pw-worker-intruder", h.clock.Now()); !errors.Is(err, execution.ErrWorkerMismatch) {
		t.Fatalf("mismatched worker heartbeat err = %v, want ErrWorkerMismatch", err)
	}

	h.clock.Advance(5 * time.Second)
	hb1Time := h.clock.Now()
	hbJob, err := h.execSvc.RecordHeartbeat(ctx, job.ID, "pw-worker-alpha", hb1Time)
	if err != nil {
		t.Fatalf("valid RecordHeartbeat err: %v", err)
	}
	if hbJob.Status != execution.StatusValidating || hbJob.LastHeartbeatAt == nil || !hbJob.LastHeartbeatAt.Equal(hb1Time) {
		t.Fatalf("unexpected heartbeat job state: %+v", hbJob)
	}

	// Out-of-order / late timestamp older than hb1Time must fail cleanly.
	if _, err := h.execSvc.RecordHeartbeat(ctx, job.ID, "pw-worker-alpha", hb1Time.Add(-2*time.Second)); !errors.Is(err, execution.ErrLateHeartbeat) {
		t.Fatalf("late heartbeat err = %v, want ErrLateHeartbeat", err)
	}

	// 3. Monotonic target_contacted enforcement & DB trigger defense.
	runningJob, err := h.execSvc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{})
	if err != nil || runningJob.Status != execution.StatusRunning {
		t.Fatalf("transition to Running: job=%+v err=%v", runningJob, err)
	}
	contactedJob, err := h.execSvc.MarkTargetContacted(ctx, job.ID)
	if err != nil || !contactedJob.TargetContacted {
		t.Fatalf("MarkTargetContacted err=%v target_contacted=%v", err, contactedJob.TargetContacted)
	}
	// Idempotent re-call.
	if contactedAgain, err := h.execSvc.MarkTargetContacted(ctx, job.ID); err != nil || !contactedAgain.TargetContacted {
		t.Fatalf("idempotent MarkTargetContacted err=%v", err)
	}
	// Attempting to clear target_contacted directly in SQL MUST fail due to trg_exec_jobs_target_contacted_monotonic.
	if _, err := h.db.ExecContext(ctx, `UPDATE execution_jobs SET target_contacted = FALSE WHERE id = $1`, job.ID); err == nil {
		t.Fatal("expected trg_exec_jobs_target_contacted_monotonic to block true->false reset")
	}

	// Approval gate blocks unapproved execution_jobs insert at SQL level.
	if _, err := h.db.ExecContext(ctx,
		`INSERT INTO execution_jobs (project_id, test_plan_id, approval_id, verified_plan_hash, module, worker_type, triggered_by)
		 VALUES ($1, $2, '99999999-9999-4999-8999-999999999999', $3, 'automation', 'playwright', $4)`,
		bundle.ProjectID, bundle.PlanID, bundle.Approval.PlanHash, bundle.UserID,
	); err == nil {
		t.Fatal("expected trg_exec_jobs_approval_gate to reject missing/unapproved approval")
	}

	// Transition Running -> Collecting -> Completed; terminal job rejects heartbeats and further transitions.
	if _, err := h.execSvc.Transition(ctx, job.ID, execution.StatusCollecting, execution.TransitionOptions{}); err != nil {
		t.Fatalf("transition Collecting: %v", err)
	}
	completed, err := h.execSvc.Transition(ctx, job.ID, execution.StatusCompleted, execution.TransitionOptions{})
	if err != nil || completed.Status != execution.StatusCompleted || completed.FinishedAt == nil {
		t.Fatalf("transition Completed: job=%+v err=%v", completed, err)
	}
	if _, err := h.execSvc.RecordHeartbeat(ctx, job.ID, "pw-worker-alpha", h.clock.Now().Add(time.Second)); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("heartbeat on terminal job err = %v, want ErrJobTerminal", err)
	}
	if _, err := h.execSvc.Transition(ctx, job.ID, execution.StatusFailed, execution.TransitionOptions{}); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("transition on terminal job err = %v, want ErrJobTerminal", err)
	}

	// 4. Plaintext secret in frozen_test_cases rejected before DB write.
	bundleSecret := seedApprovedAutomationPlan(t, ctx, h, "secret-check")
	txSec, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txSec: %v", err)
	}
	if _, err := h.execSvc.CreateQueuedTx(ctx, txSec, execution.CreateJobInput{
		AttemptNumber:    1,
		ProjectID:        bundleSecret.ProjectID,
		TestPlanID:       bundleSecret.PlanID,
		ApprovalID:       bundleSecret.Approval.ID,
		VerifiedPlanHash: bundleSecret.Approval.PlanHash,
		Module:           execution.ModuleAutomation,
		WorkerType:       execution.WorkerPlaywright,
		FrozenTestCases:  json.RawMessage(`[{"id":"55555555-5555-4555-8555-555555555555","target_id":"66666666-6666-4666-8666-666666666666","title":"Leak","test_data":{"password":"plain-password"}}]`),
		TriggeredBy:      bundleSecret.UserID,
	}); !errors.Is(err, execution.ErrFrozenPayloadSecretDetected) {
		_ = txSec.Rollback()
		t.Fatalf("expected ErrFrozenPayloadSecretDetected, got %v", err)
	}
	_ = txSec.Rollback()

	// 5. Rollback safety when audit write fails during ClaimNextJob.
	jobSec := enqueuePrimaryJob(t, ctx, h, bundleSecret)
	brokenExecSvc, err := execution.NewService(dbFromHarness(h), h.execRepo, failingAudit{})
	if err != nil {
		t.Fatalf("brokenExecSvc: %v", err)
	}
	if _, _, err := brokenExecSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-rollback"}); err == nil {
		t.Fatal("expected ClaimNextJob error when audit fails")
	}
	stillQueued, err := h.execSvc.GetByID(ctx, jobSec.ID)
	if err != nil || stillQueued.Status != execution.StatusQueued || stillQueued.WorkerID != nil {
		t.Fatalf("expected rollback leaving job Queued with nil worker, got status=%s worker=%v err=%v", stillQueued.Status, stillQueued.WorkerID, err)
	}

	if count, err := h.auditSvc.VerifyChain(ctx); err != nil || count == 0 {
		t.Fatalf("auditlog VerifyChain failed: count=%d err=%v", count, err)
	}
}

func dbFromHarness(h *execHarness) *sql.DB {
	return h.db
}

func TestExecutionQueueConcurrentWorkersNoDuplicateClaims(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const numJobs = 5
	const numWorkers = 10

	expectedIDs := make(map[string]bool, numJobs)
	for i := 0; i < numJobs; i++ {
		b := seedApprovedAutomationPlan(t, ctx, h, fmt.Sprintf("conc-%d", i))
		j := enqueuePrimaryJob(t, ctx, h, b)
		expectedIDs[j.ID] = true
	}

	startGate := make(chan struct{})
	var wg sync.WaitGroup
	type claimResult struct {
		workerID string
		job      execution.Job
		claimed  bool
		err      error
	}
	results := make(chan claimResult, numWorkers)

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		workerName := fmt.Sprintf("concurrent-worker-%02d", w)
		go func(wID string) {
			defer wg.Done()
			<-startGate
			job, claimed, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: wID})
			results <- claimResult{workerID: wID, job: job, claimed: claimed, err: err}
		}(workerName)
	}

	close(startGate)
	wg.Wait()
	close(results)

	claimedByJob := make(map[string]string, numJobs)
	emptyCount := 0
	for res := range results {
		if res.err != nil {
			t.Fatalf("worker %s unexpected claim err: %v", res.workerID, res.err)
		}
		if !res.claimed {
			emptyCount++
			continue
		}
		if prevWorker, dup := claimedByJob[res.job.ID]; dup {
			t.Fatalf("DUPLICATE CLAIM of job %s by %s and %s", res.job.ID, prevWorker, res.workerID)
		}
		if !expectedIDs[res.job.ID] {
			t.Fatalf("unexpected claimed job ID %s", res.job.ID)
		}
		if res.job.WorkerID == nil || *res.job.WorkerID != res.workerID {
			t.Fatalf("job %s assigned worker=%v, want %s", res.job.ID, res.job.WorkerID, res.workerID)
		}
		claimedByJob[res.job.ID] = res.workerID
	}

	if len(claimedByJob) != numJobs || emptyCount != numWorkers-numJobs {
		t.Fatalf("claimed=%d empty=%d, want claimed=%d empty=%d", len(claimedByJob), emptyCount, numJobs, numWorkers-numJobs)
	}

	if count, err := h.auditSvc.VerifyChain(ctx); err != nil || count == 0 {
		t.Fatalf("auditlog VerifyChain failed: count=%d err=%v", count, err)
	}
}

func TestStaleJobReaperAndConcurrentHeartbeatRaceIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Job A: in startup grace period (nil last_heartbeat_at) -> NOT reaped initially, then reaped past grace.
	bA := seedApprovedAutomationPlan(t, ctx, h, "reap-startup")
	jobA := enqueuePrimaryJob(t, ctx, h, bA)
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-startup"}); err != nil || !ok {
		t.Fatalf("claim jobA: ok=%v err=%v", ok, err)
	}

	reapCfg := execution.ReapConfig{
		HeartbeatTimeout: 45 * time.Second,
		StartupGrace:     60 * time.Second,
	}

	h.clock.Advance(30 * time.Second) // inside 60s grace
	rep1, err := h.execSvc.ReapStaleJobs(ctx, reapCfg)
	if err != nil || len(rep1.ReapedJobs) != 0 {
		t.Fatalf("job within grace period should not be reaped, got %d (err=%v)", len(rep1.ReapedJobs), err)
	}

	h.clock.Advance(35 * time.Second) // 65s total > 60s grace -> reaped idempotently!
	rep2, err := h.execSvc.ReapStaleJobs(ctx, reapCfg)
	if err != nil || len(rep2.ReapedJobs) != 1 || rep2.ReapedJobs[0].ID != jobA.ID {
		t.Fatalf("expected jobA reaped after startup grace, got %+v (err=%v)", rep2.ReapedJobs, err)
	}
	if rep2.ReapedJobs[0].FailureClassification == nil || *rep2.ReapedJobs[0].FailureClassification != execution.FailureInfraStartup {
		t.Fatalf("expected infra_startup_failure, got %v", rep2.ReapedJobs[0].FailureClassification)
	}
	// Idempotent 2nd call reaps 0 jobs.
	rep3, err := h.execSvc.ReapStaleJobs(ctx, reapCfg)
	if err != nil || len(rep3.ReapedJobs) != 0 {
		t.Fatalf("expected idempotent 2nd reap=0, got %d (err=%v)", len(rep3.ReapedJobs), err)
	}

	// Job B: concurrent race between legitimate owner heartbeat (updating lease) and stale reaper,
	// plus two workers competing on heartbeat!
	bB := seedApprovedAutomationPlan(t, ctx, h, "reap-race")
	jobB := enqueuePrimaryJob(t, ctx, h, bB)
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-race-owner"}); err != nil || !ok {
		t.Fatalf("claim jobB: ok=%v err=%v", ok, err)
	}
	if _, err := h.execSvc.Transition(ctx, jobB.ID, execution.StatusRunning, execution.TransitionOptions{}); err != nil {
		t.Fatalf("jobB Running: %v", err)
	}
	if _, err := h.execSvc.MarkTargetContacted(ctx, jobB.ID); err != nil {
		t.Fatalf("jobB MarkTargetContacted: %v", err)
	}
	hbInitial := h.clock.Now()
	if _, err := h.execSvc.RecordHeartbeat(ctx, jobB.ID, "w-race-owner", hbInitial); err != nil {
		t.Fatalf("jobB initial heartbeat: %v", err)
	}

	// Advance 46s so jobB is just past 45s HeartbeatTimeout if heartbeat doesn't win first.
	h.clock.Advance(46 * time.Second)
	hbNow := h.clock.Now()

	startGate := make(chan struct{})
	var wg sync.WaitGroup
	var intruderErr error
	var ownerHBErr error
	var reapErr error
	var reapCount atomic.Int64

	wg.Add(3)
	go func() {
		defer wg.Done()
		<-startGate
		_, ownerHBErr = h.execSvc.RecordHeartbeat(ctx, jobB.ID, "w-race-owner", hbNow)
	}()
	go func() {
		defer wg.Done()
		<-startGate
		_, intruderErr = h.execSvc.RecordHeartbeat(ctx, jobB.ID, "w-race-intruder", hbNow)
	}()
	go func() {
		defer wg.Done()
		<-startGate
		r, rErr := h.execSvc.ReapStaleJobs(ctx, reapCfg)
		reapErr = rErr
		reapCount.Store(int64(len(r.ReapedJobs)))
	}()

	close(startGate)
	wg.Wait()

	if !errors.Is(intruderErr, execution.ErrWorkerMismatch) && !errors.Is(intruderErr, execution.ErrJobTerminal) {
		t.Fatalf("intruder heartbeat must be rejected, got err=%v", intruderErr)
	}
	if reapErr != nil {
		t.Fatalf("reapErr: %v", reapErr)
	}

	finalB, err := h.execSvc.GetByID(ctx, jobB.ID)
	if err != nil {
		t.Fatalf("GetByID jobB: %v", err)
	}
	if !finalB.TargetContacted {
		t.Fatal("target_contacted must stay true after race/reap")
	}
	if reapCount.Load() == 1 {
		// Reaper won first: job is Failed, ownerHB must fail as terminal or if ownerHB ran before reap? Wait: if reap=1 then final status must be Failed.
		if finalB.Status != execution.StatusFailed {
			t.Fatalf("reaper reported reap=1 but status=%s", finalB.Status)
		}
		if ownerHBErr == nil {
			t.Fatal("reap won so concurrent/late heartbeat could not also succeed")
		}
	} else {
		// Owner heartbeat won first: job stays Running with refreshed hbNow, and reaper skipped it!
		if ownerHBErr != nil {
			t.Fatalf("reap skipped but ownerHB failed: %v", ownerHBErr)
		}
		if finalB.Status != execution.StatusRunning || finalB.LastHeartbeatAt == nil || !finalB.LastHeartbeatAt.Equal(hbNow) {
			t.Fatalf("expected Running with refreshed heartbeat %v, got status=%s hb=%v", hbNow, finalB.Status, finalB.LastHeartbeatAt)
		}
	}

	if count, err := h.auditSvc.VerifyChain(ctx); err != nil || count == 0 {
		t.Fatalf("auditlog VerifyChain failed: count=%d err=%v", count, err)
	}
}

func TestApprovalTTLSweeperAndConcurrentExecutionIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Seed:
	// - bExp: Approved unused -> expires at 24h+
	// - bRej: Rejected -> stays Rejected
	// - bInv: Invalidated -> stays Invalidated
	// - bActive: Consumed with Running job -> job keeps running, expired consumed approval blocks retry
	bExp := seedApprovedAutomationPlan(t, ctx, h, "ttl-exp")
	bRej := seedApprovedAutomationPlan(t, ctx, h, "ttl-rej")
	// Reject bRej's fresh plan request instead of approving: create new pending and reject it.
	reqRej, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bRej.UserID}, bRej.PlanID)
	var rejID string
	if err == nil {
		rejID = reqRej.ID
	} else {
		// bRej.Approval is already Approved from helper; mark it Rejected via a second clean plan.
		bRej2 := seedApprovedAutomationPlan(t, ctx, h, "ttl-rej2")
		_ = bRej2
	}

	// Build true Pending -> Rejected and Pending -> Invalidated approvals on dedicated plans.
	bOnlyRej := seedPendingPlanForTTLTest(t, ctx, h, "only-rej")
	rejApp, err := h.approvalSvc.Reject(ctx, approval.ActorContext{UserID: bOnlyRej.UserID}, bOnlyRej.PendingID, "Reject rationale check")
	if err != nil {
		t.Fatalf("Reject pending: %v", err)
	}
	_ = rejID

	bOnlyInv := seedPendingPlanForTTLTest(t, ctx, h, "only-inv")
	txInv, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txInv: %v", err)
	}
	if _, err := h.approvalSvc.InvalidateByPlanTx(ctx, txInv, bOnlyInv.UserID, nil, bOnlyInv.ProjectID, bOnlyInv.PlanID, "manual_invalidation"); err != nil {
		_ = txInv.Rollback()
		t.Fatalf("InvalidateByPlanTx: %v", err)
	}
	if err := txInv.Commit(); err != nil {
		t.Fatalf("commit txInv: %v", err)
	}

	bActive := seedApprovedAutomationPlan(t, ctx, h, "ttl-active-job")
	activeJob := enqueuePrimaryJob(t, ctx, h, bActive)
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-ttl-active"}); err != nil || !ok {
		t.Fatalf("claim activeJob: ok=%v err=%v", ok, err)
	}

	// Advance 25h past 24h TTL.
	h.clock.Advance(25 * time.Hour)

	// Concurrently run SweepExpiredApprovals AND try to consume bExp for execution!
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	var swept1 []string
	var sweepErr1 error
	var consumeErr error

	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startGate
		swept1, sweepErr1 = h.execSvc.SweepExpiredApprovals(ctx)
	}()
	go func() {
		defer wg.Done()
		<-startGate
		txC, err := h.db.BeginTx(ctx, nil)
		if err != nil {
			consumeErr = err
			return
		}
		_, consumeErr = h.approvalSvc.ConsumeForPrimaryExecutionTx(ctx, txC, approval.ActorContext{UserID: bExp.UserID}, bExp.Approval.ID, bExp.Approval.PlanHash)
		_ = txC.Rollback()
	}()
	close(startGate)
	wg.Wait()

	if sweepErr1 != nil {
		t.Fatalf("SweepExpiredApprovals err: %v", sweepErr1)
	}
	if !errors.Is(consumeErr, approval.ErrAlreadyExpired) && !errors.Is(consumeErr, approval.ErrInvalidTransition) {
		t.Fatalf("consuming expired approval must fail with ErrAlreadyExpired or ErrInvalidTransition, got %v", consumeErr)
	}

	// Verify Rejected and Invalidated remained untouched, and bExp became Expired.
	assertApprovalStatus := func(id, want string) {
		t.Helper()
		var st string
		if err := h.db.QueryRowContext(ctx, `SELECT status FROM approvals WHERE id = $1`, id).Scan(&st); err != nil {
			t.Fatalf("query approval %s status: %v", id, err)
		}
		if st != want {
			t.Fatalf("approval %s status=%s, want %s", id, st, want)
		}
	}
	assertApprovalStatus(bExp.Approval.ID, approval.StatusExpired)
	assertApprovalStatus(rejApp.ID, approval.StatusRejected)
	assertApprovalStatus(bOnlyInv.PendingID, approval.StatusInvalidated)
	if len(swept1) == 0 {
		t.Fatal("expected at least 1 expired approval swept")
	}

	// Idempotent 2nd sweep emits 0 changes.
	swept2, err := h.execSvc.SweepExpiredApprovals(ctx)
	if err != nil || len(swept2) != 0 {
		t.Fatalf("expected 2nd idempotent sweep = 0, got %v (err=%v)", swept2, err)
	}

	// Active job under expired consumed approval stays Validating (not cancelled by TTL sweeper),
	// while retry/new consumption on expired approval is blocked!
	activeNow, err := h.execSvc.GetByID(ctx, activeJob.ID)
	if err != nil || activeNow.Status != execution.StatusValidating {
		t.Fatalf("active job disrupted by approval TTL sweep: status=%s err=%v", activeNow.Status, err)
	}

	if count, err := h.auditSvc.VerifyChain(ctx); err != nil || count == 0 {
		t.Fatalf("auditlog VerifyChain failed: count=%d err=%v", count, err)
	}
}

type pendingBundle struct {
	UserID    string
	ProjectID string
	PlanID    string
	PendingID string
}

func seedPendingPlanForTTLTest(t *testing.T, ctx context.Context, h *execHarness, suffix string) pendingBundle {
	t.Helper()
	var userID, projID, tgtID, planID string
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO users (email, full_name, role, account_status)
		 VALUES ($1, 'QA Pending', 'qa_engineer', 'active') RETURNING id::text`,
		fmt.Sprintf("pending-%s@sentriq.local", suffix),
	).Scan(&userID); err != nil {
		t.Fatalf("seed pending user: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO projects (created_by, name) VALUES ($1, $2) RETURNING id::text`,
		userID, "Proj "+suffix,
	).Scan(&projID); err != nil {
		t.Fatalf("seed pending proj: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO project_targets (project_id, name, target_type, web_url, authorization_status)
		 VALUES ($1, $2, 'web_url', 'https://app.example.test', 'declared_authorized') RETURNING id::text`,
		projID, "Tgt "+suffix,
	).Scan(&tgtID); err != nil {
		t.Fatalf("seed pending target: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`INSERT INTO target_scopes (target_id, allowed_hosts, include_paths, exclude_paths, allowed_methods, updated_by)
		 VALUES ($1, '["app.example.test"]'::jsonb, '["/*"]'::jsonb, '[]'::jsonb, '["GET","POST"]'::jsonb, $2)`,
		tgtID, userID,
	); err != nil {
		t.Fatalf("seed pending scope: %v", err)
	}
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO test_plans (project_id, target_id, title, module, scan_mode, tools, parameters, plan_hash, status, created_by)
		 VALUES ($1, $2, $3, 'security', 'passive', '["zap"]'::jsonb, '{"timeout_seconds":600}'::jsonb, $4, 'ready', $5) RETURNING id::text`,
		projID, tgtID, "Sec Plan "+suffix, strings.Repeat("0", 64), userID,
	).Scan(&planID); err != nil {
		t.Fatalf("seed pending sec plan: %v", err)
	}
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, _ := h.db.BeginTx(ctx, nil)
	tgtState, _ := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, tgtID)
	sc, _ := scRepo.GetForUpdateTx(ctx, tx, tgtID)
	res, _, _ := plan.BuildCanonicalSnapshot(
		projID, planID, 1, plan.ModuleSecurity, plan.ScanModePassive,
		[]string{"zap"}, map[string]any{"timeout_seconds": 600},
		tgtState.Target, sc, nil,
	)
	_, _ = tx.ExecContext(ctx, `UPDATE test_plans SET plan_hash = $1 WHERE id = $2`, res.PlanHash, planID)
	_ = tx.Commit()

	reqApp, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: userID}, planID)
	if err != nil {
		t.Fatalf("RequestForPlan %s: %v", suffix, err)
	}
	return pendingBundle{
		UserID:    userID,
		ProjectID: projID,
		PlanID:    planID,
		PendingID: reqApp.ID,
	}
}
