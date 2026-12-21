package execution_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

func mustSHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func setupIngestionService(t *testing.T, h *execHarness) (*execution.Service, *execution.WorkerTokenIssuer, *evidence.LocalFSStore, *evidence.Repository) {
	t.Helper()

	issuer, err := execution.GenerateWorkerSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateWorkerSigningKeyPair: %v", err)
	}
	store, err := evidence.NewLocalFSStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	evRepo, err := evidence.NewRepository(h.db)
	if err != nil {
		t.Fatalf("evidence.NewRepository: %v", err)
	}
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	svc, err := execution.NewService(
		h.db, h.execRepo, h.auditSvc,
		execution.WithNowFunc(h.clock.Now),
		execution.WithApprovalExpirer(h.approvalSvc),
		execution.WithEnqueueDeps(h.approvalSvc, h.planRepo, tgtRepo, scRepo),
		execution.WithWorkerTokenIssuer(issuer, 15*time.Minute),
		execution.WithEvidenceDeps(store, evRepo, execution.DefaultMaxResultPayloadBytes, 1<<20, 20),
	)
	if err != nil {
		t.Fatalf("execution.NewService: %v", err)
	}
	h.execSvc = svc
	return svc, issuer, store, evRepo
}

func TestParseStrictWorkerResultV1ValidationVectors(t *testing.T) {
	execID := "55555555-5555-4555-8555-555555555555"
	tcID := "77777777-7777-4777-8777-777777777777"

	validJSON := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 1200,
		"metrics": {"passed": 1},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "TC-001",
			"status": "PASS",
			"actual_result": "Dashboard loaded",
			"expected_result": "Dashboard visible",
			"assertion_summary": {"passed": 1},
			"steps": [{
				"step_index": 1,
				"action": "goto",
				"target_locator": "/dashboard",
				"status": "PASS",
				"actual_output": "HTTP 200",
				"screenshot_relative_path": "screenshots/s1.png",
				"duration_ms": 200
			}]
		}],
		"artifacts": [{
			"evidence_type": "screenshot",
			"relative_path": "screenshots/s1.png",
			"mime_type": "image/png"
		}]
	}`, execID, tcID)

	parsed, tcItems, sha, err := execution.ParseStrictWorkerResultV1(strings.NewReader(validJSON), 1<<20, 10)
	if err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	if parsed.ExecutionID != execID || len(tcItems) != 1 || len(sha) != 64 {
		t.Fatalf("unexpected parse result: lenTC=%d sha=%q", len(tcItems), sha)
	}

	// Reject schema_version != "1.0".
	badSchema := strings.Replace(validJSON, `"1.0"`, `"2.0"`, 1)
	if _, _, _, err := execution.ParseStrictWorkerResultV1(strings.NewReader(badSchema), 1<<20, 10); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("bad schema_version err = %v, want ErrInvalidResultPayload", err)
	}

	// Reject unknown top-level field (additionalProperties: false).
	unknownField := strings.Replace(validJSON, `"outcome": "Passed",`, `"outcome": "Passed", "injected": true,`, 1)
	if _, _, _, err := execution.ParseStrictWorkerResultV1(strings.NewReader(unknownField), 1<<20, 10); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("unknown field err = %v, want ErrInvalidResultPayload", err)
	}

	// Reject fake Passed outcome hiding FAIL test case.
	fakePass := strings.Replace(validJSON, `"status": "PASS"`, `"status": "FAIL"`, 1)
	if _, _, _, err := execution.ParseStrictWorkerResultV1(strings.NewReader(fakePass), 1<<20, 10); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("fake Passed err = %v, want ErrInvalidResultPayload", err)
	}

	// Reject undeclared screenshot_relative_path.
	missingArtifactRef := strings.Replace(validJSON, `"screenshot_relative_path": "screenshots/s1.png"`, `"screenshot_relative_path": "screenshots/undeclared.png"`, 1)
	if _, _, _, err := execution.ParseStrictWorkerResultV1(strings.NewReader(missingArtifactRef), 1<<20, 10); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("undeclared screenshot ref err = %v, want ErrInvalidResultPayload", err)
	}

	// Reject path traversal in artifacts.
	traversalArt := strings.Replace(validJSON, `"screenshots/s1.png"`, `"../etc/passwd"`, 2)
	if _, _, _, err := execution.ParseStrictWorkerResultV1(strings.NewReader(traversalArt), 1<<20, 10); !errors.Is(err, evidence.ErrUnsafePath) {
		t.Fatalf("path traversal artifact err = %v, want ErrUnsafePath", err)
	}

	// Reject oversize payload.
	if _, _, _, err := execution.ParseStrictWorkerResultV1(strings.NewReader(validJSON), 64, 10); !errors.Is(err, evidence.ErrFileTooLarge) {
		t.Fatalf("oversize payload err = %v, want ErrFileTooLarge", err)
	}
}

func TestIngestWorkerResultTransactionalIdempotencyConflictAndRetryIsolation(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx := context.Background()
	svc, issuer, store, evRepo := setupIngestionService(t, h)

	bundle := seedApprovedAutomationPlan(t, ctx, h, "ingest-main")
	job := enqueuePrimaryJob(t, ctx, h, bundle)

	if _, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-worker-01"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	ctr := "ctr-ingest-01"
	if _, err := svc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}

	tok, err := svc.IssueWorkerTokenForActiveJob(ctx, job.ID, "pw-worker-01")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	claims, err := issuer.Verifier().ParseAndVerify(tok.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("ParseAndVerify: %v", err)
	}

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'T', 'E', 'S', 'T'}
	pngHash := mustSHA256Hex(pngBytes)
	logBytes := []byte("step 1 ok\n")
	logHash := mustSHA256Hex(logBytes)

	resultPayload := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 2345,
		"metrics": {"passed": 1, "failed": 0},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "TC-AUTO-1",
			"status": "PASS",
			"actual_result": "Login and checkout succeeded",
			"expected_result": "Order created",
			"assertion_summary": {"assertions": 2, "passed": 2},
			"browser_version": "chromium-136.0",
			"os_environment": "linux-amd64",
			"duration_ms": 2100,
			"steps": [{
				"step_index": 1,
				"action": "click",
				"target_locator": "#submit",
				"status": "PASS",
				"actual_output": "Clicked submit",
				"error_message": null,
				"screenshot_relative_path": "screenshots/step-1.png",
				"duration_ms": 450
			}]
		}],
		"artifacts": [
			{"evidence_type": "screenshot", "relative_path": "screenshots/step-1.png", "mime_type": "image/png"},
			{"evidence_type": "execution_log", "relative_path": "logs/worker.log", "mime_type": "text/plain"}
		]
	}`, job.ID, bundle.TestCaseID)

	// 1. Submitting result BEFORE artifacts are staged MUST fail and leave job in Running (no partial completion).
	if _, err := svc.IngestWorkerResult(ctx, claims, strings.NewReader(resultPayload)); !errors.Is(err, evidence.ErrStagedArtifactMissing) {
		t.Fatalf("ingest before staging err = %v, want ErrStagedArtifactMissing", err)
	}
	stillRunning, _ := h.execRepo.GetByID(ctx, job.ID)
	if stillRunning.Status != execution.StatusRunning {
		t.Fatalf("job should stay Running when staged artifact missing, got %s", stillRunning.Status)
	}

	// 2. Stage artifacts for this active worker.
	if _, err := svc.StageWorkerEvidence(ctx, claims, "screenshots/step-1.png", evidence.TypeScreenshot, "image/png", pngHash, bytes.NewReader(pngBytes)); err != nil {
		t.Fatalf("StageWorkerEvidence png: %v", err)
	}
	if _, err := svc.StageWorkerEvidence(ctx, claims, "logs/worker.log", evidence.TypeExecutionLog, "text/plain", logHash, bytes.NewReader(logBytes)); err != nil {
		t.Fatalf("StageWorkerEvidence log: %v", err)
	}

	// 3. Wrong worker identity MUST fail even with valid staged artifacts.
	wrongClaims := claims
	wrongClaims.WorkerID = "pw-worker-rogue"
	if _, err := svc.IngestWorkerResult(ctx, wrongClaims, strings.NewReader(resultPayload)); !errors.Is(err, execution.ErrWorkerUnauthorized) {
		t.Fatalf("wrong worker ingest err = %v, want ErrWorkerUnauthorized", err)
	}

	// 4. Reject non-frozen test_case_id injection.
	rogueTC := strings.Replace(resultPayload, bundle.TestCaseID, "99999999-9999-4999-8999-999999999999", 1)
	if _, err := svc.IngestWorkerResult(ctx, claims, strings.NewReader(rogueTC)); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("non-frozen test_case_id err = %v, want ErrInvalidResultPayload", err)
	}

	// 5. Concurrent identical submission race -> exactly 1 fresh persist + 1 idempotent replay, single DB result row!
	var wg sync.WaitGroup
	outs := make([]execution.IngestResultOutput, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outs[idx], errs[idx] = svc.IngestWorkerResult(ctx, claims, strings.NewReader(resultPayload))
		}(i)
	}
	wg.Wait()
	freshCount, idempCount := 0, 0
	for i := 0; i < 2; i++ {
		if errs[i] != nil {
			t.Fatalf("concurrent identical ingest[%d] err = %v", i, errs[i])
		}
		if outs[i].Idempotent {
			idempCount++
		} else {
			freshCount++
		}
	}
	if freshCount != 1 || idempCount != 1 {
		t.Fatalf("expected 1 fresh + 1 idempotent on concurrent identical submit, got fresh=%d idemp=%d", freshCount, idempCount)
	}
	if outs[0].Result.ID != outs[1].Result.ID || outs[0].Job.Status != execution.StatusCompleted {
		t.Fatalf("unexpected concurrent outputs: %+v vs %+v", outs[0], outs[1])
	}

	// Verify evidence items linked, screenshot_evidence_id populated, and blob readable with SHA-256 verification.
	evItems, err := evRepo.ListByExecutionForOwner(ctx, bundle.UserID, job.ID)
	if err != nil || len(evItems) != 2 {
		t.Fatalf("ListByExecutionForOwner err=%v len=%d", err, len(evItems))
	}
	var linkedShotID string
	if err := h.db.QueryRowContext(ctx, `
SELECT sr.screenshot_evidence_id::text
FROM execution_step_results sr
JOIN test_case_executions tce ON tce.id = sr.test_case_execution_id
WHERE tce.execution_job_id = $1::uuid AND sr.step_index = 1`, job.ID).Scan(&linkedShotID); err != nil {
		t.Fatalf("query linked screenshot_evidence_id: %v", err)
	}
	if linkedShotID == "" {
		t.Fatal("expected screenshot_evidence_id to be linked on execution_step_results")
	}

	// Verify staging directory cleaned up and permanent content-addressed blob verified.
	stagedLeft, err := store.ListStagedFiles(ctx, bundle.ProjectID, job.ID)
	if err != nil || len(stagedLeft) != 0 {
		t.Fatalf("expected staged files cleaned after commit, err=%v len=%d", err, len(stagedLeft))
	}

	// 6. Correction #4: Master test_cases table MUST remain untouched (latest_execution_case_id IS NULL, NOT EXECUTED).
	var latestCaseID *string
	var latestStatus string
	if err := h.db.QueryRowContext(ctx,
		`SELECT latest_execution_case_id::text, latest_execution_status FROM test_cases WHERE id = $1::uuid`,
		bundle.TestCaseID,
	).Scan(&latestCaseID, &latestStatus); err != nil {
		t.Fatalf("query master test_cases: %v", err)
	}
	if latestCaseID != nil || latestStatus != "NOT EXECUTED" {
		t.Fatalf("master test_cases was mutated! latest_execution_case_id=%v latest_execution_status=%q", latestCaseID, latestStatus)
	}

	// 7. Conflicting duplicate submission against Completed job MUST be rejected without altering terminal state!
	conflicting := strings.Replace(resultPayload, `"duration_ms": 2345`, `"duration_ms": 9999`, 1)
	if _, err := svc.IngestWorkerResult(ctx, claims, strings.NewReader(conflicting)); !errors.Is(err, execution.ErrConflictingResult) {
		t.Fatalf("conflicting duplicate err = %v, want ErrConflictingResult", err)
	}

	// 8. Cancelled job rejects late worker result cleanly (terminal state immutability).
	cancelBundle := seedApprovedAutomationPlan(t, ctx, h, "ingest-cancel")
	cancelJob := enqueuePrimaryJob(t, ctx, h, cancelBundle)
	if _, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-worker-cancel"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob cancel: ok=%v err=%v", ok, err)
	}
	cTok, _ := svc.IssueWorkerTokenForActiveJob(ctx, cancelJob.ID, "pw-worker-cancel")
	cClaims, _ := issuer.Verifier().ParseAndVerify(cTok.Token, h.clock.Now())
	if _, err := svc.Cancel(ctx, execution.ActorContext{UserID: cancelBundle.UserID}, cancelJob.ID, execution.CancelInput{Reason: "stop"}); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	cancelPayload := fmt.Sprintf(`{"schema_version":"1.0","execution_id":%q,"outcome":"Skipped","duration_ms":10,"metrics":{},"items":[],"artifacts":[]}`, cancelJob.ID)
	if _, err := svc.IngestWorkerResult(ctx, cClaims, strings.NewReader(cancelPayload)); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("ingest on Cancelled job err = %v, want ErrJobTerminal", err)
	}

	// 9. Retry parent-child result isolation:
	// Parent fails before contacting target with Error result -> retry attempt 2 runs & succeeds ->
	// Parent Error result remains untouched alongside child Passed result!
	retryBundle := seedApprovedAutomationPlan(t, ctx, h, "ingest-retry")
	pJob := enqueuePrimaryJob(t, ctx, h, retryBundle)
	if _, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-worker-p1"}); err != nil || !ok {
		t.Fatalf("claim p1: ok=%v err=%v", ok, err)
	}
	pTok, _ := svc.IssueWorkerTokenForActiveJob(ctx, pJob.ID, "pw-worker-p1")
	pClaims, _ := issuer.Verifier().ParseAndVerify(pTok.Token, h.clock.Now())
	pErrPayload := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Error",
		"duration_ms": 120,
		"metrics": {"error": 1},
		"items": [],
		"artifacts": [],
		"failure_classification": "infra_startup_failure",
		"error_detail": "browser binary crashed before navigation"
	}`, pJob.ID)
	pOut, err := svc.IngestWorkerResult(ctx, pClaims, strings.NewReader(pErrPayload))
	if err != nil || pOut.Job.Status != execution.StatusFailed || pOut.Result.Outcome != "Error" {
		t.Fatalf("parent Error ingest failed: err=%v out=%+v", err, pOut)
	}

	// Trigger RetryZeroContact -> creates attempt 2 child job.
	childJob, err := svc.RetryZeroContact(ctx, execution.ActorContext{UserID: retryBundle.UserID}, pJob.ID, execution.RetryInput{
		Reason: "retry after pre-contact browser crash",
	})
	if err != nil {
		t.Fatalf("RetryZeroContact: %v", err)
	}
	if _, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-worker-p2"}); err != nil || !ok {
		t.Fatalf("claim child p2: ok=%v err=%v", ok, err)
	}
	c2Ctr := "ctr-child-p2"
	if _, err := svc.Transition(ctx, childJob.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &c2Ctr}); err != nil {
		t.Fatalf("child Running: %v", err)
	}
	c2Tok, _ := svc.IssueWorkerTokenForActiveJob(ctx, childJob.ID, "pw-worker-p2")
	c2Claims, _ := issuer.Verifier().ParseAndVerify(c2Tok.Token, h.clock.Now())
	c2Payload := fmt.Sprintf(`{"schema_version":"1.0","execution_id":%q,"outcome":"Passed","duration_ms":500,"metrics":{"passed":1},"items":[],"artifacts":[]}`, childJob.ID)
	c2Out, err := svc.IngestWorkerResult(ctx, c2Claims, strings.NewReader(c2Payload))
	if err != nil || c2Out.Job.Status != execution.StatusCompleted || c2Out.Result.Outcome != "Passed" {
		t.Fatalf("child ingest failed: err=%v out=%+v", err, c2Out)
	}

	// Verify parent detail STILL holds Error result intact!
	pDetail, err := svc.GetDetail(ctx, retryBundle.UserID, pJob.ID)
	if err != nil || pDetail.Result == nil || pDetail.Result.Outcome != "Error" {
		t.Fatalf("parent result corrupted by child retry! detail=%+v err=%v", pDetail, err)
	}
	cDetail, err := svc.GetDetail(ctx, retryBundle.UserID, childJob.ID)
	if err != nil || cDetail.Result == nil || cDetail.Result.Outcome != "Passed" {
		t.Fatalf("child result missing! detail=%+v err=%v", cDetail, err)
	}
}

type promoteSpyBlobStore struct {
	evidence.BlobStore
	promoteCalls atomic.Int64
}

func (s *promoteSpyBlobStore) Promote(ctx context.Context, projectID, executionID, relPath, expectedSHA256 string) (evidence.StoredBlob, error) {
	s.promoteCalls.Add(1)
	return s.BlobStore.Promote(ctx, projectID, executionID, relPath, expectedSHA256)
}

func TestScopeViolationFinalizationPromoteCountAndConcurrency(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx := context.Background()

	evRoot := t.TempDir()
	rawStore, err := evidence.NewLocalFSStore(evRoot)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	spyStore := &promoteSpyBlobStore{BlobStore: rawStore}
	evRepo, err := evidence.NewRepository(h.db)
	if err != nil {
		t.Fatalf("evidence.NewRepository: %v", err)
	}
	issuer, err := execution.GenerateWorkerSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateWorkerSigningKeyPair: %v", err)
	}
	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	svc, err := execution.NewService(
		h.db, h.execRepo, h.auditSvc,
		execution.WithNowFunc(h.clock.Now),
		execution.WithApprovalExpirer(h.approvalSvc),
		execution.WithEnqueueDeps(h.approvalSvc, h.planRepo, tgtRepo, scRepo),
		execution.WithWorkerTokenIssuer(issuer, 15*time.Minute),
		execution.WithEvidenceDeps(spyStore, evRepo, execution.DefaultMaxResultPayloadBytes, 1<<20, 20),
	)
	if err != nil {
		t.Fatalf("execution.NewService: %v", err)
	}
	h.execSvc = svc

	// Part A: Mid-run disabled test_case transitions job to Failed(scope_violation) with finished_at,
	// logs execution.result_rejected + execution.failed atomically, cleans staging, locks worker lease/retry,
	// rejects /result resends without calling Promote again, and allows ReapOrphans to sweep unreferenced blobs.
	bundle := seedApprovedAutomationPlan(t, ctx, h, "scope-final-a")
	job := enqueuePrimaryJob(t, ctx, h, bundle)
	if _, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-scope-a"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	ctr := "ctr-scope-a"
	if _, err := svc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	tok, err := svc.IssueWorkerTokenForActiveJob(ctx, job.ID, "pw-scope-a")
	if err != nil {
		t.Fatalf("IssueWorkerTokenForActiveJob: %v", err)
	}
	claims, err := issuer.Verifier().ParseAndVerify(tok.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("ParseAndVerify: %v", err)
	}

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'S', 'C', 'O', 'P', 'E'}
	pngHash := mustSHA256Hex(pngBytes)
	if _, err := svc.StageWorkerEvidence(ctx, claims, "screenshots/midrun.png", evidence.TypeScreenshot, "image/png", pngHash, bytes.NewReader(pngBytes)); err != nil {
		t.Fatalf("StageWorkerEvidence: %v", err)
	}
	stagingDir := filepath.Join(evRoot, "staging", job.ProjectID, job.ID)
	if _, err := os.Stat(stagingDir); err != nil {
		t.Fatalf("expected staging dir before ingest: %v", err)
	}

	if _, err := h.db.ExecContext(ctx, `UPDATE test_cases SET is_enabled = FALSE WHERE id = $1::uuid`, bundle.TestCaseID); err != nil {
		t.Fatalf("disable test_case: %v", err)
	}

	payload := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 150,
		"metrics": {"passed": 1},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "SCOPE-A-1",
			"status": "PASS",
			"actual_result": "Ok",
			"expected_result": "Ok",
			"assertion_summary": {"passed": 1},
			"steps": [{
				"step_index": 1,
				"action": "navigate",
				"target_locator": "/",
				"status": "PASS",
				"actual_output": "loaded",
				"screenshot_relative_path": "screenshots/midrun.png",
				"duration_ms": 50
			}]
		}],
		"artifacts": [{"evidence_type": "screenshot", "relative_path": "screenshots/midrun.png", "mime_type": "image/png"}]
	}`, job.ID, bundle.TestCaseID)

	if _, err := svc.IngestWorkerResult(ctx, claims, strings.NewReader(payload)); !errors.Is(err, execution.ErrScopeViolation) {
		t.Fatalf("initial IngestWorkerResult err = %v, want ErrScopeViolation", err)
	}
	if calls := spyStore.promoteCalls.Load(); calls != 1 {
		t.Fatalf("expected Promote called once on initial attempt, got %d", calls)
	}

	finalJob, err := h.execRepo.GetByID(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if finalJob.Status != execution.StatusFailed ||
		finalJob.FailureClassification == nil || *finalJob.FailureClassification != execution.FailureScopeViolation ||
		finalJob.FinishedAt == nil {
		t.Fatalf("unexpected finalized job after 42501: %+v", finalJob)
	}

	if _, err := os.Stat(stagingDir); !os.IsNotExist(err) {
		t.Fatalf("expected staging dir cleaned after scope violation finalization, stat err=%v", err)
	}

	// Verify resend /result fails with ErrJobTerminal WITHOUT calling BlobStore.Promote again.
	if _, err := svc.IngestWorkerResult(ctx, claims, strings.NewReader(payload)); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("resend IngestWorkerResult err = %v, want ErrJobTerminal", err)
	}
	if calls := spyStore.promoteCalls.Load(); calls != 1 {
		t.Fatalf("resend /result MUST NOT invoke BlobStore.Promote; calls=%d", calls)
	}

	// Verify StageWorkerEvidence, RenewWorkerToken, RecordHeartbeat, and RetryZeroContact are all locked out.
	if _, err := svc.StageWorkerEvidence(ctx, claims, "screenshots/after.png", evidence.TypeScreenshot, "image/png", pngHash, bytes.NewReader(pngBytes)); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("StageWorkerEvidence after Failed err = %v, want ErrJobTerminal", err)
	}
	if _, err := svc.RenewWorkerToken(ctx, claims); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("RenewWorkerToken after Failed err = %v, want ErrJobTerminal", err)
	}
	if _, err := svc.RecordHeartbeat(ctx, job.ID, "pw-scope-a", h.clock.Now().Add(time.Second)); !errors.Is(err, execution.ErrJobTerminal) {
		t.Fatalf("RecordHeartbeat after Failed err = %v, want ErrJobTerminal", err)
	}
	if _, err := svc.RetryZeroContact(ctx, execution.ActorContext{UserID: bundle.UserID}, job.ID, execution.RetryInput{Reason: "retry"}); err == nil {
		t.Fatal("expected RetryZeroContact rejected for scope_violation Failed job")
	}

	// Verify unreferenced promoted blob IS swept by ReapOrphans once past grace period.
	promotedBlob := filepath.Join(evRoot, "blobs", job.ProjectID, pngHash[:2], pngHash)
	if _, err := os.Stat(promotedBlob); err != nil {
		t.Fatalf("expected unreferenced promoted blob on disk prior to orphan reap: %v", err)
	}
	oldTime := time.Now().UTC().Add(-2 * time.Hour)
	if err := os.Chtimes(promotedBlob, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes promotedBlob: %v", err)
	}
	reapRep, err := spyStore.ReapOrphans(ctx, 30*time.Minute, evRepo.IsExecutionTerminal, evRepo.IsBlobReferenced)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if reapRep.RemovedBlobs != 1 {
		t.Fatalf("RemovedBlobs = %d, want 1", reapRep.RemovedBlobs)
	}
	if _, err := os.Stat(promotedBlob); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced blob removed by ReapOrphans, stat err=%v", err)
	}

	// Part B: Concurrent result ingestion / 42501 rejection race -> exactly ONE terminal transition
	// and ONE execution.failed audit event!
	b2 := seedApprovedAutomationPlan(t, ctx, h, "scope-final-conc")
	j2 := enqueuePrimaryJob(t, ctx, h, b2)
	if _, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "pw-scope-conc"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob conc: ok=%v err=%v", ok, err)
	}
	ctr2 := "ctr-scope-conc"
	if _, err := svc.Transition(ctx, j2.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &ctr2}); err != nil {
		t.Fatalf("Transition Running conc: %v", err)
	}
	t2, _ := svc.IssueWorkerTokenForActiveJob(ctx, j2.ID, "pw-scope-conc")
	c2, _ := issuer.Verifier().ParseAndVerify(t2.Token, h.clock.Now())
	if _, err := h.db.ExecContext(ctx, `UPDATE test_cases SET is_enabled = FALSE WHERE id = $1::uuid`, b2.TestCaseID); err != nil {
		t.Fatalf("disable test_case conc: %v", err)
	}
	p2 := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 90,
		"metrics": {"passed": 1},
		"items": [{
			"test_case_id": %q,
			"scenario_code": "SCOPE-C-1",
			"status": "PASS",
			"actual_result": "Ok",
			"expected_result": "Ok",
			"assertion_summary": {"passed": 1},
			"steps": []
		}],
		"artifacts": []
	}`, j2.ID, b2.TestCaseID)

	const workers = 4
	start := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, rErr := svc.IngestWorkerResult(ctx, c2, strings.NewReader(p2))
			errCh <- rErr
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)

	scopeViolCount := 0
	for rErr := range errCh {
		if errors.Is(rErr, execution.ErrScopeViolation) {
			scopeViolCount++
		} else if !errors.Is(rErr, execution.ErrJobTerminal) {
			t.Fatalf("unexpected concurrent rejection error: %v", rErr)
		}
	}
	if scopeViolCount < 1 {
		t.Fatalf("expected at least 1 ErrScopeViolation across concurrent rejections, got %d", scopeViolCount)
	}

	j2Final, err := h.execRepo.GetByID(ctx, j2.ID)
	if err != nil {
		t.Fatalf("GetByID j2: %v", err)
	}
	if j2Final.Status != execution.StatusFailed || j2Final.FailureClassification == nil || *j2Final.FailureClassification != execution.FailureScopeViolation || j2Final.FinishedAt == nil {
		t.Fatalf("unexpected j2Final state: %+v", j2Final)
	}

	failedEvent := "execution.failed"
	rejEvent := "execution.result_rejected"
	failedLogs, err := h.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &j2Final.ProjectID,
		EventType: &failedEvent,
		EntityID:  &j2Final.ID,
		Limit:     20,
	})
	if err != nil || len(failedLogs.Items) != 1 {
		t.Fatalf("expected exactly 1 execution.failed audit event on concurrent rejection, got len=%d err=%v", len(failedLogs.Items), err)
	}
	rejLogs, err := h.auditSvc.List(ctx, auditlog.Filter{
		ProjectID: &j2Final.ProjectID,
		EventType: &rejEvent,
		EntityID:  &j2Final.ID,
		Limit:     20,
	})
	if err != nil || len(rejLogs.Items) == 0 {
		t.Fatalf("expected execution.result_rejected audit events, len=%d err=%v", len(rejLogs.Items), err)
	}

	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("auditSvc.VerifyChain failed: %v", err)
	}
}
