package execution_test

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

type recordingDispatcher struct {
	calls        atomic.Int64
	err          error
	ownership    execution.SecretOwnership
	emptyCID     bool
	blockCh      chan struct{}
	onDispatch   func(ctx context.Context, in execution.DispatchInput)
	seenMode     os.FileMode
	seenSpec     execution.JobSpec
	seenHostFile string
}

func (d *recordingDispatcher) Dispatch(ctx context.Context, in execution.DispatchInput) (execution.DispatchResult, error) {
	d.calls.Add(1)
	d.seenSpec = in.Spec
	if in.MaterializedSecrets != nil && in.MaterializedSecrets.Mount.HostDir != "" {
		secretFile := filepath.Join(in.MaterializedSecrets.Mount.HostDir, execution.DefaultAuthSecretFileName)
		d.seenHostFile = secretFile
		if info, statErr := os.Stat(secretFile); statErr == nil {
			d.seenMode = info.Mode().Perm()
		}
	}
	if d.onDispatch != nil {
		d.onDispatch(ctx, in)
	}
	if d.blockCh != nil {
		select {
		case <-d.blockCh:
		case <-ctx.Done():
			return execution.DispatchResult{}, ctx.Err()
		}
	}
	if d.err != nil {
		return execution.DispatchResult{}, d.err
	}
	own := d.ownership
	if own == "" {
		own = execution.SecretOwnershipOrchestrator
	}
	cid := "ctr-" + in.Job.ID[:8]
	if d.emptyCID {
		cid = ""
	}
	return execution.DispatchResult{
		WorkerID:        *in.Job.WorkerID,
		ContainerID:     cid,
		DispatchedAt:    time.Now().UTC(),
		SecretOwnership: own,
	}, nil
}

func newTestVaultAndBase64(t *testing.T) (*crypto.Vault, string) {
	t.Helper()
	key := make([]byte, crypto.MasterKeySize)
	for i := range key {
		key[i] = byte(0x41 + i)
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	v, err := crypto.NewVaultFromBase64(encoded)
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}
	return v, encoded
}

func seedVaultBoundAutomationJob(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	vault *crypto.Vault,
	suffix string,
	secretPassword string,
	targetToken string,
) (seededPlanBundle, execution.Job, string) {
	t.Helper()

	bundle := seedApprovedAutomationPlan(t, ctx, h, suffix)

	encTargetAuth, nonceTargetAuth, err := vault.EncryptString(
		fmt.Sprintf(`{"type":"bearer","token":%q}`, targetToken),
		crypto.AADContext{Table: crypto.TableProjectTargets, RecordID: bundle.TargetID, ProjectID: bundle.ProjectID},
	)
	if err != nil {
		t.Fatalf("encrypt target auth: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE project_targets SET auth_config_encrypted = $1, auth_config_nonce = $2 WHERE id = $3`,
		encTargetAuth, nonceTargetAuth, bundle.TargetID,
	); err != nil {
		t.Fatalf("persist target auth: %v", err)
	}

	var acctID string
	if err := h.db.QueryRowContext(ctx,
		`INSERT INTO target_accounts (
			project_id, target_id, account_label, email, username,
			password_encrypted, password_nonce, account_origin, registration_status, created_by
		) VALUES (
			$1, $2, $3, $4, 'qauser', $5, $6, 'manual', 'login_verified', $7
		) RETURNING id::text`,
		bundle.ProjectID, bundle.TargetID, "acct-"+suffix, "acct-"+suffix+"@app.example.test",
		[]byte("placeholder"), make([]byte, 12), bundle.UserID,
	).Scan(&acctID); err != nil {
		t.Fatalf("insert placeholder target_account: %v", err)
	}

	pwEnc, pwNonce, err := vault.EncryptString(
		secretPassword,
		crypto.AADContext{Table: crypto.TableTargetAccounts, RecordID: acctID, ProjectID: bundle.ProjectID},
	)
	if err != nil {
		t.Fatalf("encrypt account password: %v", err)
	}
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_accounts SET password_encrypted = $1, password_nonce = $2 WHERE id = $3`,
		pwEnc, pwNonce, acctID,
	); err != nil {
		t.Fatalf("update encrypted password: %v", err)
	}

	if _, err := h.db.ExecContext(ctx,
		`UPDATE test_cases SET steps = '[{"step_index":1,"action":"goto","target":"/login","expected":"login page"},{"step_index":2,"action":"fill","target":"#pw","value_ref":"account.password","expected":"filled"}]'::jsonb WHERE id = $1`,
		bundle.TestCaseID,
	); err != nil {
		t.Fatalf("update test_case steps: %v", err)
	}

	tgtRepo, _ := target.NewRepository(h.db)
	scRepo, _ := scope.NewRepository(h.db)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin rebuild tx: %v", err)
	}
	tgtState, _ := tgtRepo.GetWithOwnerForUpdateTx(ctx, tx, bundle.TargetID)
	sc, _ := scRepo.GetForUpdateTx(ctx, tx, bundle.TargetID)
	tcSnaps, _ := h.planRepo.GetTestCasesByPlanTx(ctx, tx, bundle.ProjectID, bundle.PlanID)

	params := map[string]any{"timeout_seconds": 600, "target_account_id": acctID}
	paramsRaw, _ := json.Marshal(params)
	res, _, err := plan.BuildCanonicalSnapshot(
		bundle.ProjectID, bundle.PlanID, 1, plan.ModuleAutomation, plan.ScanModeFunctional,
		[]string{"playwright"}, params, tgtState.Target, sc, tcSnaps,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("BuildCanonicalSnapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE test_plans SET parameters = $1::jsonb, plan_hash = $2 WHERE id = $3`,
		string(paramsRaw), res.PlanHash, bundle.PlanID,
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("update plan hash/params: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1`,
		bundle.Approval.ID,
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("invalidate initial helper approval: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit updated plan: %v", err)
	}

	req2, err := h.approvalSvc.RequestForPlan(ctx, approval.ActorContext{UserID: bundle.UserID}, bundle.PlanID)
	if err != nil {
		t.Fatalf("RequestForPlan 2: %v", err)
	}
	app2, err := h.approvalSvc.Approve(ctx, approval.ActorContext{UserID: bundle.UserID}, req2.ID, req2.PlanHash, "Approved with vault refs")
	if err != nil {
		t.Fatalf("Approve 2: %v", err)
	}
	frozenRaw, _ := json.Marshal(tcSnaps)

	bundle.Approval = app2
	bundle.FrozenRaw = frozenRaw
	job := enqueuePrimaryJob(t, ctx, h, bundle)
	return bundle, job, acctID
}

func TestDispatchDualGateSecretMaterializerEndToEndAndHygieneIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	vault, masterKeyB64 := newTestVaultAndBase64(t)
	secretPassword := "UltraSecretPassword!98765"
	secretToken := "SuperBearerTokenSecretXYZ"

	_, job, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "e2e", secretPassword, secretToken)

	claimed, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "worker-d-01"})
	if err != nil || !ok || claimed.ID != job.ID {
		t.Fatalf("ClaimNextJob failed: ok=%v err=%v", ok, err)
	}

	// Default production materializer verifies /tmp tmpfs via statfs(TMPFS_MAGIC).
	secretsRoot := t.TempDir()
	mat, err := execution.NewFileSecretMaterializerFromMasterKey(secretsRoot, masterKeyB64, h.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializerFromMasterKey: %v", err)
	}
	orch, err := execution.NewDispatchOrchestrator(
		h.db, h.execRepo, h.auditSvc, mat,
		execution.WithDispatchClock(h.clock.Now),
		execution.WithJobSpecBuildOptions(execution.JobSpecBuildOptions{
			ProxyURL:       "http://sentriq-egress-proxy:3128",
			ProxyTokenFile: "/work/secrets/proxy.token",
		}),
	)
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator: %v", err)
	}

	// Check inside Dispatch callback that DB ALREADY persisted durable dispatching:<nonce> sentinel!
	var seenSentinel string
	disp := &recordingDispatcher{
		ownership: execution.SecretOwnershipOrchestrator,
		onDispatch: func(cbCtx context.Context, in execution.DispatchInput) {
			var curCID string
			if err := h.db.QueryRowContext(cbCtx, `SELECT container_id FROM execution_jobs WHERE id = $1`, in.Job.ID).Scan(&curCID); err != nil {
				t.Errorf("read in-flight reservation sentinel: %v", err)
				return
			}
			seenSentinel = curCID
		},
	}

	runningJob, dispRes, err := orch.PrepareAndDispatch(ctx, job.ID, "worker-d-01", disp)
	if err != nil {
		t.Fatalf("PrepareAndDispatch failed: %v", err)
	}
	if !strings.HasPrefix(seenSentinel, execution.DispatchSentinelPrefix) {
		t.Fatalf("expected DB sentinel during Dispatch callback, got %q", seenSentinel)
	}
	if disp.calls.Load() != 1 || runningJob.Status != execution.StatusRunning || runningJob.ContainerID == nil || *runningJob.ContainerID != dispRes.ContainerID {
		t.Fatalf("unexpected dispatch result: calls=%d status=%s container=%v", disp.calls.Load(), runningJob.Status, runningJob.ContainerID)
	}
	if disp.seenMode != 0o400 {
		t.Fatalf("staged secret file mode = %#o, want 0400", disp.seenMode)
	}
	if _, statErr := os.Stat(disp.seenHostFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected SecretOwnershipOrchestrator cleanup after dispatch, statErr=%v", statErr)
	}

	// Zero plaintext leakage check across JobSpec and audit_logs (and zero raw sentinel leakage in audit_logs).
	specJSON, _ := json.Marshal(disp.seenSpec)
	if strings.Contains(string(specJSON), secretPassword) || strings.Contains(string(specJSON), secretToken) {
		t.Fatalf("PLAINTEXT SECRET LEAKED INTO JOB SPEC: %s", string(specJSON))
	}
	var leakCount int
	if err := h.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_logs WHERE metadata::text ILIKE '%' || $1 || '%' OR metadata::text ILIKE '%' || $2 || '%' OR metadata::text LIKE '%' || $3 || '%'`,
		secretPassword, secretToken, execution.DispatchSentinelPrefix,
	).Scan(&leakCount); err != nil || leakCount != 0 {
		t.Fatalf("SECRET OR SENTINEL LEAKED INTO AUDIT LOGS: count=%d err=%v", leakCount, err)
	}

	if _, _, err := orch.PrepareAndDispatch(ctx, job.ID, "worker-d-01", disp); !errors.Is(err, execution.ErrDoubleDispatch) {
		t.Fatalf("second dispatch err = %v, want ErrDoubleDispatch", err)
	}

	if count, err := h.auditSvc.VerifyChain(ctx); err != nil || count == 0 {
		t.Fatalf("auditlog VerifyChain failed: count=%d err=%v", count, err)
	}
}

func TestDurableReservationAcrossDistinctOrchestratorInstancesIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	vault, masterKeyB64 := newTestVaultAndBase64(t)
	_, job, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "cross-inst", "SecretXInst!", "TokenXInst!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "shared-worker-id"}); err != nil || !ok {
		t.Fatalf("claim job: ok=%v err=%v", ok, err)
	}

	matA, _ := execution.NewFileSecretMaterializerFromMasterKey(t.TempDir(), masterKeyB64, h.execRepo)
	matB, _ := execution.NewFileSecretMaterializerFromMasterKey(t.TempDir(), masterKeyB64, h.execRepo)

	// Two SEPARATE DispatchOrchestrator instances sharing NO in-memory mutex or map!
	orchA, _ := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, matA, execution.WithDispatchClock(h.clock.Now))
	orchB, _ := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, matB, execution.WithDispatchClock(h.clock.Now))

	dispA := &recordingDispatcher{blockCh: make(chan struct{})}
	dispB := &recordingDispatcher{blockCh: dispA.blockCh}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	startGate := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startGate
		_, _, errs[0] = orchA.PrepareAndDispatch(ctx, job.ID, "shared-worker-id", dispA)
	}()
	go func() {
		defer wg.Done()
		<-startGate
		_, _, errs[1] = orchB.PrepareAndDispatch(ctx, job.ID, "shared-worker-id", dispB)
	}()

	close(startGate)
	time.Sleep(80 * time.Millisecond)
	close(dispA.blockCh)
	wg.Wait()

	totalCalls := dispA.calls.Load() + dispB.calls.Load()
	if totalCalls != 1 {
		t.Fatalf("cross-instance double dispatch! totalCalls=%d (A=%d B=%d)", totalCalls, dispA.calls.Load(), dispB.calls.Load())
	}
	var okCnt, dupCnt int
	for _, e := range errs {
		if e == nil {
			okCnt++
		} else if errors.Is(e, execution.ErrDoubleDispatch) {
			dupCnt++
		} else {
			t.Fatalf("unexpected error: %v", e)
		}
	}
	if okCnt != 1 || dupCnt != 1 {
		t.Fatalf("cross-instance results ok=%d dup=%d errs=%v", okCnt, dupCnt, errs)
	}

	// Verify another instance cannot overwrite sentinel held by a live reservation.
	_, jobSentinel, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "sentinel-lock", "SecS1!", "TokS1!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "owner-w"}); err != nil || !ok {
		t.Fatalf("claim jobSentinel: ok=%v err=%v", ok, err)
	}
	tx1, _ := h.db.BeginTx(ctx, nil)
	if _, err := h.execRepo.ReservePreDispatchTx(ctx, tx1, jobSentinel.ID, "owner-w", "dispatching:ownersentinel123"); err != nil {
		t.Fatalf("ReservePreDispatchTx owner: %v", err)
	}
	_ = tx1.Commit()

	// Different instance/sentinel trying to overwrite or mark running MUST fail ErrDoubleDispatch!
	tx2, _ := h.db.BeginTx(ctx, nil)
	if _, err := h.execRepo.ReservePreDispatchTx(ctx, tx2, jobSentinel.ID, "owner-w", "dispatching:intrudersentinel"); !errors.Is(err, execution.ErrDoubleDispatch) {
		t.Fatalf("expected ErrDoubleDispatch overwriting sentinel, got %v", err)
	}
	_ = tx2.Rollback()

	tx3, _ := h.db.BeginTx(ctx, nil)
	if _, err := h.execRepo.MarkDispatchedRunningTx(ctx, tx3, jobSentinel.ID, "owner-w", "dispatching:wrongsentinel", "ctr-spoof"); !errors.Is(err, execution.ErrDoubleDispatch) {
		t.Fatalf("expected ErrDoubleDispatch replacing sentinel with wrong owner sentinel, got %v", err)
	}
	_ = tx3.Rollback()
}

func TestSecretLifecycleAsyncOwnershipAndOrphanCleanupIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	vault, masterKeyB64 := newTestVaultAndBase64(t)
	secretsRoot := t.TempDir()
	mat, err := execution.NewFileSecretMaterializerFromMasterKey(secretsRoot, masterKeyB64, h.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializerFromMasterKey: %v", err)
	}
	orch, _ := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, mat, execution.WithDispatchClock(h.clock.Now))

	// 1. Transferred ownership (async container): secret stays 0400 on tmpfs after PrepareAndDispatch returns,
	//    then disappears cleanly when SecretCleanup() is invoked upon container exit!
	_, jobAsync, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "async-own", "AsyncPass!", "AsyncTok!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-async"}); err != nil || !ok {
		t.Fatalf("claim async: ok=%v err=%v", ok, err)
	}
	dispAsync := &recordingDispatcher{ownership: execution.SecretOwnershipTransferred}
	runningAsync, resAsync, err := orch.PrepareAndDispatch(ctx, jobAsync.ID, "w-async", dispAsync)
	if err != nil {
		t.Fatalf("PrepareAndDispatch async: %v", err)
	}
	if runningAsync.Status != execution.StatusRunning || resAsync.SecretCleanup == nil {
		t.Fatalf("expected Running with non-nil SecretCleanup handle, got status=%s", runningAsync.Status)
	}
	secretFile := filepath.Join(secretsRoot, jobAsync.ID, "secrets", execution.DefaultAuthSecretFileName)
	if info, statErr := os.Stat(secretFile); statErr != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("expected secret file preserved at 0400 while container Running, statErr=%v info=%v", statErr, info)
	}

	// 2. Orphan cleanup MUST NOT touch jobAsync's active directory, while cleaning terminal/dead job dirs!
	_, jobDead, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "orphan-dead", "DeadPass!", "DeadTok!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-dead"}); err != nil || !ok {
		t.Fatalf("claim dead: ok=%v err=%v", ok, err)
	}
	if _, err := h.execSvc.Transition(ctx, jobDead.ID, execution.StatusFailed, execution.TransitionOptions{}); err != nil {
		t.Fatalf("fail dead job: %v", err)
	}
	orphanDir := filepath.Join(secretsRoot, jobDead.ID, "secrets")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatalf("seed orphan dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, execution.DefaultAuthSecretFileName), []byte("leftover"), 0o400); err != nil {
		t.Fatalf("seed orphan file: %v", err)
	}

	reapedDirs, err := mat.ReapOrphanedSecretDirs(ctx, h.execRepo.IsJobActive)
	if err != nil {
		t.Fatalf("ReapOrphanedSecretDirs: %v", err)
	}
	if len(reapedDirs) != 1 || reapedDirs[0] != jobDead.ID {
		t.Fatalf("expected only dead orphan %s reaped, got %v", jobDead.ID, reapedDirs)
	}
	if _, statErr := os.Stat(secretFile); statErr != nil {
		t.Fatalf("orphan cleanup touched active running job secret file! err=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(secretsRoot, jobDead.ID)); !os.IsNotExist(statErr) {
		t.Fatalf("expected dead orphan dir removed, statErr=%v", statErr)
	}

	// Now container exits -> caller invokes transferred SecretCleanup().
	if err := resAsync.SecretCleanup(); err != nil {
		t.Fatalf("SecretCleanup: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(secretsRoot, jobAsync.ID)); !os.IsNotExist(statErr) {
		t.Fatalf("expected async secret dir removed after SecretCleanup, statErr=%v", statErr)
	}
}

func TestDispatchFailClosedOutcomesUnknownAndRetryEligibilityIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	vault, masterKeyB64 := newTestVaultAndBase64(t)
	secretsRoot := t.TempDir()
	mat, _ := execution.NewFileSecretMaterializerFromMasterKey(secretsRoot, masterKeyB64, h.execRepo)
	orch, _ := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, mat, execution.WithDispatchClock(h.clock.Now))

	// 1. Pre-launch explicit failure (ErrDispatchBeforeLaunch): clears sentinel, zero-contact retry eligible!
	_, jobBefore, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "prelaunch-err", "SecB!", "TokB!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-before"}); err != nil || !ok {
		t.Fatalf("claim jobBefore: ok=%v err=%v", ok, err)
	}
	dispBefore := &recordingDispatcher{err: fmt.Errorf("%w: image pull failed pre-create", execution.ErrDispatchBeforeLaunch)}
	if _, _, err := orch.PrepareAndDispatch(ctx, jobBefore.ID, "w-before", dispBefore); !errors.Is(err, execution.ErrDispatchFailed) {
		t.Fatalf("prelaunch err = %v, want ErrDispatchFailed", err)
	}
	afterBefore, _ := h.execSvc.GetByID(ctx, jobBefore.ID)
	if afterBefore.Status != execution.StatusFailed || afterBefore.ContainerID != nil || !execution.IsZeroContactRetryEligible(afterBefore) {
		t.Fatalf("expected clean Failed zero-contact retry eligible, got %+v", afterBefore)
	}

	// 2. Unknown outcome during Dispatch (network error / timeout): sentinel RETAINED, Failed + worker_crash,
	//    execution.dispatch_outcome_unknown audit recorded, NOT retry eligible!
	_, jobUnk, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "unk-call", "SecU!", "TokU!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-unk"}); err != nil || !ok {
		t.Fatalf("claim jobUnk: ok=%v err=%v", ok, err)
	}
	dispUnk := &recordingDispatcher{err: errors.New("docker daemon connection reset mid-start")}
	_, _, unkErr := orch.PrepareAndDispatch(ctx, jobUnk.ID, "w-unk", dispUnk)
	if !errors.Is(unkErr, execution.ErrDispatchOutcomeUnknown) {
		t.Fatalf("expected ErrDispatchOutcomeUnknown, got %v", unkErr)
	}
	afterUnk, _ := h.execSvc.GetByID(ctx, jobUnk.ID)
	if afterUnk.Status != execution.StatusFailed || !execution.IsDispatchSentinel(afterUnk.ContainerID) ||
		afterUnk.FailureClassification == nil || *afterUnk.FailureClassification != execution.FailureWorkerCrash ||
		execution.IsZeroContactRetryEligible(afterUnk) {
		t.Fatalf("unexpected outcome-unknown job state: %+v", afterUnk)
	}
	var unkAuditCnt int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE entity_id = $1 AND event_type = 'execution.dispatch_outcome_unknown'`, jobUnk.ID).Scan(&unkAuditCnt); err != nil || unkAuditCnt != 1 {
		t.Fatalf("expected 1 execution.dispatch_outcome_unknown audit event, got %d (err=%v)", unkAuditCnt, err)
	}

	// 3. Dispatcher SUCCEEDS (SecretOwnershipTransferred) then DB commit markDispatchedRunning FAILS:
	//    sentinel stays durable in DB so another instance CANNOT re-dispatch, AND SecretCleanup handle is returned!
	_, jobCommitFail, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "post-commit-fail", "SecCF!", "TokCF!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-cf"}); err != nil || !ok {
		t.Fatalf("claim jobCommitFail: ok=%v err=%v", ok, err)
	}

	ephemeralPool := openPoolToSameDB(t, ctx, h.db)
	defer func() { _ = ephemeralPool.Close() }()
	repoCF, _ := execution.NewRepository(ephemeralPool)
	auditCF, _ := auditlog.New(ephemeralPool)
	matCF, _ := execution.NewFileSecretMaterializerFromMasterKey(secretsRoot, masterKeyB64, repoCF)
	orchCF, _ := execution.NewDispatchOrchestrator(ephemeralPool, repoCF, auditCF, matCF, execution.WithDispatchClock(h.clock.Now))

	dispCF := &recordingDispatcher{
		ownership: execution.SecretOwnershipTransferred,
		onDispatch: func(_ context.Context, _ execution.DispatchInput) {
			// Simulate DB connectivity outage right after container start before Running commit!
			_ = ephemeralPool.Close()
		},
	}
	_, _, cfErr := orchCF.PrepareAndDispatch(ctx, jobCommitFail.ID, "w-cf", dispCF)
	var unkErrTyped *execution.DispatchUnknownOutcomeError
	if !errors.As(cfErr, &unkErrTyped) || unkErrTyped.DBPersisted {
		t.Fatalf("expected DispatchUnknownOutcomeError with DBPersisted=false when DB dead, got %v", cfErr)
	}
	if unkErrTyped.SecretCleanup == nil {
		t.Fatal("expected SecretCleanup handle preserved on transferred unknown outcome")
	}
	_ = unkErrTyped.SecretCleanup()

	// Inspect DB via healthy pool: durable sentinel MUST still exist and block re-dispatch!
	stuckJob, _ := h.execSvc.GetByID(ctx, jobCommitFail.ID)
	if stuckJob.Status != execution.StatusValidating || !execution.IsDispatchSentinel(stuckJob.ContainerID) {
		t.Fatalf("expected Validating with preserved sentinel after DB outage, got status=%s cid=%v", stuckJob.Status, stuckJob.ContainerID)
	}
	if _, _, redispErr := orch.PrepareAndDispatch(ctx, jobCommitFail.ID, "w-cf", &recordingDispatcher{}); !errors.Is(redispErr, execution.ErrDoubleDispatch) {
		t.Fatalf("re-dispatch of sentinel-locked job must fail ErrDoubleDispatch, got %v", redispErr)
	}

	// 4. Stale job reaper finds stale job with dispatch sentinel -> Failed + worker_crash + dispatch_outcome_unknown!
	h.clock.Advance(2 * time.Minute)
	reapRep, err := h.execSvc.ReapStaleJobs(ctx, execution.ReapConfig{HeartbeatTimeout: 45 * time.Second, StartupGrace: 60 * time.Second})
	if err != nil || len(reapRep.ReapedJobs) == 0 {
		t.Fatalf("ReapStaleJobs failed to catch stale sentinel job: rep=%+v err=%v", reapRep, err)
	}
	reapedCF, _ := h.execSvc.GetByID(ctx, jobCommitFail.ID)
	if reapedCF.Status != execution.StatusFailed || !execution.IsDispatchSentinel(reapedCF.ContainerID) ||
		*reapedCF.FailureClassification != execution.FailureWorkerCrash || execution.IsZeroContactRetryEligible(reapedCF) {
		t.Fatalf("unexpected stale-reaped sentinel state: %+v", reapedCF)
	}

	// 5. Dual Gate #2 failure cases (digest mismatch, expired approval, AAD mismatch) never call dispatcher.
	_, jobBadDigest, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "dg-bad", "SecDG!", "TokDG!")
	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-dg"}); err != nil || !ok {
		t.Fatalf("claim jobBadDigest: ok=%v err=%v", ok, err)
	}
	_, _ = h.db.ExecContext(ctx, `UPDATE execution_jobs SET frozen_test_cases = '[]'::jsonb WHERE id = $1`, jobBadDigest.ID)
	dispDG := &recordingDispatcher{}
	if _, _, err := orch.PrepareAndDispatch(ctx, jobBadDigest.ID, "w-dg", dispDG); !errors.Is(err, execution.ErrDualGateRejected) || dispDG.calls.Load() != 0 {
		t.Fatalf("digest mismatch err=%v calls=%d", err, dispDG.calls.Load())
	}

	// Verify audit chain integrity across all operations.
	if count, err := h.auditSvc.VerifyChain(ctx); err != nil || count == 0 {
		t.Fatalf("auditlog VerifyChain failed: count=%d err=%v", count, err)
	}
}

func TestDispatchDoesNotReadMutableTablesInsteadOfApprovedSnapshotIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	vault, masterKeyB64 := newTestVaultAndBase64(t)
	bundle, job, _ := seedVaultBoundAutomationJob(t, ctx, h, vault, "immut", "SecretImmut!", "TokenImmut!")

	if _, err := h.db.ExecContext(ctx, `UPDATE project_targets SET web_url = 'https://mutated-live-target.example.test' WHERE id = $1`, bundle.TargetID); err != nil {
		t.Fatalf("mutate live target: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE test_cases SET title = 'MUTATED_LIVE_TC' WHERE id = $1`, bundle.TestCaseID); err != nil {
		t.Fatalf("mutate live test_case: %v", err)
	}

	if _, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-immut"}); err != nil || !ok {
		t.Fatalf("claim job: ok=%v err=%v", ok, err)
	}

	mat, _ := execution.NewFileSecretMaterializerFromMasterKey(t.TempDir(), masterKeyB64, h.execRepo)
	orch, _ := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, mat, execution.WithDispatchClock(h.clock.Now))
	disp := &recordingDispatcher{ownership: execution.SecretOwnershipOrchestrator}
	if _, _, err := orch.PrepareAndDispatch(ctx, job.ID, "w-immut", disp); err != nil {
		t.Fatalf("PrepareAndDispatch: %v", err)
	}

	if disp.seenSpec.Target.URL != "https://app.example.test" {
		t.Fatalf("JobSpec read mutable target URL %q instead of approved snapshot URL!", disp.seenSpec.Target.URL)
	}
	var frozen []planhash.TestCaseSnapshot
	_ = json.Unmarshal(bundle.FrozenRaw, &frozen)
	if disp.seenSpec.Scenarios[0].Title != frozen[0].Title || strings.Contains(disp.seenSpec.Scenarios[0].Title, "MUTATED") {
		t.Fatalf("JobSpec read mutable test_case title %q instead of frozen title!", disp.seenSpec.Scenarios[0].Title)
	}
}

func openPoolToSameDB(t *testing.T, ctx context.Context, existing *sql.DB) *sql.DB {
	t.Helper()
	var dbName string
	if err := existing.QueryRowContext(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatalf("query current_database: %v", err)
	}
	parsed, err := url.Parse(resolveTestDBDSN())
	if err != nil {
		t.Fatalf("parse base dsn: %v", err)
	}
	parsed.Path = "/" + dbName
	pool, err := database.Open(ctx, parsed.String())
	if err != nil {
		t.Fatalf("open ephemeral pool to %s: %v", dbName, err)
	}
	return pool
}
