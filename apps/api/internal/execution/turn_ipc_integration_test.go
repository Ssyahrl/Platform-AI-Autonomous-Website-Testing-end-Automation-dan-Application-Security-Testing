package execution_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

func seedApprovedAutonomous13Job(
	t *testing.T,
	ctx context.Context,
	h *execHarness,
	svc *execution.Service,
	suffix string,
) (execution.Job, execution.VerifiedExecutionContext) {
	t.Helper()

	bundle := seedApprovedAutomationPlan(t, ctx, h, suffix)
	var baseSnap planhash.PlanSnapshot
	if err := json.Unmarshal(bundle.Approval.PlanSnapshot, &baseSnap); err != nil {
		t.Fatalf("unmarshal base snapshot: %v", err)
	}
	env := planhash.AutonomousEnvelope{
		Mode:                 planhash.EnvelopeModeHybrid,
		AllowedHosts:         append([]string(nil), baseSnap.Scope.AllowedHosts...),
		IncludePaths:         append([]string(nil), baseSnap.Scope.IncludePaths...),
		ExcludePaths:         append([]string(nil), baseSnap.Scope.ExcludePaths...),
		AllowedMethods:       []string{"GET", "POST"},
		MutationPolicy:       planhash.MutationPolicyFormTestBounded,
		MaxPages:             25,
		MaxReasoningSteps:    20,
		MaxReplans:           2,
		RepeatStateLimit:     2,
		AuthorizedAccountIDs: []string{},
	}

	if _, err := h.db.ExecContext(ctx, `UPDATE test_cases SET test_plan_id = NULL WHERE test_plan_id = $1::uuid`, bundle.PlanID); err != nil {
		t.Fatalf("detach test cases: %v", err)
	}

	params := map[string]any{
		"timeout_seconds":     300,
		"autonomous_envelope": env,
	}
	paramsJSON, _ := json.Marshal(params)
	if _, err := h.db.ExecContext(ctx,
		`UPDATE target_scopes SET allowed_methods = '["GET","POST"]'::jsonb WHERE target_id = $1::uuid`,
		baseSnap.Target.ID,
	); err != nil {
		t.Fatalf("update scope allowed_methods: %v", err)
	}
	baseSnap.Scope.AllowedMethods = []string{"GET", "POST"}
	baseSnap.SchemaVersion = planhash.SchemaVersionAutonomous
	baseSnap.Plan.Version = 2
	baseSnap.Plan.Parameters = params
	baseSnap.Plan.TestCasesDigest = ""
	baseSnap.Plan.AutonomousEnvelope = &env

	res13, err := planhash.BuildPlanHash(baseSnap, []planhash.TestCaseSnapshot{})
	if err != nil {
		t.Fatalf("BuildPlanHash 1.3: %v", err)
	}

	// Mark existing seeded approval Invalidated and insert an authentic 1.3 Approved approval.
	if _, err := h.db.ExecContext(ctx, `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE id = $1::uuid`, bundle.Approval.ID); err != nil {
		t.Fatalf("invalidate old approval: %v", err)
	}
	if _, err := h.db.ExecContext(ctx, `
		UPDATE test_plans SET version = 2, plan_hash = $2, parameters = $3::jsonb, status = 'ready' WHERE id = $1::uuid`,
		bundle.PlanID, res13.PlanHash, string(paramsJSON),
	); err != nil {
		t.Fatalf("update test_plan hash: %v", err)
	}
	var app13ID string
	if err := h.db.QueryRowContext(ctx, `
		INSERT INTO approvals (
			project_id, test_plan_id, plan_version, plan_hash, plan_snapshot, status,
			requested_by, decided_by, decided_at, expires_at
		) VALUES (
			$1::uuid, $2::uuid, 2, $3, $4::jsonb, 'Approved',
			$5::uuid, $5::uuid, NOW(), NOW() + INTERVAL '24 hours'
		) RETURNING id::text`,
		bundle.ProjectID, bundle.PlanID, res13.PlanHash, string(res13.CanonicalSnapshot), bundle.UserID,
	).Scan(&app13ID); err != nil {
		t.Fatalf("insert 1.3 approval: %v", err)
	}

	job, err := svc.EnqueueFromApproval(ctx, execution.ActorContext{UserID: bundle.UserID}, app13ID, execution.EnqueueInput{})
	if err != nil {
		t.Fatalf("EnqueueFromApproval 1.3: %v", err)
	}
	claimed, ok, err := svc.ClaimNextJob(ctx, execution.ClaimRequest{
		WorkerID:    "pw-turn-ipc-1",
		WorkerTypes: []string{execution.WorkerPlaywright},
	})
	if err != nil || !ok {
		t.Fatalf("ClaimNextJob = (%v, %v)", ok, err)
	}

	// Simulate Dual Gate + Running transition.
	runJob, err := svc.Transition(ctx, claimed.ID, execution.StatusRunning, execution.TransitionOptions{Reason: "started"})
	if err != nil {
		t.Fatalf("Transition Running: %v", err)
	}

	var appRec approval.Approval
	var appSnapshotRaw []byte
	var appStatus, appHash string
	var appMax, appUsed int
	var appExpires time.Time
	if err := h.db.QueryRowContext(ctx, `
		SELECT id::text, project_id::text, test_plan_id::text, plan_version, plan_hash, plan_snapshot, status, max_executions, executions_used, expires_at
		FROM approvals WHERE id = $1::uuid`, app13ID,
	).Scan(
		&appRec.ID, &appRec.ProjectID, &appRec.TestPlanID, &appRec.PlanVersion, &appHash,
		&appSnapshotRaw, &appStatus, &appMax, &appUsed, &appExpires,
	); err != nil {
		t.Fatalf("load 1.3 approval: %v", err)
	}
	appRec.PlanHash = appHash
	appRec.PlanSnapshot = appSnapshotRaw
	appRec.Status = appStatus
	appRec.MaxExecutions = appMax
	appRec.ExecutionsUsed = appUsed
	appRec.ExpiresAt = &appExpires

	if gotEnv, extErr := approval.ExtractApprovedAutonomousEnvelope(appRec); extErr != nil || gotEnv == nil {
		t.Fatalf("ExtractApprovedAutonomousEnvelope failed: env=%+v err=%v", gotEnv, extErr)
	}

	dispatchApp := execution.ApprovalDispatchRecord{
		ID:             appRec.ID,
		ProjectID:      appRec.ProjectID,
		TestPlanID:     appRec.TestPlanID,
		PlanVersion:    appRec.PlanVersion,
		PlanHash:       appRec.PlanHash,
		PlanSnapshot:   appRec.PlanSnapshot,
		Status:         appRec.Status,
		MaxExecutions:  appRec.MaxExecutions,
		ExecutionsUsed: appRec.ExecutionsUsed,
		ExpiresAt:      appRec.ExpiresAt,
	}
	verified, failClass, err := execution.VerifyDualGate(runJob, dispatchApp, nil, time.Now().UTC())
	if err != nil || failClass != "" {
		t.Fatalf("VerifyDualGate 1.3 failed: fc=%s err=%v", failClass, err)
	}
	_ = job
	return runJob, verified
}

func TestStagedTurnIPCCMDIssuedCrashRecoveryZeroReplayAndDBAuditIntegration(t *testing.T) {
	h := setupExecutionHarness(t)
	svc, _, _, _ := setupIngestionService(t, h)
	defer svc.Close()
	ctx := context.Background()

	runJob, verified := seedApprovedAutonomous13Job(t, ctx, h, svc, "ipc-crash-rec")
	workDir := filepath.Join(t.TempDir(), fmt.Sprintf("%s-a%d", runJob.ID, runJob.AttemptNumber))
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatalf("MkdirAll workDir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(workDir, "control"), 0o755) // #nosec G302 -- unseal read-only control dir for TempDir cleanup
	})

	ch1, err := execution.NewStagedTurnChannel(workDir, verified, h.db, h.auditSvc, nil, nil)
	if err != nil {
		t.Fatalf("NewStagedTurnChannel #1: %v", err)
	}

	targetBase := strings.TrimRight(verified.Snapshot.Target.CanonicalURL, "/")

	// 1. Worker emits obs_1.json -> Host acks OBSERVED.
	writeWorkerObsAtomicForTest(t, filepath.Join(workDir, "out", "ipc"), "obs_1.json",
		makeObsJSON(t, runJob.ID, runJob.AttemptNumber, 1, "ready", targetBase+"/"))
	obs1, found, err := ch1.PollNextObservation(ctx)
	if err != nil || !found || obs1.Seq != 1 {
		t.Fatalf("PollNextObservation obs_1 failed: obs=%+v found=%v err=%v", obs1, found, err)
	}

	// 2. Host authorizes and issues cmd_1 -> CMD_ISSUED persisted BEFORE worker crashes!
	if err := ch1.AuthorizeAndIssueCommand(ctx, time.Now().UTC(), execution.TurnCommand{
		Seq:            1,
		ExpectedObsSeq: 1,
		Action:         "goto",
		TargetURL:      targetBase + "/login",
		Method:         "GET",
	}); err != nil {
		t.Fatalf("AuthorizeAndIssueCommand cmd_1: %v", err)
	}

	// Simulate Egress Proxy recording target_contacted = true BEFORE worker crash during CMD_ISSUED.
	if _, err := h.db.ExecContext(ctx, `UPDATE execution_jobs SET target_contacted = TRUE WHERE id = $1::uuid`, runJob.ID); err != nil {
		t.Fatalf("mark target_contacted=true: %v", err)
	}

	// 3. Simulate Orchestrator / Worker Crash + Restart by creating a brand new StagedTurnChannel from disk.
	chRestarted, err := execution.NewStagedTurnChannel(workDir, verified, h.db, h.auditSvc, nil, nil)
	if err != nil {
		t.Fatalf("NewStagedTurnChannel post-restart: %v", err)
	}

	// Replaying cmd_1 immediately post-restart MUST fail ERR_IPC_REPLAY_FORBIDDEN even before recovery!
	if err := chRestarted.AuthorizeAndIssueCommand(ctx, time.Now().UTC(), execution.TurnCommand{
		Seq:            1,
		ExpectedObsSeq: 1,
		Action:         "goto",
		TargetURL:      targetBase + "/login",
		Method:         "GET",
	}); !errors.Is(err, execution.ErrIPCReplayForbidden) {
		t.Fatalf("post-restart duplicate cmd_1 err = %v, want ErrIPCReplayForbidden", err)
	}

	// 4. Crash recovery reconciles CMD_ISSUED -> FAILED (INCOMPLETE_TURN) + ReplayBlocked=true + Failed job + audit log!
	rep, err := chRestarted.RecoverInterruptedTurns(ctx, svc, execution.FailureWorkerCrash)
	if err != nil {
		t.Fatalf("RecoverInterruptedTurns: %v", err)
	}
	if rep.LastObsSeq != 1 || rep.LastCmdSeq != 1 || rep.IncompleteTurnsFound != 1 || !rep.TransitionedFailed {
		t.Fatalf("unexpected RecoveryReport: %+v", rep)
	}
	postLedger := chRestarted.Ledger()
	if postLedger.Turns[1].State != execution.TurnStateFailed ||
		postLedger.Turns[1].TerminationReason != execution.TerminationIncompleteTurn ||
		!postLedger.Turns[1].ReplayBlocked {
		t.Fatalf("expected turn 1 FAILED/INCOMPLETE_TURN/ReplayBlocked, got %+v", postLedger.Turns[1])
	}

	failedJob, err := svc.GetByID(ctx, runJob.ID)
	if err != nil || failedJob.Status != execution.StatusFailed || failedJob.FailureClassification == nil || *failedJob.FailureClassification != execution.FailureWorkerCrash {
		t.Fatalf("expected failed worker_crash job, got status=%s fc=%v err=%v", failedJob.Status, failedJob.FailureClassification, err)
	}

	// ADR-010 Zero-Contact Retry MUST still reject target_already_contacted after incomplete turn recovery.
	if _, retryErr := svc.RetryZeroContact(ctx, execution.ActorContext{UserID: failedJob.TriggeredBy}, failedJob.ID, execution.RetryInput{
		Reason: "retry after interrupted CMD_ISSUED crash",
	}); !errors.Is(retryErr, execution.ErrRetryBlocked) || !strings.Contains(retryErr.Error(), "target_already_contacted") {
		t.Fatalf("RetryZeroContact after target_contacted=true err = %v, want ErrRetryBlocked(target_already_contacted)", retryErr)
	}

	// Verify append-only audit_logs recorded recovery + replay_blocked events cleanly.
	for _, evType := range []string{"execution.ipc_replay_blocked", "execution.ipc_incomplete_turn_recovered"} {
		var cnt int
		if err := h.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM audit_logs WHERE entity_id = $1 AND event_type = $2`,
			runJob.ID, evType,
		).Scan(&cnt); err != nil || cnt == 0 {
			t.Fatalf("expected audit_logs event %q (cnt=%d, err=%v)", evType, cnt, err)
		}
	}
	if _, err := h.auditSvc.VerifyChain(ctx); err != nil {
		t.Fatalf("audit VerifyChain failed: %v", err)
	}
}

func TestStagedTurnIPCDockerBindMountIsolationRoundtripE2E(t *testing.T) {
	h := setupExecutionHarness(t)
	rt := requireOrchestratorDockerSetupForDB(t, h.db)
	_, blobStore, _, _ := setupIngestionService(t, h)
	_ = blobStore
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	workDir := filepath.Join(t.TempDir(), "66666666-6666-4666-8666-666666666666-a1")
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(workDir, "control"), 0o755) // #nosec G302 -- test cleanup
	})
	verified := buildVerifiedAutonomousContext(t, workDir)
	spec11, err := execution.BuildJobSpec(verified, execution.JobSpecBuildOptions{
		ProxyURL:       "http://sentriq-egress-proxy:3128",
		ProxyTokenFile: "/work/secrets/proxy.token",
		EnableTurnIPC:  true,
	})
	if err != nil {
		t.Fatalf("BuildJobSpec 1.1: %v", err)
	}
	ch, err := execution.NewStagedTurnChannel(workDir, verified, h.db, h.auditSvc, nil, func() time.Time { return *verified.Approval.ExpiresAt })
	if err != nil {
		t.Fatalf("NewStagedTurnChannel: %v", err)
	}

	// Host stages /work/spec.json and issues /work/control/cmd_1.json (0444 inside 0555).
	specPath := filepath.Join(workDir, "spec.json")
	rawSpec, _ := json.Marshal(spec11)
	if err := os.WriteFile(specPath, rawSpec, 0o444); err != nil { // #nosec G306 -- readable 0444 :ro spec for non-root container UID
		t.Fatalf("write spec.json: %v", err)
	}
	issueAt := verified.Approval.ExpiresAt.Add(-time.Hour)
	if err := ch.AuthorizeAndIssueCommand(ctx, issueAt, execution.TurnCommand{
		Seq:       1,
		Action:    "goto",
		TargetURL: "http://dummy-shop.lab:3000/products",
		Method:    "GET",
	}); err != nil {
		t.Fatalf("AuthorizeAndIssueCommand: %v", err)
	}

	outDir := filepath.Join(workDir, "out")
	ctrlDir := filepath.Join(workDir, "control")
	if err := os.Chmod(workDir, 0o755); err != nil { // #nosec G302 -- permit test container bind-mount traversal
		t.Fatal(err)
	}

	// Run hardened --read-only, --cap-drop=ALL, --network=none, non-root container verifying:
	// 1) /work/control/cmd_1.json is readable,
	// 2) writing to /work/control fails (read-only mount),
	// 3) container atomically writes /work/out/ipc/obs_1.json (.tmp -> sync -> mv).
	shellScript := fmt.Sprintf(`
set -e
grep -q "http://dummy-shop.lab:3000/products" /work/control/cmd_1.json
if touch /work/control/tamper.json 2>/dev/null; then
  echo "FAIL: /work/control was writable" >&2
  exit 99
fi
cat << 'EOF' > /work/out/ipc/.tmp-obs_1.json-ctr
{"schema_version":"1.0","execution_id":%q,"attempt_number":1,"seq":1,"observed_url":"http://dummy-shop.lab:3000/products","page_title":"Products","turn_state_hash":%q,"observation_type":"action_result","summary":"Docker container observed cmd_1","observed_at":"2026-12-18T12:05:00Z"}
EOF
sync /work/out/ipc/.tmp-obs_1.json-ctr
chmod 0640 /work/out/ipc/.tmp-obs_1.json-ctr
mv /work/out/ipc/.tmp-obs_1.json-ctr /work/out/ipc/obs_1.json
`, verified.Job.ID, strings.Repeat("c", 64))

	cSpec, err := execution.BuildRuntimeContainerSpec(execution.DispatchInput{
		Job:  verified.Job,
		Spec: spec11,
	}, execution.RuntimeSpecOptions{
		ImageRef:               e2eAlpineImage,
		AllowedInternalNetwork: runtime.NetworkNone,
		WorkerUser:             testWorkerUserFromProcess(),
		SpecFilePath:           specPath,
		ControlDirHostPath:     ctrlDir,
		OutputDirHostPath:      outDir,
		Command:                []string{"sh", "-c", shellScript},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeContainerSpec: %v", err)
	}
	cSpec.Security.NetworkMode = runtime.NetworkNone
	handle, err := rt.CreateContainer(ctx, cSpec)
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	t.Cleanup(func() {
		_ = rt.RemoveContainer(context.Background(), handle.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true})
	})
	if err := rt.StartContainer(ctx, handle.ID); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	waitRes, err := rt.WaitContainer(ctx, handle.ID)
	if err != nil || waitRes.ExitCode != 0 {
		t.Fatalf("Docker container failed: waitRes=%+v err=%v", waitRes, err)
	}

	// Host StagedTurnChannel validates and acks Docker-emitted obs_1.json, marking cmd_1 turn APPLIED!
	obs1, found, err := ch.PollNextObservation(ctx)
	if err != nil || !found || obs1.Seq != 1 || obs1.Summary != "Docker container observed cmd_1" {
		t.Fatalf("Host failed reading container obs_1.json: obs=%+v found=%v err=%v", obs1, found, err)
	}
	// After PollNextObservation(1), state is OBSERVED. Ensure evidence dir checks pass too.
	if err := execution.ValidateWorkspaceTreeNoSymlink(outDir, evidence.DefaultMaxArtifactsPerExecution); err != nil {
		t.Fatalf("ValidateWorkspaceTreeNoSymlink failed: %v", err)
	}
}
