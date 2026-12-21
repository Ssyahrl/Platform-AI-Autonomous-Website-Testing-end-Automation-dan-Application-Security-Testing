package execution_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
)

func buildVerifiedAutonomousContext(t *testing.T, workRoot string) execution.VerifiedExecutionContext {
	t.Helper()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)
	acctID := "88888888-8888-4888-8888-888888888888"

	env := planhash.AutonomousEnvelope{
		Mode:                 planhash.EnvelopeModeHybrid,
		AllowedHosts:         []string{"dummy-shop.lab:3000"},
		IncludePaths:         []string{"/*"},
		ExcludePaths:         []string{"/logout", "/admin/*"},
		AllowedMethods:       []string{"GET", "POST"},
		MutationPolicy:       planhash.MutationPolicyFormTestBounded,
		MaxPages:             25,
		MaxReasoningSteps:    20,
		MaxReplans:           3,
		RepeatStateLimit:     2,
		AuthorizedAccountIDs: []string{acctID},
	}

	snap := planhash.PlanSnapshot{
		SchemaVersion: planhash.SchemaVersionAutonomous,
		ProjectID:     "11111111-1111-4111-8111-111111111111",
		Target: planhash.TargetSnapshot{
			ID:                  "22222222-2222-4222-8222-222222222222",
			TargetType:          "web_url",
			CanonicalURL:        "http://dummy-shop.lab:3000",
			IsPrivateLab:        true,
			PrivateLabEndpoints: []planhash.LabEndpointSnapshot{{Host: "dummy-shop.lab", IP: "172.29.0.10", Port: 3000}},
			AuthorizationStatus: "declared_authorized",
			HasAuthConfig:       true,
		},
		Scope: planhash.ScopeSnapshot{
			AllowedHosts:        []string{"dummy-shop.lab:3000"},
			IncludePaths:        []string{"/*"},
			ExcludePaths:        []string{"/logout", "/admin/*"},
			AllowedMethods:      []string{"GET", "POST"},
			AllowActiveScan:     false,
			MaxRequestsPerSec:   10,
			MaxCrawlDepth:       3,
			RepoMaxSizeMB:       100,
			RepoMaxExtractedMB:  250,
			RepoMaxFileCount:    15000,
			RepoMaxSingleFileKB: 2048,
			RepoExcludeGlobs:    []string{},
			PrivacyLevel:        "standard",
			AllowAutoRegister:   false,
			ConsentPolicy:       "reject_all",
		},
		Plan: planhash.PlanDetailSnapshot{
			ID:                 "33333333-3333-4333-8333-333333333333",
			Version:            1,
			Module:             execution.ModuleAutomation,
			ScanMode:           "functional",
			Tools:              []string{"playwright"},
			Parameters:         map[string]any{"timeout_seconds": 600},
			AutonomousEnvelope: &env,
		},
	}

	res, err := planhash.BuildPlanHash(snap, []planhash.TestCaseSnapshot{})
	if err != nil {
		t.Fatalf("BuildPlanHash 1.3: %v", err)
	}

	workerID := "pw-worker-ipc-1"
	job := execution.Job{
		ID:               "66666666-6666-4666-8666-666666666666",
		AttemptNumber:    1,
		ProjectID:        snap.ProjectID,
		TestPlanID:       snap.Plan.ID,
		ApprovalID:       "44444444-4444-4444-8444-444444444444",
		VerifiedPlanHash: res.PlanHash,
		Module:           execution.ModuleAutomation,
		WorkerType:       execution.WorkerPlaywright,
		Status:           execution.StatusRunning,
		WorkerID:         &workerID,
		FrozenTestCases:  json.RawMessage(`[]`),
		TimeoutSeconds:   600,
		ResourceLimits:   json.RawMessage(`{}`),
		TriggeredBy:      "77777777-7777-4777-8777-777777777777",
		QueuedAt:         now,
	}
	app := execution.ApprovalDispatchRecord{
		ID:             job.ApprovalID,
		ProjectID:      snap.ProjectID,
		TestPlanID:     snap.Plan.ID,
		PlanVersion:    1,
		PlanHash:       res.PlanHash,
		PlanSnapshot:   res.CanonicalSnapshot,
		Status:         "Approved",
		MaxExecutions:  1,
		ExecutionsUsed: 1,
		ExpiresAt:      &expires,
	}

	verified, failClass, err := execution.VerifyDualGate(job, app, nil, now.Add(time.Minute))
	if err != nil || failClass != "" {
		t.Fatalf("VerifyDualGate failed: failClass=%s err=%v", failClass, err)
	}
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		t.Fatalf("MkdirAll workRoot: %v", err)
	}
	t.Cleanup(func() {
		// Unseal 0555 control/ directory before Go's t.TempDir() cleanup removes it.
		_ = os.Chmod(filepath.Join(workRoot, "control"), 0o755) // #nosec G302 -- test cleanup
	})
	return verified
}

func makeObsJSON(t *testing.T, execID string, attempt int, seq uint64, obsType string, targetURL string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(fmt.Sprintf("state-%d-%s", seq, targetURL)))
	payload := execution.TurnObservation{
		SchemaVersion:   execution.TurnIPCSchemaVersion,
		ExecutionID:     execID,
		AttemptNumber:   attempt,
		Seq:             seq,
		ObservedURL:     targetURL,
		PageTitle:       "Dummy Shop",
		TurnStateHash:   hex.EncodeToString(sum[:]),
		ObservationType: obsType,
		Summary:         fmt.Sprintf("Observed turn %d", seq),
		ObservedAt:      "2026-12-18T12:01:00Z",
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal obs: %v", err)
	}
	return b
}

func writeWorkerObsAtomicForTest(t *testing.T, ipcDir string, name string, data []byte) {
	t.Helper()
	tmp := filepath.Join(ipcDir, fmt.Sprintf(".tmp-%s-%d", name, os.Getpid()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // test fixture path in TempDir
	if err != nil {
		t.Fatalf("create tmp obs: %v", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		t.Fatalf("write tmp obs: %v", err)
	}
	_ = f.Sync()
	_ = f.Close()
	if err := os.Rename(tmp, filepath.Join(ipcDir, name)); err != nil {
		t.Fatalf("rename obs: %v", err)
	}
}

func TestStagedTurnIPCAtomicityMonotonicSequenceAndPermissions(t *testing.T) {
	workDir := t.TempDir()
	verified := buildVerifiedAutonomousContext(t, workDir)
	now := verified.Approval.ExpiresAt.Add(-23 * time.Hour)

	ch, err := execution.NewStagedTurnChannel(workDir, verified, nil, nil, nil, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewStagedTurnChannel: %v", err)
	}

	// Verify host permissions match ADR-017 Invariant #8 (control 0555, out/ipc 0750, state 0700).
	ctrlSt, err := os.Stat(filepath.Join(workDir, "control"))
	if err != nil || ctrlSt.Mode().Perm() != execution.IPCControlDirMode {
		t.Fatalf("control dir mode = %o, want %o (err=%v)", ctrlSt.Mode().Perm(), execution.IPCControlDirMode, err)
	}
	ipcSt, err := os.Stat(filepath.Join(workDir, "out", "ipc"))
	if err != nil || ipcSt.Mode().Perm() != execution.IPCOutputDirMode {
		t.Fatalf("out/ipc dir mode = %o, want %o (err=%v)", ipcSt.Mode().Perm(), execution.IPCOutputDirMode, err)
	}

	ipcDir := filepath.Join(workDir, "out", "ipc")

	// Partial .tmp* write MUST be ignored cleanly (ADR-017 Invariant #2).
	if err := os.WriteFile(filepath.Join(ipcDir, ".tmp-obs_1.json-999"), []byte("{partial corrupt"), 0o640); err != nil { // #nosec G306 -- intentional test simulating worker 0640 partial file
		t.Fatalf("write .tmp partial file: %v", err)
	}
	if _, found, err := ch.PollNextObservation(context.Background()); err != nil || found {
		t.Fatalf("PollNextObservation must ignore .tmp*, got found=%v err=%v", found, err)
	}

	// Write valid canonical obs_1.json -> acked & state=OBSERVED.
	writeWorkerObsAtomicForTest(t, ipcDir, "obs_1.json", makeObsJSON(t, verified.Job.ID, 1, 1, "ready", "http://dummy-shop.lab:3000/"))
	obs1, found, err := ch.PollNextObservation(context.Background())
	if err != nil || !found || obs1.Seq != 1 {
		t.Fatalf("expected obs_1 acked, got obs=%+v found=%v err=%v", obs1, found, err)
	}

	// Duplicate/stale obs_1 via ProcessObservationFile MUST fail ERR_IPC_SEQUENCE_VIOLATION.
	if _, err := ch.ProcessObservationFile(context.Background(), "obs_1.json"); !errors.Is(err, execution.ErrIPCSequenceViolation) {
		t.Fatalf("duplicate obs_1 err = %v, want ErrIPCSequenceViolation", err)
	}

	// Tampered replay of acked obs_1.json MUST fail ERR_IPC_SEQUENCE_VIOLATION on next Poll.
	tamperDir := t.TempDir()
	ver2 := buildVerifiedAutonomousContext(t, tamperDir)
	chTamper, err := execution.NewStagedTurnChannel(tamperDir, ver2, nil, nil, nil, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewStagedTurnChannel tamper: %v", err)
	}
	tamperIPCDir := filepath.Join(tamperDir, "out", "ipc")
	writeWorkerObsAtomicForTest(t, tamperIPCDir, "obs_1.json", makeObsJSON(t, ver2.Job.ID, 1, 1, "ready", "http://dummy-shop.lab:3000/"))
	if _, _, err := chTamper.PollNextObservation(context.Background()); err != nil {
		t.Fatalf("initial obs_1 poll failed: %v", err)
	}
	writeWorkerObsAtomicForTest(t, tamperIPCDir, "obs_1.json", makeObsJSON(t, ver2.Job.ID, 1, 1, "action_result", "http://dummy-shop.lab:3000/mutated"))
	if _, _, err := chTamper.PollNextObservation(context.Background()); !errors.Is(err, execution.ErrIPCSequenceViolation) {
		t.Fatalf("mutated acked obs_1 replay err = %v, want ErrIPCSequenceViolation", err)
	}

	// Out-of-order obs_3 before obs_2 MUST fail ERR_IPC_SEQUENCE_VIOLATION.
	writeWorkerObsAtomicForTest(t, ipcDir, "obs_3.json", makeObsJSON(t, verified.Job.ID, 1, 3, "action_result", "http://dummy-shop.lab:3000/cart"))
	if _, _, err := ch.PollNextObservation(context.Background()); !errors.Is(err, execution.ErrIPCSequenceViolation) {
		t.Fatalf("out-of-order obs_3 err = %v, want ErrIPCSequenceViolation", err)
	}
	_ = os.Remove(filepath.Join(ipcDir, "obs_3.json"))

	// Issue cmd_1 cleanly inside envelope -> writes control/cmd_1.json with 0444 & reseals control/ to 0555!
	if err := ch.AuthorizeAndIssueCommand(context.Background(), now, execution.TurnCommand{
		Seq:            1,
		ExpectedObsSeq: 1,
		Action:         "goto",
		TargetURL:      "http://dummy-shop.lab:3000/products",
		Method:         "GET",
	}); err != nil {
		t.Fatalf("AuthorizeAndIssueCommand cmd_1 failed: %v", err)
	}
	cmdFileSt, err := os.Stat(filepath.Join(workDir, "control", "cmd_1.json"))
	if err != nil || cmdFileSt.Mode().Perm() != execution.IPCControlFileMode {
		t.Fatalf("cmd_1.json mode = %o, want %o (err=%v)", cmdFileSt.Mode().Perm(), execution.IPCControlFileMode, err)
	}
	ctrlPostSt, err := os.Stat(filepath.Join(workDir, "control"))
	if err != nil || ctrlPostSt.Mode().Perm() != execution.IPCControlDirMode {
		t.Fatalf("control dir post-write mode = %o, want %o", ctrlPostSt.Mode().Perm(), execution.IPCControlDirMode)
	}

	// Replay cmd_1 MUST be rejected with ErrIPCReplayForbidden.
	if err := ch.AuthorizeAndIssueCommand(context.Background(), now, execution.TurnCommand{
		Seq:            1,
		ExpectedObsSeq: 1,
		Action:         "goto",
		TargetURL:      "http://dummy-shop.lab:3000/products",
		Method:         "GET",
	}); !errors.Is(err, execution.ErrIPCReplayForbidden) {
		t.Fatalf("replay cmd_1 err = %v, want ErrIPCReplayForbidden", err)
	}
}

func TestStagedTurnIPCSecurityBindingSymlinksFIFOHardlinksAndEnvelope(t *testing.T) {
	ctx := context.Background()

	// 1. Invalid execution_id, attempt_number, seq, schema_version, unknown fields.
	workDir := t.TempDir()
	ver := buildVerifiedAutonomousContext(t, workDir)
	now := ver.Approval.ExpiresAt.Add(-23 * time.Hour)
	ch, err := execution.NewStagedTurnChannel(workDir, ver, nil, nil, nil, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewStagedTurnChannel: %v", err)
	}
	ipcDir := filepath.Join(workDir, "out", "ipc")

	badPayloads := []struct {
		name string
		raw  []byte
		want error
	}{
		{"wrong_exec_id", makeObsJSON(t, "99999999-9999-4999-8999-999999999999", 1, 1, "ready", "http://dummy-shop.lab:3000/"), execution.ErrIPCSequenceViolation},
		{"wrong_attempt", makeObsJSON(t, ver.Job.ID, 2, 1, "ready", "http://dummy-shop.lab:3000/"), execution.ErrIPCSequenceViolation},
		{"mismatched_seq_field", makeObsJSON(t, ver.Job.ID, 1, 99, "ready", "http://dummy-shop.lab:3000/"), execution.ErrIPCSequenceViolation},
		{"unknown_json_field", []byte(fmt.Sprintf(`{"schema_version":"1.0","execution_id":%q,"attempt_number":1,"seq":1,"observed_url":"http://dummy-shop.lab:3000/","page_title":"x","turn_state_hash":%q,"observation_type":"ready","observed_at":"2026-12-18T12:00:00Z","evil":1}`, ver.Job.ID, strings.Repeat("a", 64))), execution.ErrIPCInvalidPayload},
	}
	for _, tc := range badPayloads {
		t.Run("binding_"+tc.name, func(t *testing.T) {
			d := t.TempDir()
			v := buildVerifiedAutonomousContext(t, d)
			c, err := execution.NewStagedTurnChannel(d, v, nil, nil, nil, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			writeWorkerObsAtomicForTest(t, filepath.Join(d, "out", "ipc"), "obs_1.json", tc.raw)
			if _, err := c.ProcessObservationFile(ctx, "obs_1.json"); !errors.Is(err, tc.want) {
				t.Fatalf("%s err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// 2. Symlink file, symlink parent directory, hardlink (Nlink==2), FIFO, and world-writable checks.
	secretHost := filepath.Join(t.TempDir(), "host-secret.txt")
	_ = os.WriteFile(secretHost, []byte("SECRET"), 0o600)

	t.Run("symlink_file", func(t *testing.T) {
		_ = os.Remove(filepath.Join(ipcDir, "obs_1.json"))
		if err := os.Symlink(secretHost, filepath.Join(ipcDir, "obs_1.json")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ch.PollNextObservation(ctx); !errors.Is(err, execution.ErrWorkspaceSecurity) {
			t.Fatalf("symlink file err = %v, want ErrWorkspaceSecurity", err)
		}
		_ = os.Remove(filepath.Join(ipcDir, "obs_1.json"))
	})

	t.Run("symlink_parent_ipc_dir", func(t *testing.T) {
		symWork := t.TempDir()
		_ = os.MkdirAll(filepath.Join(symWork, "out"), 0o750)
		evilTarget := filepath.Dir(secretHost)
		_ = os.Symlink(evilTarget, filepath.Join(symWork, "out", "ipc"))
		if _, err := execution.InspectIPCQuota(symWork, execution.DefaultIPCQuotaConfig(nil)); !errors.Is(err, execution.ErrWorkspaceSecurity) {
			t.Fatalf("symlink parent ipc dir err = %v, want ErrWorkspaceSecurity", err)
		}
	})

	t.Run("hardlink_rejected", func(t *testing.T) {
		outside := filepath.Join(workDir, "outside-hardlink-src.json")
		_ = os.WriteFile(outside, makeObsJSON(t, ver.Job.ID, 1, 1, "ready", "http://dummy-shop.lab:3000/"), 0o600)
		targetHL := filepath.Join(ipcDir, "obs_1.json")
		_ = os.Remove(targetHL)
		if err := os.Link(outside, targetHL); err != nil {
			t.Skipf("hardlink not supported on fs: %v", err)
		}
		if _, _, err := ch.PollNextObservation(ctx); !errors.Is(err, execution.ErrWorkspaceSecurity) {
			t.Fatalf("hardlink Nlink=2 err = %v, want ErrWorkspaceSecurity", err)
		}
		_ = os.Remove(targetHL)
		_ = os.Remove(outside)
	})

	t.Run("fifo_nonblocking_rejected", func(t *testing.T) {
		fifoPath := filepath.Join(ipcDir, "obs_1.json")
		_ = os.Remove(fifoPath)
		if err := syscall.Mkfifo(fifoPath, 0o640); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, _, err := ch.PollNextObservation(ctx)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, execution.ErrWorkspaceSecurity) {
				t.Fatalf("FIFO err = %v, want ErrWorkspaceSecurity", err)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("FIFO read blocked instead of O_NONBLOCK immediate failure")
		}
		_ = os.Remove(fifoPath)
	})

	t.Run("world_writable_file_rejected", func(t *testing.T) {
		p := filepath.Join(ipcDir, "obs_1.json")
		writeWorkerObsAtomicForTest(t, ipcDir, "obs_1.json", makeObsJSON(t, ver.Job.ID, 1, 1, "ready", "http://dummy-shop.lab:3000/"))
		_ = os.Chmod(p, 0o666) // #nosec G302 -- intentional security regression test asserting world-writable rejection
		if _, _, err := ch.PollNextObservation(ctx); !errors.Is(err, execution.ErrWorkspaceSecurity) {
			t.Fatalf("world-writable file err = %v, want ErrWorkspaceSecurity", err)
		}
		_ = os.Remove(p)
	})

	t.Run("path_traversal_rejected", func(t *testing.T) {
		if _, err := ch.ProcessObservationFile(ctx, "../obs_1.json"); err == nil {
			t.Fatal("expected path traversal rejection")
		}
	})

	// 3. Envelope expansion + approval expiry enforcement in AuthorizeAndIssueCommand.
	expErr := ch.AuthorizeAndIssueCommand(ctx, now, execution.TurnCommand{
		Seq:       1,
		Action:    "goto",
		TargetURL: "https://evil.attacker/phish",
		Method:    "GET",
	})
	if !errors.Is(expErr, planhash.ErrEnvelopeExpansionRequiresApproval) {
		t.Fatalf("envelope host expansion err = %v, want ErrEnvelopeExpansionRequiresApproval", expErr)
	}
	// Ensure disallowed command was NEVER written to /control!
	if _, statErr := os.Stat(filepath.Join(workDir, "control", "cmd_1.json")); !os.IsNotExist(statErr) {
		t.Fatalf("forbidden command must NOT be staged into control/, statErr=%v", statErr)
	}
	if rec := ch.Ledger().Turns[1]; rec == nil || rec.State != execution.TurnStateEnvelopeStop || !rec.ReplayBlocked {
		t.Fatalf("expected ENVELOPE_STOP ReplayBlocked=true turn record, got %+v", rec)
	}

	// Expired approval fails closed before issuing command.
	expDir := t.TempDir()
	expVer := buildVerifiedAutonomousContext(t, expDir)
	chExp, err := execution.NewStagedTurnChannel(expDir, expVer, nil, nil, nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := chExp.AuthorizeAndIssueCommand(ctx, now.Add(48*time.Hour), execution.TurnCommand{
		Seq:       1,
		Action:    "goto",
		TargetURL: "http://dummy-shop.lab:3000/",
		Method:    "GET",
	}); !errors.Is(err, execution.ErrApprovalExpired) {
		t.Fatalf("expired approval err = %v, want ErrApprovalExpired", err)
	}
}

func TestStagedTurnIPCQuotaSeparationTimeoutAndConcurrentAtomicity(t *testing.T) {
	ctx := context.Background()

	// 1. Separate IPC quota: 205 obs files in out/ipc/ MUST pass ValidateWorkspaceTreeNoSymlink(outDir, MaxArtifacts=200),
	//    and CollectWorkerArtifacts MUST NOT include ipc/* files!
	workDir := t.TempDir()
	ver := buildVerifiedAutonomousContext(t, workDir)
	outDir := filepath.Join(workDir, "out")
	ipcDir := filepath.Join(outDir, "ipc")
	if err := os.MkdirAll(ipcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 205; i++ {
		name := fmt.Sprintf("obs_%d.json", i)
		writeWorkerObsAtomicForTest(t, ipcDir, name, makeObsJSON(t, ver.Job.ID, 1, uint64(i), "action_result", "http://dummy-shop.lab:3000/"))
	}
	if err := os.WriteFile(filepath.Join(outDir, "trace.zip"), []byte("PK\x03\x04fake"), 0o640); err != nil { // #nosec G306 -- test fixture
		t.Fatal(err)
	}
	if err := execution.ValidateWorkspaceTreeNoSymlink(outDir, 200); err != nil {
		t.Fatalf("205 ipc files should not consume MaxArtifacts=200 budget: %v", err)
	}
	arts, err := execution.CollectWorkerArtifacts(outDir, 1<<20, 200)
	if err != nil {
		t.Fatalf("CollectWorkerArtifacts: %v", err)
	}
	if len(arts) != 1 || arts[0].RelativePath != "trace.zip" {
		t.Fatalf("expected only trace.zip in evidence artifacts (ipc/* excluded), got %+v", arts)
	}

	// 2. Orphan .tmp* files count toward IPC quota exhaustion (512 hard cap / envelope budget).
	quotaWork := t.TempDir()
	_ = buildVerifiedAutonomousContext(t, quotaWork)
	quotaIPC := filepath.Join(quotaWork, "out", "ipc")
	_ = os.MkdirAll(quotaIPC, 0o750)
	for i := 0; i < 60; i++ {
		_ = os.WriteFile(filepath.Join(quotaIPC, fmt.Sprintf(".tmp-orphan-%d", i)), []byte("x"), 0o640) // #nosec G306 -- quota test
	}
	// Envelope MaxReasoningSteps=20 -> DefaultIPCQuotaConfig.MaxFiles = 20*2 + 16 = 56 < 60!
	if _, err := execution.InspectIPCQuota(quotaWork, execution.DefaultIPCQuotaConfig(ver.Envelope)); !errors.Is(err, execution.ErrIPCQuotaExceeded) {
		t.Fatalf("60 orphan .tmp* files vs 56 quota err = %v, want ErrIPCQuotaExceeded", err)
	}

	// Single obs file exceeding 256 KiB cap rejected cleanly.
	bigWork := t.TempDir()
	bigVer := buildVerifiedAutonomousContext(t, bigWork)
	chBig, err := execution.NewStagedTurnChannel(bigWork, bigVer, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	oversizedSummary := strings.Repeat("A", int(execution.MaxIPCObsBytes)+1024)
	_ = os.WriteFile(filepath.Join(bigWork, "out", "ipc", "obs_1.json"), []byte(oversizedSummary), 0o640) // #nosec G306 -- quota test
	if _, err := chBig.ProcessObservationFile(ctx, "obs_1.json"); !errors.Is(err, execution.ErrIPCQuotaExceeded) {
		t.Fatalf("oversized obs_1.json err = %v, want ErrIPCQuotaExceeded", err)
	}

	// 3. Turn idle timeout returns ErrIPCTurnTimeout.
	waitWork := t.TempDir()
	waitVer := buildVerifiedAutonomousContext(t, waitWork)
	chWait, err := execution.NewStagedTurnChannel(waitWork, waitVer, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chWait.WaitForNextObservation(ctx, 60*time.Millisecond, 10*time.Millisecond); !errors.Is(err, execution.ErrIPCTurnTimeout) {
		t.Fatalf("WaitForNextObservation timeout err = %v, want ErrIPCTurnTimeout", err)
	}

	// 4. Concurrent atomic write + poll stress across 15 sequential turns under -race.
	raceWork := t.TempDir()
	raceVer := buildVerifiedAutonomousContext(t, raceWork)
	chRace, err := execution.NewStagedTurnChannel(raceWork, raceVer, nil, nil, nil, func() time.Time { return *raceVer.Approval.ExpiresAt })
	if err != nil {
		t.Fatal(err)
	}
	raceIPCDir := filepath.Join(raceWork, "out", "ipc")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := uint64(1); i <= 15; i++ {
			writeWorkerObsAtomicForTest(t, raceIPCDir, fmt.Sprintf("obs_%d.json", i), makeObsJSON(t, raceVer.Job.ID, 1, i, "action_result", "http://dummy-shop.lab:3000/"))
			time.Sleep(3 * time.Millisecond)
		}
	}()
	acked := 0
	deadline := time.Now().Add(3 * time.Second)
	for acked < 15 && time.Now().Before(deadline) {
		obs, found, err := chRace.PollNextObservation(ctx)
		if err != nil {
			t.Fatalf("concurrent PollNextObservation err: %v", err)
		}
		if found {
			acked++
			if obs.Seq != uint64(acked) {
				t.Fatalf("got seq=%d want %d", obs.Seq, acked)
			}
		} else {
			time.Sleep(2 * time.Millisecond)
		}
	}
	wg.Wait()
	if acked != 15 {
		t.Fatalf("expected 15 acked turns under concurrent stress, got %d", acked)
	}
}

func TestWorkerContractV10ImmutableAndV11ExplicitDispatch(t *testing.T) {
	workDir := t.TempDir()

	// 1. Static v1.2 context -> BuildJobSpec emits schema_version="1.0" cleanly omitting v1.1 fields.
	staticVerified := buildVerifiedAutonomousContext(t, workDir)
	staticVerified.Snapshot.SchemaVersion = planhash.SchemaVersionStatic
	staticVerified.Snapshot.Plan.AutonomousEnvelope = nil
	staticVerified.Envelope = nil
	spec10, err := execution.BuildJobSpec(staticVerified, execution.JobSpecBuildOptions{
		ProxyURL:       "http://sentriq-egress-proxy:3128",
		ProxyTokenFile: "/work/secrets/proxy.token",
	})
	if err != nil {
		t.Fatalf("BuildJobSpec 1.0: %v", err)
	}
	if spec10.SchemaVersion != execution.JobSpecSchemaVersion || spec10.AutonomousEnvelope != nil ||
		spec10.Runtime.ControlDir != "" || spec10.Runtime.IPCDir != "" {
		t.Fatalf("static 1.0 job-spec leaked v1.1 fields: %+v runtime=%+v", spec10, spec10.Runtime)
	}

	// 2. Autonomous v1.3 context -> BuildJobSpec emits schema_version="1.1" with control_dir, ipc_dir, autonomous_envelope.
	autoVerified := buildVerifiedAutonomousContext(t, workDir)
	spec11, err := execution.BuildJobSpec(autoVerified, execution.JobSpecBuildOptions{
		ProxyURL:       "http://sentriq-egress-proxy:3128",
		ProxyTokenFile: "/work/secrets/proxy.token",
		DiscoveryMode:  "comprehensive_dom_ax",
	})
	if err != nil {
		t.Fatalf("BuildJobSpec 1.1: %v", err)
	}
	if spec11.SchemaVersion != execution.JobSpecSchemaVersionV1_1 || spec11.AutonomousEnvelope == nil ||
		spec11.Runtime.ControlDir != execution.WorkerControlDir || spec11.Runtime.IPCDir != execution.WorkerIPCDir ||
		spec11.DiscoveryMode != "comprehensive_dom_ax" {
		t.Fatalf("autonomous 1.1 job-spec incomplete: %+v runtime=%+v", spec11, spec11.Runtime)
	}

	// BuildRuntimeContainerSpec mounts /work/control strictly :ro when ControlDirHostPath is set.
	cSpec, err := execution.BuildRuntimeContainerSpec(execution.DispatchInput{
		Job:  autoVerified.Job,
		Spec: spec11,
	}, execution.RuntimeSpecOptions{
		ImageRef:           "sentriq/worker-base:0.1.0@sha256:e04d72451aaa8ab7e064cb418d6411cf13a38c9104921bd7dc7cee868aa9aae7",
		ControlDirHostPath: filepath.Join(workDir, "control"),
		OutputDirHostPath:  filepath.Join(workDir, "out"),
		SpecFilePath:       filepath.Join(workDir, "spec.json"),
		Command:            []string{"node", "/app/dist/index.js"},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeContainerSpec: %v", err)
	}
	var foundControlRO bool
	for _, m := range cSpec.Mounts {
		if m.Target == execution.WorkerControlDir {
			if !m.ReadOnly {
				t.Fatal("/work/control bind mount MUST be ReadOnly=true")
			}
			foundControlRO = true
		}
	}
	if !foundControlRO {
		t.Fatal("expected /work/control :ro bind mount in ContainerSpec")
	}

	// 3. Ingestion explicit dispatch: "1.0" parser rejects Blocked/blocked_reason/inventory, "1.1" parser accepts cleanly!
	execID := "88888888-8888-4888-8888-888888888888"
	blockedV11 := fmt.Sprintf(`{
		"schema_version": "1.1",
		"execution_id": %q,
		"outcome": "Blocked",
		"blocked_reason": "CAPTCHA wall encountered",
		"duration_ms": 1200,
		"metrics": {"pages_visited": 1},
		"items": [{
			"status": "BLOCKED",
			"pages_visited": 1,
			"forms_detected": 1,
			"summary": "Blocked by CAPTCHA",
			"blocked_reason": "CAPTCHA",
			"observations": [],
			"discovered_pages": [{"canonical_url": "http://dummy-shop.lab:3000/checkout", "state_hash": %q, "scope_status": "IN_SCOPE"}],
			"interactive_elements": [{"element_uid": "el-1", "page_url": "http://dummy-shop.lab:3000/checkout", "element_type": "button", "locator_strategy": "button[type=submit]", "scope_status": "IN_SCOPE", "disposition_status": "BLOCKED", "disposition_reason": "CAPTCHA"}]
		}],
		"artifacts": []
	}`, execID, strings.Repeat("b", 64))

	if _, err := execution.ParseWorkerResultBundleV1(strings.NewReader(blockedV11), 1<<20, 10); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("immutable v1.0 parser MUST reject v1.1 payload, got err=%v", err)
	}
	bundle11, err := execution.ParseWorkerResultBundle(strings.NewReader(blockedV11), 1<<20, 10)
	if err != nil {
		t.Fatalf("ParseWorkerResultBundle 1.1 failed: %v", err)
	}
	if bundle11.Payload.SchemaVersion != "1.1" || bundle11.Payload.Outcome != "Blocked" || len(bundle11.ExplorationItems) != 1 || len(bundle11.ExplorationItems[0].InteractiveElements) != 1 {
		t.Fatalf("unexpected v1.1 parsed bundle: %+v", bundle11)
	}

	// "1.0" result containing v1.1 "blocked_reason" or "Blocked" outcome MUST still be rejected!
	v10WithBlocked := strings.ReplaceAll(blockedV11, `"schema_version": "1.1"`, `"schema_version": "1.0"`)
	if _, err := execution.ParseWorkerResultBundle(strings.NewReader(v10WithBlocked), 1<<20, 10); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("schema_version=1.0 with blocked_reason MUST be rejected, got err=%v", err)
	}

	// ADR-015 guard in v1.1 inventory: reject invalid disposition_status="TESTED".
	badDispV11 := strings.ReplaceAll(blockedV11, `"disposition_status": "BLOCKED"`, `"disposition_status": "TESTED"`)
	if _, err := execution.ParseWorkerResultBundle(strings.NewReader(badDispV11), 1<<20, 10); !errors.Is(err, execution.ErrInvalidResultPayload) {
		t.Fatalf("expected ADR-015 rejection for disposition_status=TESTED, got err=%v", err)
	}
}
