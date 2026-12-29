package execution_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

type dockerContainerStateSnapshot struct {
	ID        string            `json:"Id"`
	Name      string            `json:"Name"`
	Running   bool              `json:"Running"`
	Status    string            `json:"Status"`
	StartedAt string            `json:"StartedAt"`
	Labels    map[string]string `json:"Labels"`
}

func inspectDockerContainerExact(t *testing.T, idOrName string) dockerContainerStateSnapshot {
	t.Helper()
	cmd := exec.Command("docker", "inspect", idOrName,
		"--format", `{"Id":{{json .Id}},"Name":{{json .Name}},"Running":{{json .State.Running}},"Status":{{json .State.Status}},"StartedAt":{{json .State.StartedAt}},"Labels":{{json .Config.Labels}}}`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker inspect %s failed: %v\n%s", idOrName, err, string(out))
	}
	var snap dockerContainerStateSnapshot
	if err := json.Unmarshal(out, &snap); err != nil {
		t.Fatalf("unmarshal docker inspect %s (%q): %v", idOrName, string(out), err)
	}
	return snap
}

func assertDockerContainerUnchanged(t *testing.T, label string, before, after dockerContainerStateSnapshot) {
	t.Helper()
	if before.ID != after.ID || !after.Running || after.Status != "running" || before.StartedAt != after.StartedAt {
		t.Fatalf("%s container changed/stopped! before=%+v after=%+v", label, before, after)
	}
	if before.Labels[runtime.LabelDBScope] != after.Labels[runtime.LabelDBScope] ||
		before.Labels[runtime.LabelInstanceID] != after.Labels[runtime.LabelInstanceID] {
		t.Fatalf("%s container ownership labels mutated! before=%v after=%v", label, before.Labels, after.Labels)
	}
}

func assertDockerNetworkExists(t *testing.T, netName string) {
	t.Helper()
	if out, err := exec.Command("docker", "network", "inspect", netName).CombinedOutput(); err != nil {
		t.Fatalf("expected docker network %s to remain alive, inspect failed: %v\n%s", netName, err, string(out))
	}
}

func assertDockerNetworkGone(t *testing.T, netName string) {
	t.Helper()
	if out, err := exec.Command("docker", "network", "inspect", netName).CombinedOutput(); err == nil {
		t.Fatalf("expected docker network %s to be removed, but still exists:\n%s", netName, string(out))
	}
}

func assertDockerContainerGone(t *testing.T, idOrName string) {
	t.Helper()
	if out, err := exec.Command("docker", "inspect", idOrName).CombinedOutput(); err == nil {
		t.Fatalf("expected docker container %s to be removed, but still exists:\n%s", idOrName, string(out))
	}
}

func createSleepWorkerOnScope(t *testing.T, ctx context.Context, rt *runtime.DockerRuntime, execID, name, workerID string) (runtime.ExecNetwork, runtime.ContainerHandle) {
	t.Helper()
	netObj, err := rt.CreateIsolatedExecNetwork(ctx, execID, 1)
	if err != nil {
		t.Fatalf("CreateIsolatedExecNetwork(%s): %v", execID, err)
	}
	spec := runtime.ContainerSpec{
		Name:       name,
		Image:      e2eWorkerBaseImage,
		Command:    []string{"/bin/sh", "-c", "sleep 120"},
		WorkingDir: "/work",
		Labels: runtime.LabelSpec{
			ExecutionID:   execID,
			WorkerID:      workerID,
			AttemptNumber: 1,
			WorkerType:    "nuclei",
			DBScope:       rt.OwnerDBScope(),
			InstanceID:    rt.OwnerInstanceID(),
		},
		Security:  runtime.DefaultSecurityConfig(netObj.Name),
		Resources: runtime.DefaultResourcePolicy(),
		Tmpfs:     []runtime.TmpfsMount{{Target: "/tmp", SizeMB: 16}},
	}
	spec.Security.User = testWorkerUserFromProcess()
	h, err := rt.CreateContainer(ctx, spec)
	if err != nil {
		_ = rt.RemoveIsolatedExecNetwork(context.Background(), netObj.Name)
		t.Fatalf("CreateContainer(%s): %v", name, err)
	}
	if err := rt.StartContainer(ctx, h.ID); err != nil {
		_ = rt.RemoveContainer(context.Background(), h.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second})
		_ = rt.RemoveIsolatedExecNetwork(context.Background(), netObj.Name)
		t.Fatalf("StartContainer(%s): %v", name, err)
	}
	return netObj, h
}

func runOrphanReaperOnce(t *testing.T, ctx context.Context, mgr *execution.Manager) {
	t.Helper()
	rCtx, stop := context.WithCancel(ctx)
	if err := mgr.Start(rCtx); err != nil {
		stop()
		t.Fatalf("mgr.Start (orphan reaper): %v", err)
	}
	stop()
	mgr.Wait()
}

func TestOrphanReaperCrossDBOwnershipIsolationDockerE2E(t *testing.T) {
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}

	// Two completely distinct ephemeral PostgreSQL databases & manager scopes sharing one Docker daemon.
	hA := setupExecutionHarness(t)
	hB := setupExecutionHarness(t)
	setupIngestionService(t, hA)
	setupIngestionService(t, hB)

	rtA := requireOrchestratorDockerSetupForDB(t, hA.db)
	rtB := requireOrchestratorDockerSetupForDB(t, hB.db)

	scopeA := rtA.OwnerDBScope()
	scopeB := rtB.OwnerDBScope()
	if scopeA == "" || scopeB == "" || scopeA == scopeB {
		t.Fatalf("expected distinct opaque non-empty DB scopes, got A=%q B=%q", scopeA, scopeB)
	}
	if rtA.OwnerInstanceID() == rtB.OwnerInstanceID() {
		t.Fatalf("expected distinct instance IDs, both=%q", rtA.OwnerInstanceID())
	}
	// Ensure opaque scope never leaks DSN/credential/DB name substrings.
	for _, forbidden := range []string{"postgres", "sentriq", "127.0.0.1", "543", "@", "://"} {
		if strings.Contains(strings.ToLower(scopeA), forbidden) || strings.Contains(strings.ToLower(scopeB), forbidden) {
			t.Fatalf("db_scope leaked forbidden literal %q: A=%q B=%q", forbidden, scopeA, scopeB)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// Helper to ensure every test-created container/network is cleaned up if a test aborts early.
	t.Cleanup(func() {
		_, _ = exec.Command("docker", "rm", "-f",
			"sentriq-iso-ctr-a", "sentriq-iso-ctr-b", "sentriq-iso-legacy",
			"sentriq-iso-wrong-scope", "sentriq-iso-orphan-a1", "sentriq-iso-orphan-no-rec-a",
			"sentriq-iso-conc-a", "sentriq-iso-conc-b", "sentriq-iso-create-race-a",
		).CombinedOutput()
		for _, n := range []string{
			"sentriq-exec-a1111111111141118111111111111111-a1",
			"sentriq-exec-b2222222222242228222222222222222-a1",
			"sentriq-exec-c3333333333343338333333333333333-a1",
			"sentriq-exec-d4444444444444448444444444444444-a1",
			"sentriq-exec-e5555555555545558555555555555555-a1",
			"sentriq-exec-f6666666666646668666666666666666-a1",
			"sentriq-exec-17777777777747778777777777777777-a1",
		} {
			_, _ = exec.Command("docker", "network", "rm", n).CombinedOutput()
		}
	})

	// Seed A..G: Container A (DB A), Container B (DB B), Legacy (no db_scope/instance_id), Wrong scope (scopeC).
	execA := "a1111111-1111-4111-8111-111111111111"
	execB := "b2222222-2222-4222-8222-222222222222"
	execLegacy := "c3333333-3333-4333-8333-333333333333"
	execWrong := "d4444444-4444-4444-8444-444444444444"
	wrongScope, err := runtime.ComputeDBScopeFingerprint("pg:999999|db:foreign_other")
	if err != nil {
		t.Fatalf("ComputeDBScopeFingerprint: %v", err)
	}

	netA, ctrA := createSleepWorkerOnScope(t, ctx, rtA, execA, "sentriq-iso-ctr-a", "iso-a")
	netB, ctrB := createSleepWorkerOnScope(t, ctx, rtB, execB, "sentriq-iso-ctr-b", "iso-b")

	// Create legacy container + network (managed=true but missing db_scope/instance_id).
	legacyNet := "sentriq-exec-c3333333333343338333333333333333-a1"
	if out, err := exec.Command("docker", "network", "create", "--driver=bridge", "--internal",
		"--label", runtime.LabelManaged+"=true",
		"--label", runtime.LabelExecutionID+"="+execLegacy,
		"--label", runtime.LabelAttemptNumber+"=1",
		legacyNet).CombinedOutput(); err != nil {
		t.Fatalf("create legacy network: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("docker", "run", "-d", "--name", "sentriq-iso-legacy",
		"--network", legacyNet, "--read-only", "--cap-drop=ALL", "--user", testWorkerUserFromProcess(),
		"--label", runtime.LabelManaged+"=true",
		"--label", runtime.LabelComponent+"=worker",
		"--label", runtime.LabelExecutionID+"="+execLegacy,
		"--label", runtime.LabelWorkerID+"=legacy-w1",
		"--label", runtime.LabelAttemptNumber+"=1",
		"--label", runtime.LabelWorkerType+"=nuclei",
		e2eWorkerBaseImage, "/bin/sh", "-c", "sleep 120").CombinedOutput(); err != nil {
		t.Fatalf("create legacy container: %v\n%s", err, string(out))
	}

	// Create wrong-scope container + network (third bogus db_scope).
	wrongNet := "sentriq-exec-d4444444444444448444444444444444-a1"
	if out, err := exec.Command("docker", "network", "create", "--driver=bridge", "--internal",
		"--label", runtime.LabelManaged+"=true",
		"--label", runtime.LabelExecutionID+"="+execWrong,
		"--label", runtime.LabelAttemptNumber+"=1",
		"--label", runtime.LabelDBScope+"="+wrongScope,
		"--label", runtime.LabelInstanceID+"=mgr-wrong-1",
		wrongNet).CombinedOutput(); err != nil {
		t.Fatalf("create wrong-scope network: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("docker", "run", "-d", "--name", "sentriq-iso-wrong-scope",
		"--network", wrongNet, "--read-only", "--cap-drop=ALL", "--user", testWorkerUserFromProcess(),
		"--label", runtime.LabelManaged+"=true",
		"--label", runtime.LabelComponent+"=worker",
		"--label", runtime.LabelExecutionID+"="+execWrong,
		"--label", runtime.LabelWorkerID+"=wrong-w1",
		"--label", runtime.LabelAttemptNumber+"=1",
		"--label", runtime.LabelWorkerType+"=nuclei",
		"--label", runtime.LabelDBScope+"="+wrongScope,
		"--label", runtime.LabelInstanceID+"=mgr-wrong-1",
		e2eWorkerBaseImage, "/bin/sh", "-c", "sleep 120").CombinedOutput(); err != nil {
		t.Fatalf("create wrong-scope container: %v\n%s", err, string(out))
	}

	snapABefore := inspectDockerContainerExact(t, ctrA.ID)
	snapBBefore := inspectDockerContainerExact(t, ctrB.ID)
	snapLegacyBefore := inspectDockerContainerExact(t, "sentriq-iso-legacy")
	snapWrongBefore := inspectDockerContainerExact(t, "sentriq-iso-wrong-scope")

	// Cross-scope destructive operations at runtime layer MUST fail closed with ErrContainerNotOwned.
	if _, err := rtA.StopContainer(ctx, ctrB.ID, time.Second); !errors.Is(err, runtime.ErrContainerNotOwned) {
		t.Fatalf("rtA.StopContainer(ctrB) err = %v, want ErrContainerNotOwned", err)
	}
	if err := rtA.RemoveContainer(ctx, ctrB.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, runtime.ErrContainerNotOwned) {
		t.Fatalf("rtA.RemoveContainer(ctrB) err = %v, want ErrContainerNotOwned", err)
	}
	if err := rtA.RemoveIsolatedExecNetwork(ctx, netB.Name); !errors.Is(err, runtime.ErrContainerNotOwned) {
		t.Fatalf("rtA.RemoveIsolatedExecNetwork(netB) err = %v, want ErrContainerNotOwned", err)
	}
	if err := rtA.RemoveContainer(ctx, "sentriq-iso-legacy", runtime.RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, runtime.ErrContainerNotOwned) {
		t.Fatalf("rtA.RemoveContainer(legacy) err = %v, want ErrContainerNotOwned", err)
	}
	if err := rtA.RemoveIsolatedExecNetwork(ctx, legacyNet); !errors.Is(err, runtime.ErrContainerNotOwned) {
		t.Fatalf("rtA.RemoveIsolatedExecNetwork(legacy) err = %v, want ErrContainerNotOwned", err)
	}

	// Scenarios A->G: A's reaper runs first (reaps A only; B, legacy, wrong-scope MUST stay alive and unmodified).
	mgrA, _, _ := newTestManagerForE2E(t, hA, rtA, 1, 2, nil)
	mgrB, _, _ := newTestManagerForE2E(t, hB, rtB, 1, 2, nil)

	runOrphanReaperOnce(t, ctx, mgrA)
	assertDockerContainerGone(t, ctrA.ID)
	assertDockerNetworkGone(t, netA.Name)
	assertDockerContainerUnchanged(t, "B after A reaper", snapBBefore, inspectDockerContainerExact(t, ctrB.ID))
	assertDockerNetworkExists(t, netB.Name)
	assertDockerContainerUnchanged(t, "legacy after A reaper", snapLegacyBefore, inspectDockerContainerExact(t, "sentriq-iso-legacy"))
	assertDockerNetworkExists(t, legacyNet)
	assertDockerContainerUnchanged(t, "wrong-scope after A reaper", snapWrongBefore, inspectDockerContainerExact(t, "sentriq-iso-wrong-scope"))
	assertDockerNetworkExists(t, wrongNet)

	// Recreate A2 and run B's reaper (reaps B only; A2, legacy, wrong-scope MUST stay alive and unmodified).
	netA2, ctrA2 := createSleepWorkerOnScope(t, ctx, rtA, execA, "sentriq-iso-ctr-a", "iso-a2")
	snapA2Before := inspectDockerContainerExact(t, ctrA2.ID)
	runOrphanReaperOnce(t, ctx, mgrB)
	assertDockerContainerGone(t, ctrB.ID)
	assertDockerNetworkGone(t, netB.Name)
	assertDockerContainerUnchanged(t, "A2 after B reaper", snapA2Before, inspectDockerContainerExact(t, ctrA2.ID))
	assertDockerNetworkExists(t, netA2.Name)
	assertDockerContainerUnchanged(t, "legacy after B reaper", snapLegacyBefore, inspectDockerContainerExact(t, "sentriq-iso-legacy"))
	assertDockerContainerUnchanged(t, "wrong-scope after B reaper", snapWrongBefore, inspectDockerContainerExact(t, "sentriq-iso-wrong-scope"))

	// Recreate B2 so subsequent concurrent & restart tests have a live foreign container on scopeB.
	netB2, ctrB2 := createSleepWorkerOnScope(t, ctx, rtB, execB, "sentriq-iso-ctr-b", "iso-b2")
	snapB2Before := inspectDockerContainerExact(t, ctrB2.ID)
	// Clean A2 using A's own runtime to prove each manager can clean its own container.
	if err := rtA.RemoveContainer(ctx, ctrA2.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second}); err != nil {
		t.Fatalf("rtA remove own A2: %v", err)
	}
	if err := rtA.RemoveIsolatedExecNetwork(ctx, netA2.Name); err != nil {
		t.Fatalf("rtA remove own netA2: %v", err)
	}
	assertDockerContainerGone(t, ctrA2.ID)
	assertDockerNetworkGone(t, netA2.Name)
	assertDockerContainerUnchanged(t, "B2 after A2 self-cleanup", snapB2Before, inspectDockerContainerExact(t, ctrB2.ID))
	_ = snapABefore

	// Scenario: Manager Restart (new instance_id, SAME db_scope) reaps crashed predecessor's orphan while sparing foreign B2.
	rtARestarted, err := runtime.NewDockerRuntime(runtime.DockerRuntimeConfig{
		AllowedInternalNetwork: runtime.DefaultWorkerInternalNetwork,
		OwnerDBScope:           scopeA,
		OwnerInstanceID:        "mgr-a-restarted-99",
	})
	if err != nil {
		t.Fatalf("NewDockerRuntime restarted A: %v", err)
	}
	t.Cleanup(func() { _ = rtARestarted.Close() })
	execOrphanA1 := "e5555555-5555-4555-8555-555555555555"
	netOrphanA1, ctrOrphanA1 := createSleepWorkerOnScope(t, ctx, rtA, execOrphanA1, "sentriq-iso-orphan-a1", "iso-a1-old")
	mgrARestarted, _, _ := newTestManagerForE2E(t, hA, rtARestarted, 1, 2, nil)
	runOrphanReaperOnce(t, ctx, mgrARestarted)
	assertDockerContainerGone(t, ctrOrphanA1.ID)
	assertDockerNetworkGone(t, netOrphanA1.Name)
	assertDockerContainerUnchanged(t, "B2 after A-restarted reaper", snapB2Before, inspectDockerContainerExact(t, ctrB2.ID))

	// Scenario: Two orphan reapers running concurrently (mgrBReap2 & mgrAReap2)
	// plus concurrent container creation on scopeA (must NEVER be disrupted by B's reaper!).
	execRaceA := "f6666666-6666-4666-8666-666666666666"
	execNoRecA := "17777777-7777-4777-8777-777777777777"
	netNoRecA, ctrNoRecA := createSleepWorkerOnScope(t, ctx, rtA, execNoRecA, "sentriq-iso-orphan-no-rec-a", "iso-norec-a")
	snapNoRecA := inspectDockerContainerExact(t, ctrNoRecA.ID)
	mgrBReap2, _, _ := newTestManagerForE2E(t, hB, rtB, 1, 2, nil)
	mgrBReap2b, _, _ := newTestManagerForE2E(t, hB, rtB, 1, 2, nil)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		runOrphanReaperOnce(t, ctx, mgrBReap2)
	}()
	go func() {
		defer wg.Done()
		runOrphanReaperOnce(t, ctx, mgrBReap2b)
	}()
	go func() {
		defer wg.Done()
		// Launch container creation on scopeA concurrently with two scopeB orphan reapers!
		netRace, ctrRace := createSleepWorkerOnScope(t, ctx, rtA, execRaceA, "sentriq-iso-create-race-a", "iso-race-a")
		if err := rtA.RemoveContainer(ctx, ctrRace.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second}); err != nil {
			t.Errorf("rtA remove own race container: %v", err)
		}
		if err := rtA.RemoveIsolatedExecNetwork(ctx, netRace.Name); err != nil {
			t.Errorf("rtA remove own race net: %v", err)
		}
	}()
	wg.Wait()
	// Both concurrent scopeB reapers cleaned B2 (no record in B) while leaving scopeA's no-record container untouched!
	assertDockerContainerGone(t, ctrB2.ID)
	assertDockerNetworkGone(t, netB2.Name)
	assertDockerContainerUnchanged(t, "A-norecord after concurrent B reapers", snapNoRecA, inspectDockerContainerExact(t, ctrNoRecA.ID))
	assertDockerNetworkExists(t, netNoRecA.Name)

	// Now A's own reaper cleans A's own no-record container (same db_scope, absent DB record).
	mgrAReap2, _, _ := newTestManagerForE2E(t, hA, rtA, 1, 2, nil)
	runOrphanReaperOnce(t, ctx, mgrAReap2)
	assertDockerContainerGone(t, ctrNoRecA.ID)
	assertDockerNetworkGone(t, netNoRecA.Name)

	// Scenario: Cancellation & Timeout lifecycle on A while B keeps a live foreign container running.
	labIP := allocateUnusedLabIP(t)
	startDummyLabHTTPContainer(t, labIP)
	netBLive, ctrBLive := createSleepWorkerOnScope(t, ctx, rtB, execB, "sentriq-iso-ctr-b", "iso-b-live")
	snapBLive := inspectDockerContainerExact(t, ctrBLive.ID)

	bundleCancel, jobCancel := seedApprovedJobForManager(t, ctx, hA, "iso-cancel", plan.ModuleAutomation, "playwright", 60, labIP)
	mgrACancel, _, _ := newTestManagerForE2E(t, hA, rtA, 1, 2, func(_ execution.JobSpec) []string {
		return []string{"/bin/sh", "-c", "sleep 45"}
	})
	if n, err := mgrACancel.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce cancel job = (%d, %v)", n, err)
	}
	waitForJobStatus(t, hA.execSvc, jobCancel.ID, execution.StatusRunning)
	// Run a second manager's orphan reaper on the SAME DB (hA) while jobCancel is actively running:
	// MUST NOT reap active jobCancel (IsJobActive=true) OR foreign B-live container!
	mgrAReapSameDB, _, _ := newTestManagerForE2E(t, hA, rtARestarted, 1, 2, nil)
	runOrphanReaperOnce(t, ctx, mgrAReapSameDB)
	assertDockerContainerUnchanged(t, "B-live during A active + same-DB reaper", snapBLive, inspectDockerContainerExact(t, ctrBLive.ID))
	cancelled, err := hA.execSvc.Cancel(ctx, execution.ActorContext{UserID: bundleCancel.UserID}, jobCancel.ID, execution.CancelInput{})
	if err != nil || cancelled.Status != execution.StatusCancelled {
		t.Fatalf("Cancel failed: job=%+v err=%v", cancelled, err)
	}
	mgrACancel.Wait()
	if cList, _ := rtA.ListManagedContainers(ctx); len(cList) != 0 {
		t.Fatalf("expected 0 scopeA containers after cancel, got %+v", cList)
	}
	assertDockerContainerUnchanged(t, "B-live after A cancel", snapBLive, inspectDockerContainerExact(t, ctrBLive.ID))
	assertDockerNetworkExists(t, netBLive.Name)

	// Hard timeout on A (30s): A cleans up strictly scopeA; B-live stays running & unmodified.
	_, jobTO := seedApprovedJobForManager(t, ctx, hA, "iso-timeout", plan.ModuleAutomation, "playwright", execution.MinTimeoutSeconds, labIP)
	mgrATO, _, _ := newTestManagerForE2E(t, hA, rtA, 1, 2, func(_ execution.JobSpec) []string {
		return []string{"/bin/sh", "-c", "trap '' TERM; sleep 60"}
	})
	if n, err := mgrATO.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce timeout job = (%d, %v)", n, err)
	}
	doneTO := waitForJobStatus(t, hA.execSvc, jobTO.ID, execution.StatusTimedOut, execution.StatusFailed)
	mgrATO.Wait()
	if doneTO.Status != execution.StatusTimedOut {
		t.Fatalf("expected TimedOut, got %+v", doneTO)
	}
	if cList, _ := rtA.ListManagedContainers(ctx); len(cList) != 0 {
		t.Fatalf("expected 0 scopeA containers after timeout, got %+v", cList)
	}
	assertDockerContainerUnchanged(t, "B-live after A timeout", snapBLive, inspectDockerContainerExact(t, ctrBLive.ID))
	assertDockerNetworkExists(t, netBLive.Name)

	// Final proof: legacy and wrong-scope containers/networks STILL alive and unchanged after ALL runs.
	assertDockerContainerUnchanged(t, "legacy final", snapLegacyBefore, inspectDockerContainerExact(t, "sentriq-iso-legacy"))
	assertDockerNetworkExists(t, legacyNet)
	assertDockerContainerUnchanged(t, "wrong-scope final", snapWrongBefore, inspectDockerContainerExact(t, "sentriq-iso-wrong-scope"))
	assertDockerNetworkExists(t, wrongNet)

	// Finally, verify B can cleanly remove its own live container & network.
	if err := rtB.RemoveContainer(ctx, ctrBLive.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second}); err != nil {
		t.Fatalf("rtB remove own live container: %v", err)
	}
	if err := rtB.RemoveIsolatedExecNetwork(ctx, netBLive.Name); err != nil {
		t.Fatalf("rtB remove own live network: %v", err)
	}
	assertDockerContainerGone(t, ctrBLive.ID)
	assertDockerNetworkGone(t, netBLive.Name)

	t.Logf("CROSS_DB_ORPHAN_REAPER_ISOLATION_OK scopeA=%s scopeB=%s foreign_spared=true legacy_spared=true wrong_scope_spared=true restart_reap=true concurrent_reap_create=true cancel_timeout_isolated=true",
		scopeA, scopeB)
}
