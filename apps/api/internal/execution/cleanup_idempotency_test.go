package execution

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

type cleanupRaceFakeRuntime struct {
	runtime.ExecIsolationRuntime
	dbScope    string
	instanceID string

	mu        sync.Mutex
	removeErr error
	removed   int
	onRemove  func(attempt int) error
}

func (f *cleanupRaceFakeRuntime) OwnerDBScope() string    { return f.dbScope }
func (f *cleanupRaceFakeRuntime) OwnerInstanceID() string { return f.instanceID }

func (f *cleanupRaceFakeRuntime) RemoveContainer(_ context.Context, _ string, _ runtime.RemoveOptions) error {
	f.mu.Lock()
	f.removed++
	attempt := f.removed
	fn := f.onRemove
	err := f.removeErr
	f.mu.Unlock()
	if fn != nil {
		return fn(attempt)
	}
	return err
}

func TestHarvestAndRemoveContainerErrorClassification(t *testing.T) {
	scopeA, err := runtime.ComputeDBScopeFingerprint("pg:1|db:cleanup_test_a")
	if err != nil {
		t.Fatal(err)
	}
	scopeB, err := runtime.ComputeDBScopeFingerprint("pg:2|db:cleanup_test_b")
	if err != nil {
		t.Fatal(err)
	}
	execID := "11111111-1111-4111-8111-111111111111"
	owned := runtime.ManagedContainerInfo{
		ID: "ctr-owned", ExecutionID: execID, Component: "egress-proxy",
		AttemptNumber: 1, DBScope: scopeA, InstanceID: "mgr-1",
		Labels: map[string]string{
			runtime.LabelManaged:       runtime.LabelManagedValue,
			runtime.LabelComponent:     runtime.LabelComponentEgressProxy,
			runtime.LabelExecutionID:   execID,
			runtime.LabelWorkerID:      runtime.LabelComponentEgressProxy,
			runtime.LabelAttemptNumber: "1",
			runtime.LabelWorkerType:    runtime.LabelComponentEgressProxy,
			runtime.LabelDBScope:       scopeA,
			runtime.LabelInstanceID:    "mgr-1",
		},
	}
	foreign := owned
	foreign.ID = "ctr-foreign"
	foreign.DBScope = scopeB
	foreign.Labels = map[string]string{
		runtime.LabelManaged:       runtime.LabelManagedValue,
		runtime.LabelComponent:     runtime.LabelComponentEgressProxy,
		runtime.LabelExecutionID:   execID,
		runtime.LabelWorkerID:      runtime.LabelComponentEgressProxy,
		runtime.LabelAttemptNumber: "1",
		runtime.LabelWorkerType:    runtime.LabelComponentEgressProxy,
		runtime.LabelDBScope:       scopeB,
		runtime.LabelInstanceID:    "mgr-2",
	}

	cases := []struct {
		name         string
		ctr          runtime.ManagedContainerInfo
		removeErr    error
		wantLog      string
		wantNoRemove bool
	}{
		{name: "foreign_never_removed", ctr: foreign, wantLog: "refusing_to_reap_foreign_container", wantNoRemove: true},
		{name: "not_owned_error_logged_as_refusal", ctr: owned, removeErr: runtime.ErrContainerNotOwned, wantLog: "refusing_to_reap_foreign_container"},
		{name: "not_found_is_idempotent", ctr: owned, removeErr: runtime.ErrContainerNotFound, wantLog: "reaped_orphan_managed_container"},
		{name: "in_progress_logged_distinctly", ctr: owned, removeErr: runtime.ErrContainerRemoveInProgress, wantLog: "orphan_container_removal_in_progress"},
		{name: "real_docker_failure_logged_as_warn", ctr: owned, removeErr: errors.Join(runtime.ErrContainerRemoveFailed, errors.New("daemon unavailable")), wantLog: "orphan_container_remove_failed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			rt := &cleanupRaceFakeRuntime{dbScope: scopeA, instanceID: "mgr-1", removeErr: tc.removeErr}
			mgr := &Manager{rt: rt, cfg: ManagerConfig{DBScope: scopeA, ManagerID: "mgr-1", StopTimeout: time.Second}, logger: logger}
			mgr.harvestAndRemoveContainer(context.Background(), tc.ctr, "test_case")
			if tc.wantNoRemove && rt.removed != 0 {
				t.Fatalf("expected 0 RemoveContainer calls for foreign container, got %d", rt.removed)
			}
			if !strings.Contains(buf.String(), tc.wantLog) {
				t.Fatalf("expected log %q, got:\n%s", tc.wantLog, buf.String())
			}
		})
	}
}

func TestConcurrentCleanupRuntimeAndHarvestConverge(t *testing.T) {
	scopeA, err := runtime.ComputeDBScopeFingerprint("pg:1|db:cleanup_race_a")
	if err != nil {
		t.Fatal(err)
	}
	execID := "22222222-2222-4222-8222-222222222222"
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	rt := &cleanupRaceFakeRuntime{
		dbScope:    scopeA,
		instanceID: "mgr-race-1",
		onRemove: func(attempt int) error {
			if attempt == 1 {
				time.Sleep(25 * time.Millisecond)
				return nil
			}
			return runtime.ErrContainerNotFound
		},
	}
	mgr := &Manager{rt: rt, cfg: ManagerConfig{DBScope: scopeA, ManagerID: "mgr-race-1", StopTimeout: time.Second}, logger: logger}
	h := &activeExecHandle{execID: execID, workerCID: "ctr-worker-race", attempt: 1}
	ctr := runtime.ManagedContainerInfo{
		ID: "ctr-worker-race", ExecutionID: execID, Component: "egress-proxy",
		AttemptNumber: 1, DBScope: scopeA, InstanceID: "mgr-race-1",
		Labels: map[string]string{
			runtime.LabelManaged:       runtime.LabelManagedValue,
			runtime.LabelComponent:     runtime.LabelComponentEgressProxy,
			runtime.LabelExecutionID:   execID,
			runtime.LabelWorkerID:      runtime.LabelComponentEgressProxy,
			runtime.LabelAttemptNumber: "1",
			runtime.LabelWorkerType:    runtime.LabelComponentEgressProxy,
			runtime.LabelDBScope:       scopeA,
			runtime.LabelInstanceID:    "mgr-race-1",
		},
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); h.cleanupRuntime(context.Background(), rt, time.Second, logger) }()
	go func() { defer wg.Done(); h.cleanupRuntime(context.Background(), rt, time.Second, logger) }()
	go func() { defer wg.Done(); mgr.harvestAndRemoveContainer(context.Background(), ctr, "terminate_fallback_recovery") }()
	wg.Wait()

	if strings.Contains(buf.String(), "worker_container_cleanup_failed") || strings.Contains(buf.String(), "orphan_container_remove_failed") {
		t.Fatalf("unexpected cleanup failure warning on idempotent concurrent removal:\n%s", buf.String())
	}
}
