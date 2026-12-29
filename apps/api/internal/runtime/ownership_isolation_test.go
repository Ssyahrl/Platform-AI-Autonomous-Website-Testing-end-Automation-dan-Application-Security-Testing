package runtime

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type ownershipFakeDockerAPI struct {
	containers    map[string]container.InspectResponse
	listItems     []container.Summary
	networks      map[string]network.Inspect
	netList       []network.Summary
	killedIDs     []string
	removedIDs    []string
	removedNets   []string
	lastListOpts  container.ListOptions
	lastNetOpts   network.ListOptions
	swapLabelsOn  string
	swapLabelsTo  map[string]string
	inspectCounts map[string]int
}

func (f *ownershipFakeDockerAPI) Ping(context.Context) (types.Ping, error) { return types.Ping{}, nil }
func (f *ownershipFakeDockerAPI) NetworkInspect(_ context.Context, id string, _ network.InspectOptions) (network.Inspect, error) {
	if n, ok := f.networks[id]; ok {
		return n, nil
	}
	return network.Inspect{}, errNotFoundStub{}
}
func (f *ownershipFakeDockerAPI) NetworkList(_ context.Context, opts network.ListOptions) ([]network.Summary, error) {
	f.lastNetOpts = opts
	return f.netList, nil
}
func (f *ownershipFakeDockerAPI) NetworkCreate(context.Context, string, network.CreateOptions) (network.CreateResponse, error) {
	return network.CreateResponse{}, nil
}
func (f *ownershipFakeDockerAPI) NetworkRemove(_ context.Context, id string) error {
	f.removedNets = append(f.removedNets, id)
	return nil
}
func (f *ownershipFakeDockerAPI) NetworkConnect(context.Context, string, string, *network.EndpointSettings) error {
	return nil
}
func (f *ownershipFakeDockerAPI) ImageInspect(context.Context, string, ...client.ImageInspectOption) (image.InspectResponse, error) {
	return image.InspectResponse{}, nil
}
func (f *ownershipFakeDockerAPI) ContainerList(_ context.Context, opts container.ListOptions) ([]container.Summary, error) {
	f.lastListOpts = opts
	return f.listItems, nil
}
func (f *ownershipFakeDockerAPI) ContainerCreate(context.Context, *container.Config, *container.HostConfig, *network.NetworkingConfig, *ocispec.Platform, string) (container.CreateResponse, error) {
	return container.CreateResponse{}, nil
}
func (f *ownershipFakeDockerAPI) ContainerStart(context.Context, string, container.StartOptions) error {
	return nil
}
func (f *ownershipFakeDockerAPI) ContainerInspect(_ context.Context, id string) (container.InspectResponse, error) {
	if f.inspectCounts == nil {
		f.inspectCounts = map[string]int{}
	}
	f.inspectCounts[id]++
	resp, ok := f.containers[id]
	if !ok {
		return container.InspectResponse{}, errNotFoundStub{}
	}
	// Simulate TOCTOU ownership label change on 2nd inspect (right before destructive removal).
	if id == f.swapLabelsOn && f.inspectCounts[id] >= 2 && resp.Config != nil {
		cp := resp
		cfgCopy := *resp.Config
		cfgCopy.Labels = f.swapLabelsTo
		cp.Config = &cfgCopy
		return cp, nil
	}
	return resp, nil
}
func (f *ownershipFakeDockerAPI) ContainerWait(context.Context, string, container.WaitCondition) (<-chan container.WaitResponse, <-chan error) {
	ch := make(chan container.WaitResponse, 1)
	ch <- container.WaitResponse{StatusCode: 0}
	return ch, make(chan error)
}
func (f *ownershipFakeDockerAPI) ContainerKill(_ context.Context, id, _ string) error {
	f.killedIDs = append(f.killedIDs, id)
	return nil
}
func (f *ownershipFakeDockerAPI) ContainerRemove(_ context.Context, id string, _ container.RemoveOptions) error {
	f.removedIDs = append(f.removedIDs, id)
	return nil
}
func (f *ownershipFakeDockerAPI) ContainerLogs(context.Context, string, container.LogsOptions) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("")), nil
}
func (f *ownershipFakeDockerAPI) HTTPClient() *http.Client { return http.DefaultClient }
func (f *ownershipFakeDockerAPI) Close() error             { return nil }

type errNotFoundStub struct{}

func (errNotFoundStub) Error() string { return "not found" }
func (errNotFoundStub) NotFound()     {}

func TestDBScopeFingerprintAndDSNSanitization(t *testing.T) {
	testPassA := "synthetic-" + "pass-alpha"
	testPassB := "synthetic-" + "pass-beta"
	dsnA := "postgres://admin:" + testPassA + "@127.0.0.1:5433/sentriq?sslmode=disable&token=leak"
	dsnASameDB := "postgres://other:" + testPassB + "@127.0.0.1:5433/sentriq?sslmode=require"
	dsnB := "postgres://admin:" + testPassA + "@127.0.0.1:5433/sentriq_e6e9_verify?sslmode=disable"

	idA, err := SanitizeDSNScopeIdentity(dsnA)
	if err != nil {
		t.Fatalf("SanitizeDSNScopeIdentity(dsnA): %v", err)
	}
	idASame, err := SanitizeDSNScopeIdentity(dsnASameDB)
	if err != nil {
		t.Fatalf("SanitizeDSNScopeIdentity(dsnASameDB): %v", err)
	}
	idB, err := SanitizeDSNScopeIdentity(dsnB)
	if err != nil {
		t.Fatalf("SanitizeDSNScopeIdentity(dsnB): %v", err)
	}
	for _, secret := range []string{"admin", testPassA, testPassB, "leak", "token", "sslmode"} {
		if strings.Contains(idA, secret) || strings.Contains(idB, secret) {
			t.Fatalf("sanitized identity leaked %q: %s / %s", secret, idA, idB)
		}
	}
	if idA != idASame {
		t.Fatalf("same DB with different credentials must yield same identity: %q vs %q", idA, idASame)
	}
	if idA == idB {
		t.Fatalf("different DBs must yield distinct identities: %q", idA)
	}

	fpA, err := ResolveDBScopeFromSQL(context.Background(), nil, dsnA)
	if err != nil {
		t.Fatalf("ResolveDBScopeFromSQL(dsnA): %v", err)
	}
	fpB, err := ResolveDBScopeFromSQL(context.Background(), nil, dsnB)
	if err != nil {
		t.Fatalf("ResolveDBScopeFromSQL(dsnB): %v", err)
	}
	if fpA == fpB {
		t.Fatalf("different DBs must yield distinct fingerprints: %s", fpA)
	}
	if _, err := ValidateDBScope(fpA); err != nil {
		t.Fatalf("fingerprint failed ValidateDBScope: %v", err)
	}
	if _, err := ValidateInstanceID("mgr-secret-token"); !errors.Is(err, ErrSecurityPolicyViolation) {
		t.Fatalf("expected ErrSecurityPolicyViolation for secret-like instance_id, got %v", err)
	}
	if _, err := ValidateInstanceID("postgres://user:pass@host/db"); err == nil {
		t.Fatal("expected DSN-like instance_id to be rejected")
	}
}

type errConflictStub struct{ msg string }

func (e errConflictStub) Error() string { return e.msg }
func (e errConflictStub) Conflict()     {}

func TestRemoveContainerIdempotencyAndConflictDistinction(t *testing.T) {
	scopeA, _ := ComputeDBScopeFingerprint("pg:111|db:sentriq_cleanup_a")
	scopeB, _ := ComputeDBScopeFingerprint("pg:222|db:sentriq_cleanup_b")
	execID := "11111111-1111-4111-8111-111111111111"
	labelsA := map[string]string{
		LabelManaged: LabelManagedValue, LabelComponent: LabelComponentWorker,
		LabelExecutionID: execID, LabelWorkerID: "w1", LabelAttemptNumber: "1",
		LabelWorkerType: "nuclei", LabelDBScope: scopeA, LabelInstanceID: "mgr-clean-1",
	}
	labelsB := map[string]string{
		LabelManaged: LabelManagedValue, LabelComponent: LabelComponentWorker,
		LabelExecutionID: execID, LabelWorkerID: "w2", LabelAttemptNumber: "1",
		LabelWorkerType: "nuclei", LabelDBScope: scopeB, LabelInstanceID: "mgr-clean-2",
	}

	t.Run("in_progress_removal_confirms_not_found_idempotently", func(t *testing.T) {
		var mu sync.Mutex
		inspects := 0
		fake := &callbackDockerAPI{
			inspectFn: func(context.Context, string) (container.InspectResponse, error) {
				mu.Lock()
				defer mu.Unlock()
				inspects++
				if inspects >= 3 {
					return container.InspectResponse{}, errNotFoundStub{}
				}
				return container.InspectResponse{
					ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-race", State: &container.State{Running: false}},
					Config:            &container.Config{Labels: labelsA},
				}, nil
			},
			removeFn: func(context.Context, string, container.RemoveOptions) error {
				return errConflictStub{msg: "Error response from daemon: removal of container ctr-race is already in progress"}
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(scopeA, "mgr-clean-1"))
		if err := rt.RemoveContainer(context.Background(), "ctr-race", RemoveOptions{ForceAfterStopTimeout: true}); err != nil {
			t.Fatalf("expected idempotent nil when in-progress removal completes, got %v", err)
		}
	})

	t.Run("in_progress_removal_rejects_ownership_change", func(t *testing.T) {
		inspects := 0
		fake := &callbackDockerAPI{
			inspectFn: func(context.Context, string) (container.InspectResponse, error) {
				inspects++
				lbls := labelsA
				if inspects >= 3 {
					lbls = labelsB
				}
				return container.InspectResponse{
					ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-swap", State: &container.State{Running: false}},
					Config:            &container.Config{Labels: lbls},
				}, nil
			},
			removeFn: func(context.Context, string, container.RemoveOptions) error {
				return errConflictStub{msg: "Error response from daemon: removal of container ctr-swap is already in progress"}
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(scopeA, "mgr-clean-1"))
		if err := rt.RemoveContainer(context.Background(), "ctr-swap", RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, ErrContainerNotOwned) {
			t.Fatalf("expected ErrContainerNotOwned on label swap during removal wait, got %v", err)
		}
	})

	t.Run("in_progress_removal_returns_error_on_deadline", func(t *testing.T) {
		fake := &callbackDockerAPI{
			inspectFn: func(context.Context, string) (container.InspectResponse, error) {
				return container.InspectResponse{
					ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-stuck", State: &container.State{Running: false}},
					Config:            &container.Config{Labels: labelsA},
				}, nil
			},
			removeFn: func(context.Context, string, container.RemoveOptions) error {
				return errConflictStub{msg: "Error response from daemon: removal of container ctr-stuck is already in progress"}
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(scopeA, "mgr-clean-1"))
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		if err := rt.RemoveContainer(ctx, "ctr-stuck", RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, ErrContainerRemoveInProgress) {
			t.Fatalf("expected ErrContainerRemoveInProgress when container never disappears, got %v", err)
		}
	})

	t.Run("unrelated_conflict_and_daemon_error_not_swallowed", func(t *testing.T) {
		fakeConflict := &callbackDockerAPI{
			inspectFn: func(context.Context, string) (container.InspectResponse, error) {
				return container.InspectResponse{
					ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-other-409", State: &container.State{Running: false}},
					Config:            &container.Config{Labels: labelsA},
				}, nil
			},
			removeFn: func(context.Context, string, container.RemoveOptions) error {
				return errConflictStub{msg: "Error response from daemon: cannot remove running container"}
			},
		}
		rt1, _ := newDockerRuntimeWithClient(fakeConflict, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(scopeA, "mgr-clean-1"))
		if err := rt1.RemoveContainer(context.Background(), "ctr-other-409", RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, ErrContainerRemoveFailed) {
			t.Fatalf("unrelated 409 must return ErrContainerRemoveFailed, got %v", err)
		}

		fakeErr := &callbackDockerAPI{
			inspectFn: fakeConflict.inspectFn,
			removeFn: func(context.Context, string, container.RemoveOptions) error {
				return errors.New("docker daemon I/O error")
			},
		}
		rt2, _ := newDockerRuntimeWithClient(fakeErr, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(scopeA, "mgr-clean-1"))
		if err := rt2.RemoveContainer(context.Background(), "ctr-other-409", RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, ErrContainerRemoveFailed) {
			t.Fatalf("daemon error must return ErrContainerRemoveFailed, got %v", err)
		}
	})

	t.Run("concurrent_removals_converge_without_error", func(t *testing.T) {
		var mu sync.Mutex
		state := "present" // present -> removing -> gone
		fake := &callbackDockerAPI{
			inspectFn: func(context.Context, string) (container.InspectResponse, error) {
				mu.Lock()
				defer mu.Unlock()
				if state == "gone" {
					return container.InspectResponse{}, errNotFoundStub{}
				}
				return container.InspectResponse{
					ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-conc", State: &container.State{Running: false}},
					Config:            &container.Config{Labels: labelsA},
				}, nil
			},
			removeFn: func(context.Context, string, container.RemoveOptions) error {
				mu.Lock()
				if state == "present" {
					state = "removing"
					mu.Unlock()
					time.Sleep(40 * time.Millisecond)
					mu.Lock()
					state = "gone"
					mu.Unlock()
					return nil
				}
				if state == "removing" {
					mu.Unlock()
					return errConflictStub{msg: "Error response from daemon: removal of container ctr-conc is already in progress"}
				}
				mu.Unlock()
				return errNotFoundStub{}
			},
		}
		rt, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(scopeA, "mgr-clean-1"))
		var wg sync.WaitGroup
		errCh := make(chan error, 4)
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errCh <- rt.RemoveContainer(context.Background(), "ctr-conc", RemoveOptions{ForceAfterStopTimeout: true})
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("concurrent RemoveContainer returned unexpected error: %v", err)
			}
		}
	})
}

type callbackDockerAPI struct {
	ownershipFakeDockerAPI
	inspectFn func(context.Context, string) (container.InspectResponse, error)
	removeFn  func(context.Context, string, container.RemoveOptions) error
}

func (c *callbackDockerAPI) ContainerInspect(ctx context.Context, id string) (container.InspectResponse, error) {
	return c.inspectFn(ctx, id)
}

func (c *callbackDockerAPI) ContainerRemove(ctx context.Context, id string, opts container.RemoveOptions) error {
	return c.removeFn(ctx, id, opts)
}

func TestOwnershipIsolationFailClosedUnit(t *testing.T) {
	ctx := context.Background()
	scopeA, _ := ComputeDBScopeFingerprint("pg:111|db:sentriq_a")
	scopeB, _ := ComputeDBScopeFingerprint("pg:222|db:sentriq_b")
	execID := "11111111-1111-4111-8111-111111111111"
	netName, err := ExecNetworkName(execID, 1)
	if err != nil {
		t.Fatalf("ExecNetworkName: %v", err)
	}

	labelsA := map[string]string{
		LabelManaged: LabelManagedValue, LabelComponent: LabelComponentWorker,
		LabelExecutionID: execID, LabelWorkerID: "w1", LabelAttemptNumber: "1",
		LabelWorkerType: "nuclei", LabelDBScope: scopeA, LabelInstanceID: "mgr-a-1",
	}
	labelsB := map[string]string{
		LabelManaged: LabelManagedValue, LabelComponent: LabelComponentWorker,
		LabelExecutionID: execID, LabelWorkerID: "w2", LabelAttemptNumber: "1",
		LabelWorkerType: "nuclei", LabelDBScope: scopeB, LabelInstanceID: "mgr-b-1",
	}
	labelsLegacy := map[string]string{
		LabelManaged: LabelManagedValue, LabelComponent: LabelComponentWorker,
		LabelExecutionID: execID, LabelWorkerID: "w-legacy", LabelAttemptNumber: "1",
		LabelWorkerType: "nuclei",
	}

	fake := &ownershipFakeDockerAPI{
		containers: map[string]container.InspectResponse{
			"ctr-a":      {ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-a", State: &container.State{Running: false}}, Config: &container.Config{Labels: labelsA}},
			"ctr-b":      {ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-b", State: &container.State{Running: true}}, Config: &container.Config{Labels: labelsB}},
			"ctr-legacy": {ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-legacy", State: &container.State{Running: true}}, Config: &container.Config{Labels: labelsLegacy}},
			"ctr-toctou": {ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-toctou", State: &container.State{Running: false}}, Config: &container.Config{Labels: labelsA}},
		},
		listItems: []container.Summary{
			{ID: "ctr-a", Names: []string{"/a"}, Labels: labelsA, State: "running"},
			{ID: "ctr-b", Names: []string{"/b"}, Labels: labelsB, State: "running"},
			{ID: "ctr-legacy", Names: []string{"/legacy"}, Labels: labelsLegacy, State: "running"},
		},
		networks: map[string]network.Inspect{
			netName: {Name: netName, Driver: "bridge", Internal: true, Labels: map[string]string{
				LabelManaged: LabelManagedValue, LabelExecutionID: execID, LabelAttemptNumber: "1",
				LabelDBScope: scopeB, LabelInstanceID: "mgr-b-1",
			}},
		},
		netList: []network.Summary{
			{Name: netName, Labels: map[string]string{
				LabelManaged: LabelManagedValue, LabelExecutionID: execID, LabelAttemptNumber: "1",
				LabelDBScope: scopeB, LabelInstanceID: "mgr-b-1",
			}},
			{Name: "sentriq-exec-22222222222242228222222222222222-a1", Labels: map[string]string{
				LabelManaged: LabelManagedValue, LabelExecutionID: "22222222-2222-4222-8222-222222222222", LabelAttemptNumber: "1",
				LabelDBScope: scopeA, LabelInstanceID: "mgr-a-1",
			}},
			{Name: "sentriq-exec-33333333333343338333333333333333-a1", Labels: map[string]string{
				LabelManaged: LabelManagedValue, LabelExecutionID: "33333333-3333-4333-8333-333333333333", LabelAttemptNumber: "1",
			}},
		},
		swapLabelsOn: "ctr-toctou",
		swapLabelsTo: labelsB,
	}

	rtUnscoped, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{})
	if _, err := rtUnscoped.ListManagedContainers(ctx); !errors.Is(err, ErrContainerNotOwned) {
		t.Fatalf("unscoped ListManagedContainers err = %v, want ErrContainerNotOwned", err)
	}
	if _, err := rtUnscoped.ListExecNetworks(ctx); !errors.Is(err, ErrContainerNotOwned) {
		t.Fatalf("unscoped ListExecNetworks err = %v, want ErrContainerNotOwned", err)
	}
	if _, err := rtUnscoped.InspectContainer(ctx, "ctr-a"); !errors.Is(err, ErrContainerNotOwned) {
		t.Fatalf("unscoped InspectContainer err = %v, want ErrContainerNotOwned", err)
	}
	if _, err := rtUnscoped.CreateIsolatedExecNetwork(ctx, execID, 1); !errors.Is(err, ErrSecurityPolicyViolation) {
		t.Fatalf("unscoped CreateIsolatedExecNetwork err = %v, want ErrSecurityPolicyViolation", err)
	}

	rtA, _ := newDockerRuntimeWithClient(fake, DefaultWorkerInternalNetwork, ServerMaxResourcePolicy(), DaemonSecurityStatus{}, WithOwnershipScope(scopeA, "mgr-a-1"))

	// List must filter by scopeA in Docker AND re-validate in Go (excluding ctr-b and ctr-legacy).
	list, err := rtA.ListManagedContainers(ctx)
	if err != nil {
		t.Fatalf("ListManagedContainers: %v", err)
	}
	if len(list) != 1 || list[0].ID != "ctr-a" || list[0].DBScope != scopeA {
		t.Fatalf("expected only ctr-a, got %+v", list)
	}
	if vals := fake.lastListOpts.Filters.Get("label"); len(vals) < 2 {
		t.Fatalf("expected Docker label filter to include managed + db_scope, got %v", vals)
	}

	nets, err := rtA.ListExecNetworks(ctx)
	if err != nil {
		t.Fatalf("ListExecNetworks: %v", err)
	}
	if len(nets) != 1 || nets[0] != "sentriq-exec-22222222222242228222222222222222-a1" {
		t.Fatalf("expected only scopeA exec network, got %v", nets)
	}

	// Foreign and legacy containers/networks must fail closed with zero kill/remove calls.
	for _, id := range []string{"ctr-b", "ctr-legacy"} {
		if _, err := rtA.InspectContainer(ctx, id); !errors.Is(err, ErrContainerNotOwned) {
			t.Fatalf("InspectContainer(%s) err = %v, want ErrContainerNotOwned", id, err)
		}
		if _, err := rtA.StopContainer(ctx, id, time.Second); !errors.Is(err, ErrContainerNotOwned) {
			t.Fatalf("StopContainer(%s) err = %v, want ErrContainerNotOwned", id, err)
		}
		if err := rtA.RemoveContainer(ctx, id, RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, ErrContainerNotOwned) {
			t.Fatalf("RemoveContainer(%s) err = %v, want ErrContainerNotOwned", id, err)
		}
	}
	if _, err := rtA.CreateIsolatedExecNetwork(ctx, execID, 1); !errors.Is(err, ErrContainerNotOwned) {
		t.Fatalf("CreateIsolatedExecNetwork over foreign net err = %v, want ErrContainerNotOwned", err)
	}
	if err := rtA.RemoveIsolatedExecNetwork(ctx, netName); !errors.Is(err, ErrContainerNotOwned) {
		t.Fatalf("RemoveIsolatedExecNetwork(foreign) err = %v, want ErrContainerNotOwned", err)
	}

	// TOCTOU re-check right before ContainerRemove blocks removal if labels change mid-operation.
	if err := rtA.RemoveContainer(ctx, "ctr-toctou", RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, ErrContainerNotOwned) {
		t.Fatalf("RemoveContainer TOCTOU err = %v, want ErrContainerNotOwned", err)
	}
	if len(fake.killedIDs) != 0 || len(fake.removedIDs) != 0 || len(fake.removedNets) != 0 {
		t.Fatalf("foreign/legacy destructive ops occurred: killed=%v removed=%v removedNets=%v", fake.killedIDs, fake.removedIDs, fake.removedNets)
	}

	// Spoofed spec DBScope / InstanceID rejected on CreateContainer.
	_, err = rtA.CreateContainer(ctx, ContainerSpec{
		Name: "spoof", Image: "docker.io/library/alpine:3.21@sha256:" + strings.Repeat("a", 64),
		Command: []string{"/bin/true"},
		Labels: LabelSpec{
			ExecutionID: execID, WorkerID: "w1", AttemptNumber: 1, WorkerType: "pdf_renderer",
			DBScope: scopeB, InstanceID: "mgr-a-1",
		},
		Security: DefaultSecurityConfig(NetworkNone), Resources: DefaultResourcePolicy(),
	})
	if !errors.Is(err, ErrSecurityPolicyViolation) {
		t.Fatalf("spoofed DBScope err = %v, want ErrSecurityPolicyViolation", err)
	}
}
