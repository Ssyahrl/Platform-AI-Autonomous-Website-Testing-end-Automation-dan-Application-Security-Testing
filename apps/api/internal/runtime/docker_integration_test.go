package runtime_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"

	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

const (
	alpinePinnedImage = "docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
	workerBaseRepoTag = "sentriq/worker-base:0.1.0"
)

type recordingObserver struct {
	mu     sync.Mutex
	events []runtime.Event
}

func (o *recordingObserver) RecordRuntimeEvent(_ context.Context, ev runtime.Event) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, ev)
}

func (o *recordingObserver) list() []runtime.Event {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]runtime.Event, len(o.events))
	copy(out, o.events)
	return out
}

func skipIfNoDocker(t *testing.T, rt *runtime.DockerRuntime) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := rt.Ping(ctx); err != nil {
		t.Skipf("live Docker daemon not available in environment: %v", err)
	}
}

func resolveLocalWorkerBasePinned(t *testing.T, rawCli *client.Client) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := rawCli.ImageInspect(ctx, workerBaseRepoTag)
	if err != nil {
		return "", false
	}
	for _, rd := range resp.RepoDigests {
		atIdx := strings.LastIndex(rd, "@sha256:")
		if atIdx <= 0 {
			continue
		}
		if runtime.NormalizeImageRepository(rd[:atIdx]) == runtime.NormalizeImageRepository("sentriq/worker-base") {
			return workerBaseRepoTag + rd[atIdx:], true
		}
	}
	return "", false
}

func resolveNetworkForLiveTest(t *testing.T, rawCli *client.Client) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := rawCli.NetworkInspect(ctx, runtime.DefaultWorkerInternalNetwork, network.InspectOptions{}); err == nil {
		return runtime.DefaultWorkerInternalNetwork
	}
	return runtime.NetworkNone
}

func TestDockerRuntimeRealEngineIntegration(t *testing.T) {
	obs := &recordingObserver{}
	rawCli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		t.Skipf("Docker SDK client init failed: %v", err)
	}
	defer func() { _ = rawCli.Close() }()

	rt, err := runtime.NewDockerRuntime(runtime.DockerRuntimeConfig{
		AllowedInternalNetwork: runtime.DefaultWorkerInternalNetwork,
		OwnerDBScope:           testDBScope,
		OwnerInstanceID:        testInstanceID,
	}, runtime.WithObserver(obs))
	if err != nil {
		t.Fatalf("NewDockerRuntime: %v", err)
	}
	defer func() { _ = rt.Close() }()

	skipIfNoDocker(t, rt)

	ctx := context.Background()
	netMode := resolveNetworkForLiveTest(t, rawCli)

	// Verify alpine pinned image exists before running image-dependent live tests.
	if _, err := rawCli.ImageInspect(ctx, alpinePinnedImage); err != nil {
		t.Skipf("pinned test image %s not cached locally: %v", alpinePinnedImage, err)
	}

	// 1. Missing image -> ErrImageNotFound; Digest mismatch -> ErrImageDigestMismatch.
	t.Run("image_missing_and_digest_mismatch", func(t *testing.T) {
		missingSpec := validTestSpec(t)
		missingSpec.Name = ""
		missingSpec.Image = "docker.io/library/sentriq-nonexistent-image:0.0.1@sha256:" + strings.Repeat("a", 64)
		missingSpec.Security.NetworkMode = netMode
		if _, err := rt.CreateContainer(ctx, missingSpec); !errors.Is(err, runtime.ErrImageNotFound) {
			t.Fatalf("missing image err = %v, want ErrImageNotFound", err)
		}

		mismatchSpec := validTestSpec(t)
		mismatchSpec.Name = ""
		mismatchSpec.Image = "docker.io/library/alpine:3.21@sha256:" + strings.Repeat("0", 64)
		mismatchSpec.Security.NetworkMode = netMode
		if _, err := rt.CreateContainer(ctx, mismatchSpec); !errors.Is(err, runtime.ErrImageDigestMismatch) {
			t.Fatalf("digest mismatch err = %v, want ErrImageDigestMismatch", err)
		}
	})

	// 2. Hardened non-root, read-only rootfs, cap-drop ALL, tmpfs writable, no docker.sock, wait, idempotent remove.
	t.Run("hardened_worker_lifecycle_real_container", func(t *testing.T) {
		img := alpinePinnedImage
		cmd := []string{
			"/bin/sh", "-eu", "-c",
			`test "$(id -u)" -eq 10001
if touch /ro-root-check 2>/dev/null; then exit 11; fi
echo ok > /tmp/rw-tmpfs-ok
test -f /tmp/rw-tmpfs-ok
test ! -e /var/run/docker.sock`,
		}
		if workerBasePinned, ok := resolveLocalWorkerBasePinned(t, rawCli); ok {
			img = workerBasePinned
			cmd = []string{
				"/bin/sh", "-eu", "-c",
				`/usr/local/bin/sentriq-healthcheck
if touch /work/ro-work-check 2>/dev/null; then exit 11; fi
echo ok > /tmp/rw-tmpfs-ok
test -f /tmp/rw-tmpfs-ok
test ! -e /var/run/docker.sock`,
			}
		}

		sp := runtime.ContainerSpec{
			Name:       "sentriq-it-hardened-" + strings.ReplaceAll(time.Now().UTC().Format("150405.000"), ".", ""),
			Image:      img,
			Command:    cmd,
			WorkingDir: "/work",
			Labels: runtime.LabelSpec{
				ExecutionID:   "22222222-2222-4222-8222-222222222222",
				WorkerID:      "it-worker-1",
				AttemptNumber: 1,
				WorkerType:    "nuclei",
				DBScope:       testDBScope,
				InstanceID:    testInstanceID,
			},
			Security:  runtime.DefaultSecurityConfig(netMode),
			Resources: runtime.DefaultResourcePolicy(),
			Tmpfs:     []runtime.TmpfsMount{{Target: "/tmp", SizeMB: 64, Exec: false, Suid: false}},
		}

		handle, err := rt.CreateContainer(ctx, sp)
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() {
			_ = rt.RemoveContainer(context.Background(), handle.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second})
		})

		info, err := rt.InspectContainer(ctx, handle.ID)
		if err != nil {
			t.Fatalf("InspectContainer: %v", err)
		}
		if info.Privileged || !info.ReadOnlyRootfs || info.HasDockerSocketMount || info.User != "10001:10001" {
			t.Fatalf("container security settings not hardened: %+v", info)
		}
		if info.NetworkMode != netMode {
			t.Fatalf("NetworkMode = %q, want %q", info.NetworkMode, netMode)
		}
		if info.PidsLimit != runtime.DefaultPidsLimit || info.MemoryBytes <= 0 || info.NanoCPUs <= 0 {
			t.Fatalf("resource limits missing: %+v", info)
		}

		if err := rt.StartContainer(ctx, handle.ID); err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		waitRes, err := rt.WaitContainer(ctx, handle.ID)
		if err != nil {
			t.Fatalf("WaitContainer: %v", err)
		}
		if waitRes.ExitCode != 0 || waitRes.FailureClassification != "" {
			t.Fatalf("unexpected non-zero worker exit: %+v", waitRes)
		}

		// Idempotent cleanup: two removals succeed cleanly.
		if err := rt.RemoveContainer(ctx, handle.ID, runtime.RemoveOptions{}); err != nil {
			t.Fatalf("RemoveContainer #1: %v", err)
		}
		if err := rt.RemoveContainer(ctx, handle.ID, runtime.RemoveOptions{}); err != nil {
			t.Fatalf("RemoveContainer #2 (idempotent): %v", err)
		}
		if _, err := rt.InspectContainer(ctx, handle.ID); !errors.Is(err, runtime.ErrContainerNotFound) {
			t.Fatalf("expected ErrContainerNotFound after remove, got %v", err)
		}
	})

	// 3. Non-zero exit code & WaitContainer context timeout cancellation.
	t.Run("exit_code_and_context_timeout", func(t *testing.T) {
		spFail := validTestSpec(t)
		spFail.Name = ""
		spFail.Image = alpinePinnedImage
		spFail.Security.NetworkMode = netMode
		spFail.Command = []string{"/bin/sh", "-c", "exit 42"}
		spFail.Mounts = nil

		hFail, err := rt.CreateContainer(ctx, spFail)
		if err != nil {
			t.Fatalf("CreateContainer fail: %v", err)
		}
		t.Cleanup(func() {
			_ = rt.RemoveContainer(context.Background(), hFail.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true})
		})
		if err := rt.StartContainer(ctx, hFail.ID); err != nil {
			t.Fatalf("StartContainer fail: %v", err)
		}
		wFail, err := rt.WaitContainer(ctx, hFail.ID)
		if err != nil || wFail.ExitCode != 42 || wFail.FailureClassification != runtime.FailureWorkerCrash {
			t.Fatalf("expected exit 42 worker_crash, got res=%+v err=%v", wFail, err)
		}

		// Context timeout on sleeping container.
		spSleep := validTestSpec(t)
		spSleep.Name = ""
		spSleep.Image = alpinePinnedImage
		spSleep.Security.NetworkMode = netMode
		spSleep.Command = []string{"/bin/sh", "-c", "sleep 30"}
		spSleep.Mounts = nil

		hSleep, err := rt.CreateContainer(ctx, spSleep)
		if err != nil {
			t.Fatalf("CreateContainer sleep: %v", err)
		}
		t.Cleanup(func() {
			_ = rt.RemoveContainer(context.Background(), hSleep.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second})
		})
		if err := rt.StartContainer(ctx, hSleep.ID); err != nil {
			t.Fatalf("StartContainer sleep: %v", err)
		}

		waitCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		wTimeout, err := rt.WaitContainer(waitCtx, hSleep.ID)
		if !errors.Is(err, context.DeadlineExceeded) || !wTimeout.TimedOut || wTimeout.FailureClassification != runtime.FailureTimeout {
			t.Fatalf("expected timeout WaitResult, got res=%+v err=%v", wTimeout, err)
		}
	})

	// 3b. Non-internal live Docker network (sentriq-lab-targets has Internal=false) is rejected by runtime;
	// NetworkNone works for networkless workers (pdf_renderer).
	t.Run("network_isolation_live_enforcement", func(t *testing.T) {
		if _, err := rawCli.NetworkInspect(ctx, "sentriq-lab-targets", network.InspectOptions{}); err == nil {
			rtBadNet, err := runtime.NewDockerRuntime(runtime.DockerRuntimeConfig{
				AllowedInternalNetwork: "sentriq-lab-targets",
				OwnerDBScope:           testDBScope,
				OwnerInstanceID:        testInstanceID,
			})
			if err != nil {
				t.Fatalf("NewDockerRuntime(sentriq-lab-targets): %v", err)
			}
			defer func() { _ = rtBadNet.Close() }()

			spNonInternal := validTestSpec(t)
			spNonInternal.Name = ""
			spNonInternal.Image = alpinePinnedImage
			spNonInternal.Security.NetworkMode = "sentriq-lab-targets"
			spNonInternal.Mounts = nil
			if _, err := rtBadNet.CreateContainer(ctx, spNonInternal); !errors.Is(err, runtime.ErrSecurityPolicyViolation) {
				t.Fatalf("non-internal network err = %v, want ErrSecurityPolicyViolation", err)
			}
		}

		spNone := validTestSpec(t)
		spNone.Name = ""
		spNone.Image = alpinePinnedImage
		spNone.Labels.WorkerType = "pdf_renderer"
		spNone.Security = runtime.DefaultSecurityConfig(runtime.NetworkNone)
		spNone.Command = []string{"/bin/sh", "-c", "ip route | wc -l"}
		spNone.Mounts = nil

		hNone, err := rt.CreateContainer(ctx, spNone)
		if err != nil {
			t.Fatalf("CreateContainer(none): %v", err)
		}
		t.Cleanup(func() {
			_ = rt.RemoveContainer(context.Background(), hNone.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true})
		})
		if err := rt.StartContainer(ctx, hNone.ID); err != nil {
			t.Fatalf("StartContainer(none): %v", err)
		}
		wNone, err := rt.WaitContainer(ctx, hNone.ID)
		if err != nil || wNone.ExitCode != 0 {
			t.Fatalf("WaitContainer(none) res=%+v err=%v", wNone, err)
		}

		// Verify live DNS lockdown inside sentriq-worker-internal: Docker's embedded DNS
		// must have upstream ExtServers blackholed to [127.0.0.1] (blocking host-DNS tunneling),
		// options ndots:0 set, DNS lookups to external/internal targets fail, and direct egress fails.
		spDNS := validTestSpec(t)
		spDNS.Name = ""
		spDNS.Image = alpinePinnedImage
		spDNS.Security = runtime.DefaultSecurityConfig(netMode)
		spDNS.Command = []string{
			"/bin/sh", "-c",
			`set -eu
grep -q '^# ExtServers: \[127\.0\.0\.1\]$' /etc/resolv.conf
grep -q '^options ndots:0$' /etc/resolv.conf
if nslookup example.com >/dev/null 2>&1; then echo "external dns lookup succeeded"; exit 11; fi
if nslookup host.docker.internal >/dev/null 2>&1; then echo "host.docker.internal lookup succeeded"; exit 12; fi
if nc -z -w 2 1.1.1.1 80 >/dev/null 2>&1; then echo "internet egress succeeded"; exit 13; fi
if nc -z -w 2 169.254.169.254 80 >/dev/null 2>&1; then echo "metadata egress succeeded"; exit 14; fi
`,
		}
		spDNS.Mounts = nil

		hDNS, err := rt.CreateContainer(ctx, spDNS)
		if err != nil {
			t.Fatalf("CreateContainer(dns-lockdown): %v", err)
		}
		t.Cleanup(func() {
			_ = rt.RemoveContainer(context.Background(), hDNS.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true})
		})
		if err := rt.StartContainer(ctx, hDNS.ID); err != nil {
			t.Fatalf("StartContainer(dns-lockdown): %v", err)
		}
		wDNS, err := rt.WaitContainer(ctx, hDNS.ID)
		if err != nil || wDNS.ExitCode != 0 {
			t.Fatalf("WaitContainer(dns-lockdown) res=%+v err=%v", wDNS, err)
		}
	})

	// 4. Graceful stop timeout & force-removal fallback ONLY after graceful stop fails.
	t.Run("graceful_stop_timeout_and_force_fallback", func(t *testing.T) {
		spTrap := validTestSpec(t)
		spTrap.Name = ""
		spTrap.Image = alpinePinnedImage
		spTrap.Security.NetworkMode = netMode
		spTrap.Command = []string{"/bin/sh", "-c", "trap '' TERM; while true; do sleep 1; done"}
		spTrap.Mounts = nil

		hTrap, err := rt.CreateContainer(ctx, spTrap)
		if err != nil {
			t.Fatalf("CreateContainer trap: %v", err)
		}
		t.Cleanup(func() {
			_ = rt.RemoveContainer(context.Background(), hTrap.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second})
		})
		if err := rt.StartContainer(ctx, hTrap.ID); err != nil {
			t.Fatalf("StartContainer trap: %v", err)
		}

		// Graceful stop alone fails with ErrContainerStopTimeout when SIGTERM is ignored.
		if _, err := rt.StopContainer(ctx, hTrap.ID, 1*time.Second); !errors.Is(err, runtime.ErrContainerStopTimeout) {
			t.Fatalf("StopContainer err = %v, want ErrContainerStopTimeout", err)
		}

		// RemoveContainer without ForceAfterStopTimeout refuses force removal.
		if err := rt.RemoveContainer(ctx, hTrap.ID, runtime.RemoveOptions{ForceAfterStopTimeout: false, GracefulTimeout: 1 * time.Second}); !errors.Is(err, runtime.ErrContainerStopTimeout) {
			t.Fatalf("RemoveContainer(no-force) err = %v, want ErrContainerStopTimeout", err)
		}

		// RemoveContainer with ForceAfterStopTimeout succeeds by falling back after graceful timeout.
		if err := rt.RemoveContainer(ctx, hTrap.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: 1 * time.Second}); err != nil {
			t.Fatalf("RemoveContainer(force-fallback): %v", err)
		}
	})

	// 5. Foreign container without SENTRIQ labels cannot be inspected, started, stopped, or removed.
	t.Run("foreign_container_cannot_be_deleted", func(t *testing.T) {
		if _, err := rawCli.ImageInspect(ctx, alpinePinnedImage); err != nil {
			t.Skipf("image unavailable: %v", err)
		}
		// Ensure image inspect doesn't warn unused import.
		_ = image.InspectResponse{}

		created, err := rawCli.ContainerCreate(
			ctx,
			&container.Config{
				Image:  alpinePinnedImage,
				Cmd:    []string{"/bin/sh", "-c", "sleep 2"},
				Labels: map[string]string{"foreign.app": "true"},
			},
			&container.HostConfig{
				NetworkMode: container.NetworkMode(netMode),
			},
			nil, nil, "",
		)
		if err != nil {
			t.Fatalf("raw ContainerCreate foreign: %v", err)
		}
		t.Cleanup(func() {
			_ = rawCli.ContainerRemove(context.Background(), created.ID, container.RemoveOptions{Force: true})
		})

		if _, err := rt.InspectContainer(ctx, created.ID); !errors.Is(err, runtime.ErrContainerNotOwned) {
			t.Fatalf("foreign InspectContainer err = %v, want ErrContainerNotOwned", err)
		}
		if err := rt.StartContainer(ctx, created.ID); !errors.Is(err, runtime.ErrContainerNotOwned) {
			t.Fatalf("foreign StartContainer err = %v, want ErrContainerNotOwned", err)
		}
		if _, err := rt.StopContainer(ctx, created.ID, time.Second); !errors.Is(err, runtime.ErrContainerNotOwned) {
			t.Fatalf("foreign StopContainer err = %v, want ErrContainerNotOwned", err)
		}
		if err := rt.RemoveContainer(ctx, created.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second}); !errors.Is(err, runtime.ErrContainerNotOwned) {
			t.Fatalf("foreign RemoveContainer err = %v, want ErrContainerNotOwned", err)
		}
	})

	// 6. Verify runtime lifecycle observer recorded created/started/exited/removed events.
	events := obs.list()
	seen := make(map[string]bool)
	for _, ev := range events {
		seen[ev.EventType] = true
	}
	for _, expected := range []string{"runtime.container_created", "runtime.container_started", "runtime.container_exited", "runtime.container_removed"} {
		if !seen[expected] {
			t.Fatalf("expected runtime event %q to be recorded; got %+v", expected, events)
		}
	}
}
