package runtime_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

func TestDockerRuntimeRealContainerLogStreamingE2E(t *testing.T) {
	if os.Getenv("SENTRIQ_RUN_DOCKER_TESTS") == "0" {
		t.Skip("docker runtime integration tests disabled")
	}
	rt, err := runtime.NewDockerRuntime(runtime.DockerRuntimeConfig{
		AllowedInternalNetwork: runtime.DefaultWorkerInternalNetwork,
		OwnerDBScope:           testDBScope,
		OwnerInstanceID:        testInstanceID,
	})
	if err != nil {
		t.Skipf("docker runtime unavailable: %v", err)
	}
	defer func() { _ = rt.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := rt.Ping(ctx); err != nil {
		t.Skipf("docker daemon unreachable: %v", err)
	}

	const pinnedWorkerBase = "sentriq/worker-base:0.1.0@sha256:e04d72451aaa8ab7e064cb418d6411cf13a38c9104921bd7dc7cee868aa9aae7"
	spec := runtime.ContainerSpec{
		Name:       "sentriq-log-stream-e2e",
		Image:      pinnedWorkerBase,
		Command:    []string{"/bin/sh", "-c", "echo 'OUT:hello-log'; echo 'ERR:warn-log' >&2; exit 0"},
		WorkingDir: "/work",
		Labels: runtime.LabelSpec{
			ExecutionID:   "33333333-3333-4333-8333-333333333333",
			WorkerID:      "log-e2e-w1",
			AttemptNumber: 1,
			WorkerType:    "nuclei",
			DBScope:       testDBScope,
			InstanceID:    testInstanceID,
		},
		Security:  runtime.DefaultSecurityConfig(runtime.NetworkNone),
		Resources: runtime.DefaultResourcePolicy(),
		Tmpfs:     []runtime.TmpfsMount{{Target: "/tmp", SizeMB: 32}},
	}
	h, err := rt.CreateContainer(ctx, spec)
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	defer func() {
		_ = rt.RemoveContainer(context.Background(), h.ID, runtime.RemoveOptions{ForceAfterStopTimeout: true, GracefulTimeout: time.Second})
	}()
	if err := rt.StartContainer(ctx, h.ID); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	if _, err := rt.WaitContainer(ctx, h.ID); err != nil {
		t.Fatalf("WaitContainer: %v", err)
	}

	var gotOut, gotErr bool
	if err := rt.StreamContainerLogs(ctx, h.ID, runtime.LogStreamOptions{
		Follow: false,
		Tail:   "50",
	}, func(l runtime.ContainerLogLine) {
		if l.Stream == "stdout" && strings.Contains(l.Line, "OUT:hello-log") {
			gotOut = true
		}
		if l.Stream == "stderr" && strings.Contains(l.Line, "ERR:warn-log") {
			gotErr = true
		}
	}); err != nil {
		t.Fatalf("StreamContainerLogs real container: %v", err)
	}
	if !gotOut || !gotErr {
		t.Fatalf("expected both real stdout and stderr lines, gotOut=%v gotErr=%v", gotOut, gotErr)
	}
}
