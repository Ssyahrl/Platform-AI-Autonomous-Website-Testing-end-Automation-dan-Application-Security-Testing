package dummywebapp_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	dummyAppImageTag     = "sentriq/dummy-web-app:0.1.0"
	alpinePinnedImageRef = "docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
)

func runCmd(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func TestDummyWebAppDockerHardeningAndIsolationIntegration(t *testing.T) {
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if ver, err := runCmd(ctx, wd, nil, "docker", "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker unavailable (%v): %s", err, ver)
	}
	if internal, err := runCmd(ctx, wd, nil, "docker", "network", "inspect", "sentriq-lab-targets", "--format", "{{.Internal}}"); err != nil {
		t.Fatalf("required docker network sentriq-lab-targets missing: %v (%s)", err, internal)
	}
	if internal, err := runCmd(ctx, wd, nil, "docker", "network", "inspect", "sentriq-worker-internal", "--format", "{{.Internal}}"); err != nil || internal != "true" {
		t.Fatalf("required internal network sentriq-worker-internal invalid: internal=%q err=%v", internal, err)
	}

	binDir := filepath.Join(wd, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	binPath := filepath.Join(binDir, "dummy-web-app")
	buildEnv := append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOWORK=off")
	if out, err := runCmd(ctx, wd, buildEnv, "go", "build", "-trimpath", "-o", binPath, "./cmd/dummy-web-app"); err != nil {
		t.Fatalf("go build dummy-web-app: %v\n%s", err, out)
	}
	if out, err := runCmd(ctx, wd, nil, "docker", "build", "-t", dummyAppImageTag, "."); err != nil {
		t.Fatalf("docker build %s: %v\n%s", dummyAppImageTag, err, out)
	}

	containerName := "sentriq-e6t01-dummy-app-it"
	_, _ = runCmd(context.Background(), wd, nil, "docker", "rm", "-f", containerName)
	t.Cleanup(func() {
		_, _ = runCmd(context.Background(), wd, nil, "docker", "rm", "-f", containerName)
	})

	const labIP = "172.29.0.62"
	if out, err := runCmd(ctx, wd, nil, "docker", "run", "-d",
		"--name", containerName,
		"--network", "sentriq-lab-targets",
		"--ip", labIP,
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt", "no-new-privileges:true",
		"--user", "10001:10001",
		"--pids-limit=128",
		"--memory=128m",
		dummyAppImageTag,
	); err != nil {
		t.Fatalf("docker run %s: %v\n%s", containerName, err, out)
	}

	// Verify hardening attributes via docker inspect.
	inspectFmt := "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}"
	inspOut, err := runCmd(ctx, wd, nil, "docker", "inspect", containerName, "--format", inspectFmt)
	if err != nil {
		t.Fatalf("docker inspect: %v (%s)", err, inspOut)
	}
	parts := strings.SplitN(inspOut, "|", 4)
	if len(parts) != 4 {
		t.Fatalf("unexpected docker inspect format: %q", inspOut)
	}
	if parts[0] != "10001:10001" {
		t.Fatalf("container User = %q, want 10001:10001", parts[0])
	}
	if parts[1] != "true" {
		t.Fatalf("container ReadonlyRootfs = %q, want true", parts[1])
	}
	if !strings.Contains(parts[2], "ALL") {
		t.Fatalf("container CapDrop = %q, want ALL", parts[2])
	}
	if !strings.Contains(parts[3], "no-new-privileges") {
		t.Fatalf("container SecurityOpt = %q, want no-new-privileges", parts[3])
	}

	// Wait for /healthz readiness inside sentriq-lab-targets.
	probeName := "sentriq-e6t01-lab-probe"
	_, _ = runCmd(context.Background(), wd, nil, "docker", "rm", "-f", probeName)
	var healthy bool
	for i := 0; i < 20; i++ {
		if _, err := runCmd(ctx, wd, nil, "docker", "run", "--rm",
			"--name", probeName,
			"--network", "sentriq-lab-targets",
			alpinePinnedImageRef,
			"wget", "-qO-", "-T", "2", "http://"+labIP+":3000/healthz",
		); err == nil {
			healthy = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !healthy {
		logs, _ := runCmd(ctx, wd, nil, "docker", "logs", containerName)
		t.Fatalf("dummy-web-app failed healthcheck on sentriq-lab-targets; logs:\n%s", logs)
	}

	// Verify an unprivileged worker on sentriq-worker-internal CANNOT connect directly to dummy-web-app or internet.
	workerName := "sentriq-e6t01-worker-direct-block"
	_, _ = runCmd(context.Background(), wd, nil, "docker", "rm", "-f", workerName)
	if out, err := runCmd(ctx, wd, nil, "docker", "run", "--rm",
		"--name", workerName,
		"--network", "sentriq-worker-internal",
		"--user", "10001:10001",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt", "no-new-privileges:true",
		alpinePinnedImageRef,
		"/bin/sh", "-c", "if nc -z -w 2 "+labIP+" 3000 >/dev/null 2>&1; then exit 11; fi; if nc -z -w 2 1.1.1.1 80 >/dev/null 2>&1; then exit 12; fi; exit 0",
	); err != nil {
		t.Fatalf("direct worker-to-target or internet isolation check failed: %v (%s)", err, out)
	}
}
