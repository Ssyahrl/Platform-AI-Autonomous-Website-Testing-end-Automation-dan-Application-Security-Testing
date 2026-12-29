package runtime_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

const (
	testPinnedDigest = "sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
	testDBScope      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testInstanceID   = "mgr-test-1"
)

func validTestSpec(t *testing.T) runtime.ContainerSpec {
	t.Helper()
	outDir := t.TempDir()
	return runtime.ContainerSpec{
		Name:       "sentriq-unit-test-worker",
		Image:      "docker.io/library/alpine:3.21@" + testPinnedDigest,
		Command:    []string{"healthcheck"},
		WorkingDir: "/work",
		Labels: runtime.LabelSpec{
			ExecutionID:   "11111111-1111-4111-8111-111111111111",
			WorkerID:      "pw-worker-1",
			AttemptNumber: 1,
			WorkerType:    "playwright",
			DBScope:       testDBScope,
			InstanceID:    testInstanceID,
		},
		Security:  runtime.DefaultSecurityConfig(runtime.DefaultWorkerInternalNetwork),
		Resources: runtime.DefaultResourcePolicy(),
		Mounts: []runtime.BindMount{
			{Source: outDir, Target: "/work/out", ReadOnly: false},
		},
		Tmpfs: []runtime.TmpfsMount{
			{Target: "/tmp", SizeMB: 128, Exec: false, Suid: false},
		},
	}
}

func TestImageDigestPinningValidation(t *testing.T) {
	validCases := []string{
		"docker.io/library/alpine:3.21@" + testPinnedDigest,
		"mcr.microsoft.com/playwright:v1.65.2-noble@" + testPinnedDigest,
		"localhost:5000/sentriq/worker-base@" + testPinnedDigest,
	}
	for _, tc := range validCases {
		ref, err := runtime.ParsePinnedImage(tc)
		if err != nil {
			t.Fatalf("ParsePinnedImage(%q) unexpected err: %v", tc, err)
		}
		if "sha256:"+ref.Digest != testPinnedDigest {
			t.Fatalf("digest mismatch: got %s", ref.Digest)
		}
	}

	invalidCases := []struct {
		raw     string
		wantErr error
	}{
		{"", runtime.ErrValidation},
		{"alpine:latest", runtime.ErrSecurityPolicyViolation},
		{"alpine:3.21", runtime.ErrSecurityPolicyViolation},
		{"alpine@sha512:abcd", runtime.ErrSecurityPolicyViolation},
		{"alpine@sha256:nothex", runtime.ErrValidation},
		{"alpine@sha256:deadbeef", runtime.ErrValidation},
		{"alpine:t1:t2@sha256:" + strings.Repeat("a", 64), runtime.ErrValidation},
		{"Alpine:3.21@sha256:" + strings.Repeat("a", 64), runtime.ErrValidation},
		{"alpine?q=1@sha256:" + strings.Repeat("a", 64), runtime.ErrValidation},
		{"../evil@sha256:" + strings.Repeat("a", 64), runtime.ErrValidation},
	}
	for _, tc := range invalidCases {
		if _, err := runtime.ParsePinnedImage(tc.raw); !errors.Is(err, tc.wantErr) {
			t.Fatalf("ParsePinnedImage(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
		}
	}

	normCases := map[string]string{
		"alpine":                         "docker.io/library/alpine",
		"library/alpine":                 "docker.io/library/alpine",
		"docker.io/library/alpine":       "docker.io/library/alpine",
		"index.docker.io/library/alpine": "docker.io/library/alpine",
		"projectdiscovery/nuclei":        "docker.io/projectdiscovery/nuclei",
		"ghcr.io/zaproxy/zaproxy":        "ghcr.io/zaproxy/zaproxy",
		"localhost:5000/sentriq/worker":  "localhost:5000/sentriq/worker",
	}
	for in, want := range normCases {
		if got := runtime.NormalizeImageRepository(in); got != want {
			t.Fatalf("NormalizeImageRepository(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResourcePolicyValidationAndPresets(t *testing.T) {
	for _, wt := range []string{"playwright", "zap", "nuclei", "source_audit", "pdf_renderer"} {
		pol, err := runtime.PresetResourcePolicy(wt)
		if err != nil {
			t.Fatalf("PresetResourcePolicy(%s): %v", wt, err)
		}
		if pol.CPUCores <= 0 || pol.MemoryMB <= 0 || pol.PidsLimit <= 0 {
			t.Fatalf("invalid preset for %s: %+v", wt, pol)
		}
	}

	maxCap := runtime.ServerMaxResourcePolicy()
	badPolicies := []runtime.ResourcePolicy{
		{CPUCores: 4.0},
		{MemoryMB: 8192},
		{MemoryMB: 16},
		{PidsLimit: 2048},
		{TmpfsSizeMB: 4096},
		{ShmSizeMB: 2048},
		{ExecutionTimeout: 10 * time.Second},
		{ExecutionTimeout: 2 * time.Hour},
		{StopTimeout: 5 * time.Minute},
		{LogMaxSize: "200m"},
		{LogMaxFiles: 25},
		{CPUCores: -1},
	}
	for i, bad := range badPolicies {
		if _, err := runtime.ValidateResourcePolicy(bad, maxCap); !errors.Is(err, runtime.ErrResourcePolicyExceeded) {
			t.Fatalf("case %d (%+v): err = %v, want ErrResourcePolicyExceeded", i, bad, err)
		}
	}
}

func TestSecurityPolicyHardeningRejections(t *testing.T) {
	maxCap := runtime.ServerMaxResourcePolicy()

	// Valid baseline passes.
	base := validTestSpec(t)
	if _, err := runtime.ValidateContainerSpec(base, runtime.DefaultWorkerInternalNetwork, maxCap); err != nil {
		t.Fatalf("valid baseline spec failed: %v", err)
	}

	sockTarget := filepath.Join(t.TempDir(), "fake.sock")
	if err := os.WriteFile(sockTarget, []byte{}, 0o600); err != nil {
		t.Fatalf("write fake sock: %v", err)
	}
	sockLink := filepath.Join(t.TempDir(), "link-to-sock")
	if err := os.Symlink("/var/run/docker.sock", sockLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(s *runtime.ContainerSpec)
		wantErr error
	}{
		{
			name:    "reject privileged",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.Privileged = true },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject writable rootfs",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.ReadOnlyRootfs = false },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject missing CapDrop ALL",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.CapDrop = []string{"NET_RAW"} },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject CapAdd",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.CapAdd = []string{"SYS_ADMIN"} },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject no-new-privileges false",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.NoNewPrivileges = false },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject AutoRemove true",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.AutoRemove = true },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject root UID",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.User = "0:0" },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject username root",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.User = "root" },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject host network",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.NetworkMode = "host" },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject bridge network",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.NetworkMode = "bridge" },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject host pid",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.PidMode = "host" },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject host ipc",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.IpcMode = "host" },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name:    "reject host uts",
			mutate:  func(s *runtime.ContainerSpec) { s.Security.UTSMode = "host" },
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject docker.sock mount",
			mutate: func(s *runtime.ContainerSpec) {
				s.Mounts = []runtime.BindMount{{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock", ReadOnly: true}}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject arbitrary .sock mount",
			mutate: func(s *runtime.ContainerSpec) {
				s.Mounts = []runtime.BindMount{{Source: sockTarget, Target: "/work/s.sock", ReadOnly: true}}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject symlink resolving to docker.sock",
			mutate: func(s *runtime.ContainerSpec) {
				s.Mounts = []runtime.BindMount{{Source: sockLink, Target: "/work/s", ReadOnly: true}}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject writable bind mount outside /work/out",
			mutate: func(s *runtime.ContainerSpec) {
				s.Mounts = []runtime.BindMount{{Source: t.TempDir(), Target: "/work/secrets", ReadOnly: false}}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject exec tmpfs",
			mutate: func(s *runtime.ContainerSpec) {
				s.Tmpfs = []runtime.TmpfsMount{{Target: "/tmp", SizeMB: 64, Exec: true, Suid: false}}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject DOCKER_HOST env in worker",
			mutate: func(s *runtime.ContainerSpec) {
				s.Env = map[string]string{"DOCKER_HOST": "tcp://127.0.0.1:2375"}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject SENTRIQ_MASTER_KEY env in worker",
			mutate: func(s *runtime.ContainerSpec) {
				s.Env = map[string]string{"SENTRIQ_MASTER_KEY": "anything"}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject external DNS server 8.8.8.8",
			mutate: func(s *runtime.ContainerSpec) {
				s.Security.DNS = []string{"8.8.8.8"}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject Docker embedded DNS 127.0.0.11",
			mutate: func(s *runtime.ContainerSpec) {
				s.Security.DNS = []string{"127.0.0.11"}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
		{
			name: "reject host-gateway ExtraHosts",
			mutate: func(s *runtime.ContainerSpec) {
				s.Security.ExtraHosts = []string{"host.docker.internal:host-gateway"}
			},
			wantErr: runtime.ErrSecurityPolicyViolation,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp := validTestSpec(t)
			tc.mutate(&sp)
			if _, err := runtime.ValidateContainerSpec(sp, runtime.DefaultWorkerInternalNetwork, maxCap); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateContainerSpec(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestWorkerLabelOwnershipAndSecretRejection(t *testing.T) {
	labels, err := runtime.BuildWorkerLabels(runtime.LabelSpec{
		ExecutionID:   "11111111-1111-4111-8111-111111111111",
		WorkerID:      "pw-01",
		AttemptNumber: 1,
		WorkerType:    "playwright",
		DBScope:       testDBScope,
		InstanceID:    testInstanceID,
		Extra:         map[string]string{"env": "test"},
	})
	if err != nil {
		t.Fatalf("BuildWorkerLabels: %v", err)
	}
	if err := runtime.ValidateOwnedLabels(labels); err != nil {
		t.Fatalf("ValidateOwnedLabels valid: %v", err)
	}

	// Secret-bearing extra label rejected.
	if _, err := runtime.BuildWorkerLabels(runtime.LabelSpec{
		ExecutionID:   "11111111-1111-4111-8111-111111111111",
		WorkerID:      "pw-01",
		AttemptNumber: 1,
		WorkerType:    "playwright",
		DBScope:       testDBScope,
		InstanceID:    testInstanceID,
		Extra:         map[string]string{"api_token": "abc"},
	}); !errors.Is(err, runtime.ErrSecurityPolicyViolation) {
		t.Fatalf("expected ErrSecurityPolicyViolation on secret label key, got %v", err)
	}

	// Unowned labels rejected (including legacy labels lacking db_scope / instance_id).
	for _, unowned := range []map[string]string{
		nil,
		{"com.example.other": "1"},
		{runtime.LabelManaged: "false", runtime.LabelComponent: "worker", runtime.LabelExecutionID: "11111111-1111-4111-8111-111111111111", runtime.LabelWorkerID: "w1", runtime.LabelAttemptNumber: "1", runtime.LabelDBScope: testDBScope, runtime.LabelInstanceID: testInstanceID},
		{runtime.LabelManaged: "true", runtime.LabelComponent: "other", runtime.LabelExecutionID: "11111111-1111-4111-8111-111111111111", runtime.LabelWorkerID: "w1", runtime.LabelAttemptNumber: "1", runtime.LabelDBScope: testDBScope, runtime.LabelInstanceID: testInstanceID},
		{runtime.LabelManaged: "true", runtime.LabelComponent: "worker", runtime.LabelExecutionID: "11111111-1111-4111-8111-111111111111", runtime.LabelWorkerID: "w1", runtime.LabelAttemptNumber: "1"},
		{runtime.LabelManaged: "true", runtime.LabelComponent: "worker", runtime.LabelExecutionID: "11111111-1111-4111-8111-111111111111", runtime.LabelWorkerID: "w1", runtime.LabelAttemptNumber: "1", runtime.LabelDBScope: "not-a-hex-scope", runtime.LabelInstanceID: testInstanceID},
	} {
		if err := runtime.ValidateOwnedLabels(unowned); !errors.Is(err, runtime.ErrContainerNotOwned) {
			t.Fatalf("ValidateOwnedLabels(%v) err = %v, want ErrContainerNotOwned", unowned, err)
		}
	}
}

type mockRuntime struct {
	containers map[string]runtime.ContainerInfo
}

func (m *mockRuntime) Ping(context.Context) error { return nil }
func (m *mockRuntime) Close() error               { return nil }
func (m *mockRuntime) CreateContainer(_ context.Context, spec runtime.ContainerSpec) (runtime.ContainerHandle, error) {
	v, err := runtime.ValidateContainerSpec(spec, runtime.DefaultWorkerInternalNetwork, runtime.ServerMaxResourcePolicy())
	if err != nil {
		return runtime.ContainerHandle{}, err
	}
	id := "mock-" + v.Labels[runtime.LabelExecutionID]
	m.containers[id] = runtime.ContainerInfo{
		ID:             id,
		Name:           v.Name,
		Image:          v.Image.Canonical(),
		Labels:         v.Labels,
		ReadOnlyRootfs: true,
		Privileged:     false,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		NetworkMode:    v.Security.NetworkMode,
		User:           v.Security.User,
	}
	return runtime.ContainerHandle{ID: id, Name: v.Name, ImageDigest: "sha256:" + v.Image.Digest, CreatedAt: time.Now().UTC()}, nil
}
func (m *mockRuntime) StartContainer(_ context.Context, id string) error {
	c, ok := m.containers[id]
	if !ok {
		return runtime.ErrContainerNotFound
	}
	if err := runtime.ValidateOwnedLabels(c.Labels); err != nil {
		return err
	}
	c.Running = true
	c.Status = "running"
	m.containers[id] = c
	return nil
}
func (m *mockRuntime) InspectContainer(_ context.Context, id string) (runtime.ContainerInfo, error) {
	c, ok := m.containers[id]
	if !ok {
		return runtime.ContainerInfo{}, runtime.ErrContainerNotFound
	}
	if err := runtime.ValidateOwnedLabels(c.Labels); err != nil {
		return runtime.ContainerInfo{}, err
	}
	return c, nil
}
func (m *mockRuntime) WaitContainer(_ context.Context, id string) (runtime.WaitResult, error) {
	if _, err := m.InspectContainer(context.Background(), id); err != nil {
		return runtime.WaitResult{}, err
	}
	return runtime.WaitResult{ContainerID: id, ExitCode: 0, Duration: 5 * time.Millisecond}, nil
}
func (m *mockRuntime) StopContainer(_ context.Context, id string, _ time.Duration) (runtime.StopResult, error) {
	c, err := m.InspectContainer(context.Background(), id)
	if err != nil {
		return runtime.StopResult{}, err
	}
	c.Running = false
	m.containers[id] = c
	return runtime.StopResult{ContainerID: id, Graceful: true}, nil
}
func (m *mockRuntime) RemoveContainer(_ context.Context, id string, _ runtime.RemoveOptions) error {
	if _, err := m.InspectContainer(context.Background(), id); err != nil {
		if errors.Is(err, runtime.ErrContainerNotFound) {
			return nil
		}
		return err
	}
	delete(m.containers, id)
	return nil
}

func TestContainerRuntimeInterfaceWithMock(t *testing.T) {
	var rt runtime.ContainerRuntime = &mockRuntime{
		containers: map[string]runtime.ContainerInfo{
			"foreign-1": {ID: "foreign-1", Labels: map[string]string{"owner": "other"}},
		},
	}
	ctx := context.Background()

	// Foreign container cannot be inspected or removed.
	if _, err := rt.InspectContainer(ctx, "foreign-1"); !errors.Is(err, runtime.ErrContainerNotOwned) {
		t.Fatalf("foreign inspect err = %v, want ErrContainerNotOwned", err)
	}
	if err := rt.RemoveContainer(ctx, "foreign-1", runtime.RemoveOptions{ForceAfterStopTimeout: true}); !errors.Is(err, runtime.ErrContainerNotOwned) {
		t.Fatalf("foreign remove err = %v, want ErrContainerNotOwned", err)
	}

	h, err := rt.CreateContainer(ctx, validTestSpec(t))
	if err != nil {
		t.Fatalf("mock CreateContainer: %v", err)
	}
	if err := rt.StartContainer(ctx, h.ID); err != nil {
		t.Fatalf("mock StartContainer: %v", err)
	}
	if _, err := rt.WaitContainer(ctx, h.ID); err != nil {
		t.Fatalf("mock WaitContainer: %v", err)
	}
	if err := rt.RemoveContainer(ctx, h.ID, runtime.RemoveOptions{}); err != nil {
		t.Fatalf("mock RemoveContainer #1: %v", err)
	}
	if err := rt.RemoveContainer(ctx, h.ID, runtime.RemoveOptions{}); err != nil {
		t.Fatalf("mock idempotent RemoveContainer #2: %v", err)
	}
}

func TestEphemeralExecNetworkAndProxyEnvHardening(t *testing.T) {
	execID := "11111111-1111-4111-8111-111111111111"
	netName, err := runtime.ExecNetworkName(execID, 1)
	if err != nil || !runtime.IsAllowedExecNetworkName(netName) {
		t.Fatalf("ExecNetworkName failed: name=%q err=%v", netName, err)
	}

	// Ephemeral exec network + valid proxy ExtraHosts and credential-free HTTP_PROXY must validate.
	sp := validTestSpec(t)
	sp.Security = runtime.DefaultSecurityConfig(netName)
	sp.Security.ExtraHosts = []string{"sentriq-egress-proxy:172.31.12.2"}
	sp.Env = map[string]string{
		"HTTP_PROXY":  "http://sentriq-egress-proxy:3128",
		"HTTPS_PROXY": "http://sentriq-egress-proxy:3128",
		"NO_PROXY":    "localhost,127.0.0.1",
	}
	if _, err := runtime.ValidateContainerSpec(sp, runtime.DefaultWorkerInternalNetwork, runtime.ServerMaxResourcePolicy()); err != nil {
		t.Fatalf("expected valid ephemeral exec network spec, got: %v", err)
	}

	// Credential in proxy URL MUST be rejected.
	spBadProxy := sp
	spBadProxy.Env = map[string]string{"HTTP_PROXY": "http://exec:secret@sentriq-egress-proxy:3128"} //nolint:gosec // negative security test verifying credential-in-URL rejection
	if _, err := runtime.ValidateContainerSpec(spBadProxy, runtime.DefaultWorkerInternalNetwork, runtime.ServerMaxResourcePolicy()); !errors.Is(err, runtime.ErrSecurityPolicyViolation) {
		t.Fatalf("expected ErrSecurityPolicyViolation on proxy userinfo, got: %v", err)
	}

	// Proxy admin/HMAC secrets in worker env MUST be rejected.
	spBadAdminEnv := sp
	spBadAdminEnv.Env = map[string]string{"SENTRIQ_EGRESS_ADMIN_TOKEN": "leak"}
	if _, err := runtime.ValidateContainerSpec(spBadAdminEnv, runtime.DefaultWorkerInternalNetwork, runtime.ServerMaxResourcePolicy()); !errors.Is(err, runtime.ErrSecurityPolicyViolation) {
		t.Fatalf("expected ErrSecurityPolicyViolation on SENTRIQ_EGRESS_ADMIN_TOKEN, got: %v", err)
	}

	// Gateway IP (.1) and lab subnet (172.29.x) in ExtraHosts MUST be rejected.
	for _, badHost := range []string{"sentriq-egress-proxy:172.31.12.1", "sentriq-egress-proxy:172.29.0.2"} {
		spBadHost := sp
		spBadHost.Security.ExtraHosts = []string{badHost}
		if _, err := runtime.ValidateContainerSpec(spBadHost, runtime.DefaultWorkerInternalNetwork, runtime.ServerMaxResourcePolicy()); !errors.Is(err, runtime.ErrSecurityPolicyViolation) {
			t.Fatalf("expected ErrSecurityPolicyViolation for %s, got: %v", badHost, err)
		}
	}

	// ValidateProxyContainerSpec checks.
	sockDir := t.TempDir()
	validProxySpec := runtime.ProxyContainerSpec{
		ExecutionID:   execID,
		AttemptNumber: 1,
		Image:         "sentriq/egress-proxy@" + testPinnedDigest,
		User:          "10001:10001",
		ExecNetwork: runtime.ExecNetwork{
			Name:    netName,
			Subnet:  "172.31.12.0/24",
			Gateway: "172.31.12.1",
			ProxyIP: "172.31.12.2",
		},
		SocketHostDir: sockDir,
		AdminToken:    "adm-tok",
		HMACSecret:    "hmac-sec",
	}
	if _, err := runtime.ValidateProxyContainerSpec(validProxySpec); err != nil {
		t.Fatalf("ValidateProxyContainerSpec unexpected err: %v", err)
	}

	rootProxy := validProxySpec
	rootProxy.User = "0:0"
	if _, err := runtime.ValidateProxyContainerSpec(rootProxy); !errors.Is(err, runtime.ErrSecurityPolicyViolation) {
		t.Fatalf("expected ErrSecurityPolicyViolation on root proxy user, got: %v", err)
	}
}
