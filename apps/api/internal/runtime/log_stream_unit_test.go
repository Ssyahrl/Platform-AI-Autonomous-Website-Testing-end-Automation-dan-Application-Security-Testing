package runtime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	stdruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type logMockDockerAPI struct {
	inspectResp container.InspectResponse
	inspectErr  error
	logPayload  []byte
	blockingR   *io.PipeReader
}

func (m *logMockDockerAPI) Ping(context.Context) (types.Ping, error) { return types.Ping{}, nil }
func (m *logMockDockerAPI) NetworkInspect(context.Context, string, network.InspectOptions) (network.Inspect, error) {
	return network.Inspect{Internal: true}, nil
}
func (m *logMockDockerAPI) NetworkList(context.Context, network.ListOptions) ([]network.Summary, error) {
	return nil, nil
}
func (m *logMockDockerAPI) NetworkCreate(context.Context, string, network.CreateOptions) (network.CreateResponse, error) {
	return network.CreateResponse{}, nil
}
func (m *logMockDockerAPI) NetworkRemove(context.Context, string) error { return nil }
func (m *logMockDockerAPI) NetworkConnect(context.Context, string, string, *network.EndpointSettings) error {
	return nil
}
func (m *logMockDockerAPI) ImageInspect(context.Context, string, ...client.ImageInspectOption) (image.InspectResponse, error) {
	return image.InspectResponse{}, nil
}
func (m *logMockDockerAPI) ContainerList(context.Context, container.ListOptions) ([]container.Summary, error) {
	return nil, nil
}
func (m *logMockDockerAPI) ContainerCreate(context.Context, *container.Config, *container.HostConfig, *network.NetworkingConfig, *ocispec.Platform, string) (container.CreateResponse, error) {
	return container.CreateResponse{}, nil
}
func (m *logMockDockerAPI) ContainerStart(context.Context, string, container.StartOptions) error {
	return nil
}
func (m *logMockDockerAPI) ContainerInspect(context.Context, string) (container.InspectResponse, error) {
	if m.inspectErr != nil {
		return container.InspectResponse{}, m.inspectErr
	}
	return m.inspectResp, nil
}
func (m *logMockDockerAPI) ContainerWait(context.Context, string, container.WaitCondition) (<-chan container.WaitResponse, <-chan error) {
	return nil, nil
}
func (m *logMockDockerAPI) ContainerKill(context.Context, string, string) error { return nil }
func (m *logMockDockerAPI) ContainerRemove(context.Context, string, container.RemoveOptions) error {
	return nil
}
func (m *logMockDockerAPI) ContainerLogs(context.Context, string, container.LogsOptions) (io.ReadCloser, error) {
	if m.blockingR != nil {
		return m.blockingR, nil
	}
	return io.NopCloser(bytes.NewReader(m.logPayload)), nil
}
func (m *logMockDockerAPI) HTTPClient() *http.Client { return http.DefaultClient }
func (m *logMockDockerAPI) Close() error             { return nil }

func buildMultiplexedDockerLogs(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	outW := stdcopy.NewStdWriter(&buf, stdcopy.Stdout)
	errW := stdcopy.NewStdWriter(&buf, stdcopy.Stderr)
	_, _ = outW.Write([]byte("2026-12-16T06:40:01.123456Z hello stdout line\n"))
	_, _ = errW.Write([]byte("2026-12-16T06:40:02.000000Z warning stderr line\n"))
	oversized := strings.Repeat("X", 5200)
	_, _ = outW.Write([]byte("2026-12-16T06:40:03.000000Z " + oversized + "\n"))
	return buf.Bytes()
}

func TestDockerRuntimeStreamContainerLogsDemuxTruncateCancelAndOwnership(t *testing.T) {
	const logScope = "cccccccccccccccccccccccccccccccc"
	const logInst = "mgr-log-1"
	mock := &logMockDockerAPI{
		inspectResp: container.InspectResponse{
			ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-owned-1"},
			Config: &container.Config{
				Labels: map[string]string{
					LabelManaged:       LabelManagedValue,
					LabelComponent:     LabelComponentWorker,
					LabelExecutionID:   "33333333-3333-4333-8333-333333333333",
					LabelWorkerID:      "log-w1",
					LabelAttemptNumber: "1",
					LabelWorkerType:    "nuclei",
					LabelDBScope:       logScope,
					LabelInstanceID:    logInst,
				},
			},
		},
		logPayload: buildMultiplexedDockerLogs(t),
	}
	rt := &DockerRuntime{
		cli:                mock,
		allowedInternalNet: NetworkNone,
		ownerDBScope:       logScope,
		ownerInstanceID:    logInst,
		nowFn:              func() time.Time { return time.Now().UTC() },
	}

	var lines []ContainerLogLine
	if err := rt.StreamContainerLogs(context.Background(), "ctr-owned-1", LogStreamOptions{
		Follow:       false,
		MaxLineBytes: 4096,
	}, func(l ContainerLogLine) {
		lines = append(lines, l)
	}); err != nil {
		t.Fatalf("StreamContainerLogs: %v", err)
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 demuxed lines, got %d: %+v", len(lines), lines)
	}
	var sawOutHello, sawErrWarn, sawTruncated bool
	for _, l := range lines {
		switch {
		case l.Stream == "stdout" && l.Line == "hello stdout line":
			sawOutHello = true
		case l.Stream == "stderr" && l.Line == "warning stderr line":
			sawErrWarn = true
		case l.Stream == "stdout" && strings.HasSuffix(l.Line, " [TRUNCATED]") && len(l.Line) <= 4096:
			sawTruncated = true
		default:
			t.Fatalf("unexpected demuxed log line: %+v", l)
		}
	}
	if !sawOutHello || !sawErrWarn || !sawTruncated {
		t.Fatalf("missing demuxed log lines: out=%v err=%v trunc=%v", sawOutHello, sawErrWarn, sawTruncated)
	}

	mockUnowned := &logMockDockerAPI{
		inspectResp: container.InspectResponse{
			ContainerJSONBase: &container.ContainerJSONBase{ID: "ctr-foreign"},
			Config:            &container.Config{Labels: map[string]string{}},
		},
	}
	rtUnowned := &DockerRuntime{cli: mockUnowned, allowedInternalNet: NetworkNone, ownerDBScope: logScope, ownerInstanceID: logInst, nowFn: func() time.Time { return time.Now().UTC() }}
	if err := rtUnowned.StreamContainerLogs(context.Background(), "ctr-foreign", LogStreamOptions{}, func(ContainerLogLine) {}); !errors.Is(err, ErrContainerNotOwned) {
		t.Fatalf("expected ErrContainerNotOwned, got %v", err)
	}
	mockMissing := &logMockDockerAPI{inspectErr: errdefs.ErrNotFound}
	rtMissing := &DockerRuntime{cli: mockMissing, allowedInternalNet: NetworkNone, ownerDBScope: logScope, ownerInstanceID: logInst, nowFn: func() time.Time { return time.Now().UTC() }}
	if err := rtMissing.StreamContainerLogs(context.Background(), "missing", LogStreamOptions{}, func(ContainerLogLine) {}); !errors.Is(err, ErrContainerNotFound) {
		t.Fatalf("expected ErrContainerNotFound, got %v", err)
	}

	stdruntime.Gosched()
	baseG := stdruntime.NumGoroutine()
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	mockBlock := &logMockDockerAPI{
		inspectResp: mock.inspectResp,
		blockingR:   pr,
	}
	rtBlock := &DockerRuntime{cli: mockBlock, allowedInternalNet: NetworkNone, ownerDBScope: logScope, ownerInstanceID: logInst, nowFn: func() time.Time { return time.Now().UTC() }}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = rtBlock.StreamContainerLogs(ctx, "ctr-owned-1", LogStreamOptions{Follow: true}, func(ContainerLogLine) {})
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	wg.Wait()
	stdruntime.Gosched()
	time.Sleep(30 * time.Millisecond)
	if afterG := stdruntime.NumGoroutine(); afterG > baseG+2 {
		t.Fatalf("goroutine leak after StreamContainerLogs cancel: base=%d after=%d", baseG, afterG)
	}
}
