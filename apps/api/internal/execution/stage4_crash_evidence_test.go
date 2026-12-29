package execution_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/runtime"
)

type stage4FakeRuntime struct {
	mu sync.Mutex

	created map[string]runtime.ContainerSpec
	managed []runtime.ManagedContainerInfo
	infoMap map[string]runtime.ContainerInfo
	logsMap map[string][]runtime.ContainerLogLine

	waitFn       func(ctx context.Context, containerID string) (runtime.WaitResult, error)
	stopFn       func(ctx context.Context, containerID string, graceful time.Duration) (runtime.StopResult, error)
	streamLogsFn func(ctx context.Context, containerID string, opts runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error
	removeCount  map[string]int
	workDirHook  func(containerID string, spec runtime.ContainerSpec)
	proxySrvs    map[string]func()
}

func newStage4FakeRuntime() *stage4FakeRuntime {
	return &stage4FakeRuntime{
		created:     make(map[string]runtime.ContainerSpec),
		infoMap:     make(map[string]runtime.ContainerInfo),
		logsMap:     make(map[string][]runtime.ContainerLogLine),
		removeCount: make(map[string]int),
		proxySrvs:   make(map[string]func()),
	}
}

func (f *stage4FakeRuntime) Ping(context.Context) error { return nil }

func (f *stage4FakeRuntime) CreateIsolatedExecNetwork(_ context.Context, execID string, attempt int) (runtime.ExecNetwork, error) {
	name, err := runtime.ExecNetworkName(execID, attempt)
	if err != nil {
		return runtime.ExecNetwork{}, err
	}
	return runtime.ExecNetwork{Name: name, Subnet: "172.31.10.0/29", Gateway: "172.31.10.1", ProxyIP: "172.31.10.2"}, nil
}

func (f *stage4FakeRuntime) RemoveIsolatedExecNetwork(context.Context, string) error { return nil }

func (f *stage4FakeRuntime) LaunchExecProxyContainer(_ context.Context, spec runtime.ProxyContainerSpec) (runtime.ContainerHandle, error) {
	id := "proxy-" + spec.ExecutionID[:8]
	adminSock := filepath.Join(spec.SocketHostDir, "admin.sock")
	ln, err := net.Listen("unix", adminSock)
	if err != nil {
		return runtime.ContainerHandle{}, err
	}
	_ = os.Chmod(adminSock, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/v1/leases", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("/v1/leases/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	f.mu.Lock()
	f.proxySrvs[id] = func() {
		_ = srv.Close()
		_ = os.Remove(adminSock)
	}
	f.managed = append(f.managed, runtime.ManagedContainerInfo{
		ID: id, Name: "proxy-" + spec.ExecutionID[:8], ExecutionID: spec.ExecutionID, Component: "egress-proxy", Running: true,
		AttemptNumber: spec.AttemptNumber, DBScope: spec.DBScope, InstanceID: spec.InstanceID,
		Labels: map[string]string{
			runtime.LabelManaged:       runtime.LabelManagedValue,
			runtime.LabelComponent:     runtime.LabelComponentEgressProxy,
			runtime.LabelExecutionID:   spec.ExecutionID,
			runtime.LabelWorkerID:      runtime.LabelComponentEgressProxy,
			runtime.LabelAttemptNumber: "1",
			runtime.LabelWorkerType:    runtime.LabelComponentEgressProxy,
			runtime.LabelDBScope:       spec.DBScope,
			runtime.LabelInstanceID:    spec.InstanceID,
		},
	})
	f.mu.Unlock()
	return runtime.ContainerHandle{ID: id, Name: id, ImageDigest: spec.Image, CreatedAt: time.Now().UTC()}, nil
}

func (f *stage4FakeRuntime) CreateContainer(_ context.Context, spec runtime.ContainerSpec) (runtime.ContainerHandle, error) {
	id := "wrk-" + spec.Labels.ExecutionID[:8]
	f.mu.Lock()
	f.created[id] = spec
	f.managed = append(f.managed, runtime.ManagedContainerInfo{
		ID: id, Name: spec.Name, ExecutionID: spec.Labels.ExecutionID, Component: "worker", Running: false,
		AttemptNumber: spec.Labels.AttemptNumber, DBScope: spec.Labels.DBScope, InstanceID: spec.Labels.InstanceID,
		Labels: map[string]string{
			runtime.LabelManaged:       runtime.LabelManagedValue,
			runtime.LabelComponent:     runtime.LabelComponentWorker,
			runtime.LabelExecutionID:   spec.Labels.ExecutionID,
			runtime.LabelWorkerID:      spec.Labels.WorkerID,
			runtime.LabelAttemptNumber: "1",
			runtime.LabelWorkerType:    spec.Labels.WorkerType,
			runtime.LabelDBScope:       spec.Labels.DBScope,
			runtime.LabelInstanceID:    spec.Labels.InstanceID,
		},
	})
	f.infoMap[id] = runtime.ContainerInfo{ID: id, Name: spec.Name, Running: false, ExitCode: 0}
	hook := f.workDirHook
	f.mu.Unlock()
	if hook != nil {
		hook(id, spec)
	}
	return runtime.ContainerHandle{ID: id, Name: spec.Name, ImageDigest: spec.Image, CreatedAt: time.Now().UTC()}, nil
}

func (f *stage4FakeRuntime) StartContainer(_ context.Context, containerID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.managed {
		if f.managed[i].ID == containerID {
			f.managed[i].Running = true
		}
	}
	info := f.infoMap[containerID]
	info.Running = true
	f.infoMap[containerID] = info
	return nil
}

func (f *stage4FakeRuntime) InspectContainer(_ context.Context, containerID string) (runtime.ContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.infoMap[containerID]
	if !ok {
		return runtime.ContainerInfo{}, runtime.ErrContainerNotFound
	}
	return info, nil
}

func (f *stage4FakeRuntime) WaitContainer(ctx context.Context, containerID string) (runtime.WaitResult, error) {
	f.mu.Lock()
	fn := f.waitFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, containerID)
	}
	return runtime.WaitResult{ContainerID: containerID, ExitCode: 0}, nil
}

func (f *stage4FakeRuntime) StopContainer(ctx context.Context, containerID string, graceful time.Duration) (runtime.StopResult, error) {
	f.mu.Lock()
	fn := f.stopFn
	for i := range f.managed {
		if f.managed[i].ID == containerID {
			f.managed[i].Running = false
		}
	}
	info := f.infoMap[containerID]
	info.Running = false
	f.infoMap[containerID] = info
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, containerID, graceful)
	}
	return runtime.StopResult{ContainerID: containerID, Graceful: true}, nil
}

func (f *stage4FakeRuntime) RemoveContainer(_ context.Context, containerID string, _ runtime.RemoveOptions) error {
	f.mu.Lock()
	f.removeCount[containerID]++
	next := make([]runtime.ManagedContainerInfo, 0, len(f.managed))
	for _, c := range f.managed {
		if c.ID != containerID {
			next = append(next, c)
		}
	}
	f.managed = next
	stopSrv := f.proxySrvs[containerID]
	delete(f.proxySrvs, containerID)
	f.mu.Unlock()
	if stopSrv != nil {
		stopSrv()
	}
	return nil
}

func (f *stage4FakeRuntime) ListManagedContainers(context.Context) ([]runtime.ManagedContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]runtime.ManagedContainerInfo, len(f.managed))
	copy(out, f.managed)
	return out, nil
}

func (f *stage4FakeRuntime) ListExecNetworks(context.Context) ([]string, error) { return nil, nil }
func (f *stage4FakeRuntime) Close() error                                       { return nil }

func (f *stage4FakeRuntime) StreamContainerLogs(ctx context.Context, containerID string, opts runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
	f.mu.Lock()
	fn := f.streamLogsFn
	lines := append([]runtime.ContainerLogLine(nil), f.logsMap[containerID]...)
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, containerID, opts, onLine)
	}
	for _, l := range lines {
		if ctx.Err() != nil {
			return nil
		}
		onLine(l)
	}
	return nil
}

func makeStage4PNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 12, G: 180, B: 90, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func shortStage4WorkDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "s4-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func newStage4Manager(
	t *testing.T,
	h *execHarness,
	rt runtime.ExecIsolationRuntime,
	workDir string,
	logRedactor func(string, int) (string, error),
) *execution.Manager {
	t.Helper()
	masterRaw := make([]byte, crypto.MasterKeySize)
	if _, err := rand.Read(masterRaw); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	vault, err := crypto.NewVaultFromBase64(base64.StdEncoding.EncodeToString(masterRaw))
	if err != nil {
		t.Fatalf("NewVaultFromBase64: %v", err)
	}
	mat, err := execution.NewFileSecretMaterializer(t.TempDir(), vault, h.execRepo)
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}
	orch, err := execution.NewDispatchOrchestrator(h.db, h.execRepo, h.auditSvc, mat, execution.WithDispatchClock(h.clock.Now))
	if err != nil {
		t.Fatalf("NewDispatchOrchestrator: %v", err)
	}
	mgr, err := execution.NewManager(h.execSvc, h.execRepo, orch, rt, execution.ManagerConfig{
		WorkDir:               workDir,
		WorkerUser:            "10001:10001",
		EgressProxyImage:      e2eEgressProxyImage,
		WorkerImages:          map[string]string{"playwright": e2eWorkerBaseImage},
		PollInterval:          100 * time.Millisecond,
		HeartbeatPollInterval: 100 * time.Millisecond,
		HeavyConcurrency:      2,
		LightConcurrency:      2,
		StopTimeout:           2 * time.Second,
		MaxResultBytes:        execution.DefaultMaxResultPayloadBytes,
		MaxArtifactBytes:      2 << 20,
		MaxArtifacts:          20,
		MaxExecutionBytes:     8 << 20,
		LogRedactor:           logRedactor,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("execution.NewManager: %v", err)
	}
	return mgr
}

type persistedEvidenceBlob struct {
	ID           string
	EvidenceType string
	FileName     string
	MimeType     string
	StoragePath  string
	SHA256       string
	Data         []byte
}

func loadAllPersistedEvidence(t *testing.T, ctx context.Context, h *execHarness, store *evidence.LocalFSStore, execID string) (string, string, map[string]persistedEvidenceBlob) {
	t.Helper()
	var resID, outcome string
	if err := h.db.QueryRowContext(ctx, `SELECT id::text, outcome FROM execution_results WHERE execution_job_id = $1::uuid`, execID).Scan(&resID, &outcome); err != nil {
		t.Fatalf("query execution_results for %s: %v", execID, err)
	}
	rows, err := h.db.QueryContext(ctx, `
SELECT id::text, evidence_type, file_name, mime_type, storage_path, sha256_digest
FROM evidence
WHERE execution_result_id = $1::uuid
ORDER BY created_at ASC, file_name ASC`, resID)
	if err != nil {
		t.Fatalf("query evidence for %s: %v", resID, err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]persistedEvidenceBlob)
	for rows.Next() {
		var b persistedEvidenceBlob
		if err := rows.Scan(&b.ID, &b.EvidenceType, &b.FileName, &b.MimeType, &b.StoragePath, &b.SHA256); err != nil {
			t.Fatalf("scan evidence row: %v", err)
		}
		rc, _, oErr := store.OpenVerified(ctx, b.StoragePath, b.SHA256)
		if oErr != nil {
			t.Fatalf("OpenVerified %s (%s): %v", b.FileName, b.StoragePath, oErr)
		}
		data, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil {
			t.Fatalf("read verified blob %s: %v", b.FileName, rErr)
		}
		b.Data = data
		out[b.FileName] = b
	}
	return resID, outcome, out
}

func countEvidenceRows(t *testing.T, ctx context.Context, h *execHarness, execID string) (int, int) {
	t.Helper()
	var resCount, evCount int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM execution_results WHERE execution_job_id = $1::uuid`, execID).Scan(&resCount); err != nil {
		t.Fatalf("count execution_results: %v", err)
	}
	if err := h.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM evidence e
JOIN execution_results er ON er.id = e.execution_result_id
WHERE er.execution_job_id = $1::uuid`, execID).Scan(&evCount); err != nil {
		t.Fatalf("count evidence: %v", err)
	}
	return resCount, evCount
}

func assertNoSecretInAuditLogs(t *testing.T, ctx context.Context, h *execHarness, execID string, secrets ...string) {
	t.Helper()
	rows, err := h.db.QueryContext(ctx, `SELECT metadata::text FROM audit_logs WHERE entity_id = $1`, execID)
	if err != nil {
		t.Fatalf("query audit_logs: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var meta string
		if err := rows.Scan(&meta); err != nil {
			t.Fatalf("scan audit metadata: %v", err)
		}
		for _, sec := range secrets {
			if strings.Contains(meta, sec) {
				t.Fatalf("audit_logs leaked synthetic secret %q: %s", sec, meta)
			}
		}
	}
}

func seedPDFCrashJob(t *testing.T, ctx context.Context, h *execHarness, suffix string, timeoutSec int) (seededPlanBundle, execution.Job) {
	t.Helper()
	return seedApprovedJobForManager(t, ctx, h, suffix, plan.ModuleAutomation, "playwright", timeoutSec, "")
}

func waitJobTerminal(t *testing.T, svc *execution.Service, jobID string) execution.Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		j, err := svc.GetByID(context.Background(), jobID)
		if err == nil && execution.IsTerminal(j.Status) {
			return j
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for job %s to reach terminal status", jobID)
	return execution.Job{}
}

func TestStage4CrashEvidenceExitNonZeroAndSecrets(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	const (
		secStart  = "SYN_STAGE4_START_SECRET_1111"
		secMiddle = "SYN_STAGE4_MIDDLE_SECRET_2222"
		secEnd    = "SYN_STAGE4_END_SECRET_3333"
	)

	rt := newStage4FakeRuntime()
	rt.waitFn = func(_ context.Context, cid string) (runtime.WaitResult, error) {
		return runtime.WaitResult{ContainerID: cid, ExitCode: 42, ErrorMessage: "fatal api_key=" + secEnd}, nil
	}
	rt.streamLogsFn = func(_ context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
		ts := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
		onLine(runtime.ContainerLogLine{Stream: "stdout", Line: "boot Authorization: Bearer " + secStart, Timestamp: ts})
		onLine(runtime.ContainerLogLine{Stream: "stdout", Line: "mid step password=" + secMiddle + " reached checkout", Timestamp: ts.Add(time.Second)})
		onLine(runtime.ContainerLogLine{Stream: "stderr", Line: "crash token=" + secEnd + " exiting 42", Timestamp: ts.Add(2 * time.Second)})
		return nil
	}

	_, job := seedPDFCrashJob(t, ctx, h, "s4-exit42", 60)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	done := waitJobTerminal(t, h.execSvc, job.ID)
	mgr.Wait()

	if done.Status != execution.StatusFailed || done.FailureClassification == nil || *done.FailureClassification != execution.FailureWorkerCrash {
		t.Fatalf("expected Failed(worker_crash), got %+v", done)
	}
	_, outcome, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	if outcome != "Error" {
		t.Fatalf("outcome = %s, want Error", outcome)
	}
	logBlob, ok := blobs["container-stdio.log"]
	if !ok {
		t.Fatalf("missing container-stdio.log; got %v", blobs)
	}
	sumBlob, ok := blobs["diagnostic-summary.json"]
	if !ok {
		t.Fatalf("missing diagnostic-summary.json; got %v", blobs)
	}
	logText := string(logBlob.Data)
	for _, sec := range []string{secStart, secMiddle, secEnd} {
		if strings.Contains(logText, sec) {
			t.Fatalf("container-stdio.log leaked secret %q", sec)
		}
		if strings.Contains(string(sumBlob.Data), sec) {
			t.Fatalf("diagnostic-summary.json leaked secret %q", sec)
		}
	}
	if !strings.Contains(logText, "reached checkout") || !strings.Contains(logText, "exiting 42") {
		t.Fatalf("expected non-secret diagnostic context retained, got: %s", logText)
	}
	var sum map[string]any
	if err := json.Unmarshal(sumBlob.Data, &sum); err != nil {
		t.Fatalf("unmarshal diagnostic-summary.json: %v", err)
	}
	if int(sum["exit_code"].(float64)) != 42 || sum["redaction_failed"].(bool) {
		t.Fatalf("unexpected diagnostic summary: %+v", sum)
	}
	assertNoSecretInAuditLogs(t, ctx, h, job.ID, secStart, secMiddle, secEnd)
}

func TestStage4CrashEvidenceExitZeroMissingAndInvalidResult(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	cases := []struct {
		name      string
		writeBad  bool
		logMarker string
	}{
		{name: "missing-result", writeBad: false, logMarker: "finished without result"},
		{name: "invalid-result", writeBad: true, logMarker: "emitted malformed json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newStage4FakeRuntime()
			rt.workDirHook = func(_ string, spec runtime.ContainerSpec) {
				if tc.writeBad {
					for _, m := range spec.Mounts {
						if m.Target == "/work/out" {
							_ = os.WriteFile(filepath.Join(m.Source, "result.json"), []byte("{not-valid-json"), 0o600)
						}
					}
				}
			}
			rt.streamLogsFn = func(_ context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
				onLine(runtime.ContainerLogLine{Stream: "stderr", Line: tc.logMarker + " api_key=SYN_BAD_RES_444", Timestamp: time.Now().UTC()})
				return nil
			}
			_, job := seedPDFCrashJob(t, ctx, h, "s4-"+tc.name, 60)
			mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
			if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
				t.Fatalf("StepOnce = (%d, %v)", n, err)
			}
			done := waitJobTerminal(t, h.execSvc, job.ID)
			mgr.Wait()
			if done.Status != execution.StatusFailed {
				t.Fatalf("expected Failed, got %+v", done)
			}
			_, outcome, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
			if outcome != "Error" {
				t.Fatalf("outcome = %s, want Error", outcome)
			}
			logBlob := blobs["container-stdio.log"]
			if !strings.Contains(string(logBlob.Data), tc.logMarker) {
				t.Fatalf("expected %q preserved on exit 0 %s, got %q", tc.logMarker, tc.name, string(logBlob.Data))
			}
			if strings.Contains(string(logBlob.Data), "SYN_BAD_RES_444") {
				t.Fatalf("leaked secret in %s log", tc.name)
			}
			if _, ok := blobs["diagnostic-summary.json"]; !ok {
				t.Fatalf("missing diagnostic-summary.json for %s", tc.name)
			}
		})
	}
}

func TestStage4CrashEvidenceTimeoutFlushesFinalLogs(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	stoppedCh := make(chan struct{})
	rt := newStage4FakeRuntime()
	rt.waitFn = func(_ context.Context, cid string) (runtime.WaitResult, error) {
		return runtime.WaitResult{ContainerID: cid, TimedOut: true, ErrorMessage: "deadline hit"}, context.DeadlineExceeded
	}
	rt.stopFn = func(_ context.Context, cid string, _ time.Duration) (runtime.StopResult, error) {
		close(stoppedCh)
		return runtime.StopResult{ContainerID: cid, Graceful: true}, nil
	}
	rt.streamLogsFn = func(lCtx context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
		onLine(runtime.ContainerLogLine{Stream: "stdout", Line: "timeout-phase-started", Timestamp: time.Now().UTC()})
		select {
		case <-stoppedCh:
			onLine(runtime.ContainerLogLine{Stream: "stderr", Line: "FINAL_SIGTERM_FLUSH Authorization: Bearer SYN_TO_SECRET_555", Timestamp: time.Now().UTC()})
		case <-lCtx.Done():
		}
		return nil
	}

	_, job := seedPDFCrashJob(t, ctx, h, "s4-timeout", 30)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	done := waitJobTerminal(t, h.execSvc, job.ID)
	mgr.Wait()

	if done.Status != execution.StatusTimedOut || done.FailureClassification == nil || *done.FailureClassification != execution.FailureTimeout {
		t.Fatalf("expected TimedOut(timeout), got %+v", done)
	}
	_, _, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	logText := string(blobs["container-stdio.log"].Data)
	if !strings.Contains(logText, "FINAL_SIGTERM_FLUSH") {
		t.Fatalf("expected final SIGTERM log flushed after timeout StopContainer, got: %s", logText)
	}
	if strings.Contains(logText, "SYN_TO_SECRET_555") {
		t.Fatalf("timeout log leaked secret")
	}
	var sum map[string]any
	if err := json.Unmarshal(blobs["diagnostic-summary.json"].Data, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum["timed_out"].(bool) {
		t.Fatalf("expected timed_out=true in diagnostic summary: %+v", sum)
	}
}

func TestStage4CrashEvidenceCancelPreservesLogsAndStatus(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	pngBytes := makeStage4PNG(t)
	streamingCh := make(chan struct{})
	stoppedCh := make(chan struct{})

	rt := newStage4FakeRuntime()
	rt.workDirHook = func(_ string, spec runtime.ContainerSpec) {
		for _, m := range spec.Mounts {
			if m.Target == "/work/out" {
				shotDir := filepath.Join(m.Source, "screenshots")
				_ = os.MkdirAll(shotDir, 0o700)
				_ = os.WriteFile(filepath.Join(shotDir, "before-cancel.png"), pngBytes, 0o600)
			}
		}
	}
	rt.waitFn = func(wCtx context.Context, cid string) (runtime.WaitResult, error) {
		select {
		case <-stoppedCh:
		case <-wCtx.Done():
		}
		return runtime.WaitResult{ContainerID: cid, ExitCode: 143}, nil
	}
	rt.stopFn = func(_ context.Context, cid string, _ time.Duration) (runtime.StopResult, error) {
		select {
		case <-stoppedCh:
		default:
			close(stoppedCh)
		}
		return runtime.StopResult{ContainerID: cid, Graceful: true}, nil
	}
	rt.streamLogsFn = func(lCtx context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
		onLine(runtime.ContainerLogLine{Stream: "stdout", Line: "cancel-active-line password=SYN_CANCEL_666", Timestamp: time.Now().UTC()})
		close(streamingCh)
		select {
		case <-stoppedCh:
			onLine(runtime.ContainerLogLine{Stream: "stderr", Line: "cancel-final-flush-ok", Timestamp: time.Now().UTC()})
		case <-lCtx.Done():
		}
		return nil
	}

	bundle, job := seedPDFCrashJob(t, ctx, h, "s4-cancel", 60)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	select {
	case <-streamingCh:
	case <-time.After(5 * time.Second):
		t.Fatal("log collector did not start streaming")
	}

	actorIP := "127.0.0.1"
	cancelled, err := h.execSvc.Cancel(ctx, execution.ActorContext{UserID: bundle.UserID, ActorIP: &actorIP}, job.ID, execution.CancelInput{Reason: "qa stop"})
	if err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if cancelled.Status != execution.StatusCancelled {
		t.Fatalf("expected StatusCancelled, got %s", cancelled.Status)
	}
	mgr.Wait()

	after, err := h.execSvc.GetByID(ctx, job.ID)
	if err != nil || after.Status != execution.StatusCancelled {
		t.Fatalf("expected job status to remain Cancelled after crash evidence attach, got %+v err=%v", after, err)
	}
	_, outcome, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	if outcome != "Error" {
		t.Fatalf("outcome = %s, want Error", outcome)
	}
	if _, ok := blobs["before-cancel.png"]; !ok {
		t.Fatalf("expected partial screenshot preserved on cancel, got %v", blobs)
	}
	logText := string(blobs["container-stdio.log"].Data)
	if !strings.Contains(logText, "cancel-final-flush-ok") {
		t.Fatalf("expected final log line preserved on cancel, got: %s", logText)
	}
	if strings.Contains(logText, "SYN_CANCEL_666") {
		t.Fatalf("cancel log leaked secret")
	}
}

func TestStage4CrashEvidenceSilentOOMKilled(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	rt := newStage4FakeRuntime()
	rt.waitFn = func(_ context.Context, cid string) (runtime.WaitResult, error) {
		return runtime.WaitResult{ContainerID: cid, ExitCode: 137, OOMKilled: true}, nil
	}
	rt.streamLogsFn = func(_ context.Context, _ string, _ runtime.LogStreamOptions, _ func(runtime.ContainerLogLine)) error {
		return nil // silent OOM kill: zero log lines
	}

	_, job := seedPDFCrashJob(t, ctx, h, "s4-oom", 60)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	done := waitJobTerminal(t, h.execSvc, job.ID)
	mgr.Wait()

	if done.Status != execution.StatusFailed || done.FailureClassification == nil || *done.FailureClassification != execution.FailureWorkerCrash {
		t.Fatalf("expected Failed(worker_crash), got %+v", done)
	}
	_, outcome, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	if outcome != "Error" {
		t.Fatalf("outcome = %s, want Error", outcome)
	}
	sumBlob, ok := blobs["diagnostic-summary.json"]
	if !ok {
		t.Fatalf("expected diagnostic-summary.json even on silent OOM kill, got %v", blobs)
	}
	var sum map[string]any
	if err := json.Unmarshal(sumBlob.Data, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum["oom_killed"].(bool) || int(sum["exit_code"].(float64)) != 137 || int(sum["log_bytes_total"].(float64)) != 0 {
		t.Fatalf("unexpected silent OOM diagnostic summary: %+v", sum)
	}
}

func TestStage4CrashEvidenceHeadTailTruncationLargeLog(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	const (
		headMarker = "STARTUP_HEAD_MARKER_ALPHA"
		tailMarker = "FINAL_CRASH_STACK_TRACE_OMEGA"
		secStart   = "SYN_BIG_START_777"
		secMid     = "SYN_BIG_MID_888"
		secEnd     = "SYN_BIG_END_999"
	)

	rt := newStage4FakeRuntime()
	rt.waitFn = func(_ context.Context, cid string) (runtime.WaitResult, error) {
		return runtime.WaitResult{ContainerID: cid, ExitCode: 1}, nil
	}
	rt.streamLogsFn = func(_ context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
		ts := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
		onLine(runtime.ContainerLogLine{Stream: "stdout", Line: headMarker + " api_key=" + secStart, Timestamp: ts})
		filler := strings.Repeat("ordinary-worker-diagnostic-payload-", 40) // ~1.4 KiB
		for i := 0; i < 1100; i++ {                                         // ~1.55 MiB > 1 MiB cap
			line := fmt.Sprintf("line-%04d %s", i, filler)
			if i == 550 {
				line += " Authorization: Bearer " + secMid
			}
			onLine(runtime.ContainerLogLine{Stream: "stdout", Line: line, Timestamp: ts.Add(time.Duration(i) * time.Millisecond)})
		}
		onLine(runtime.ContainerLogLine{Stream: "stderr", Line: tailMarker + " password=" + secEnd, Timestamp: ts.Add(2 * time.Second)})
		return nil
	}

	_, job := seedPDFCrashJob(t, ctx, h, "s4-biglog", 60)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	waitJobTerminal(t, h.execSvc, job.ID)
	mgr.Wait()

	_, _, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	logBlob := blobs["container-stdio.log"]
	if len(logBlob.Data) > 1<<20 {
		t.Fatalf("container-stdio.log exceeded 1 MiB cap: %d", len(logBlob.Data))
	}
	logText := string(logBlob.Data)
	if !strings.Contains(logText, headMarker) {
		t.Fatalf("expected head marker preserved after truncation")
	}
	if !strings.Contains(logText, tailMarker) {
		t.Fatalf("expected tail crash stack trace preserved after truncation")
	}
	if !strings.Contains(logText, "TRUNCATED: container log capture exceeded 1048576 bytes") {
		t.Fatalf("expected truncation notice in container-stdio.log")
	}
	for _, sec := range []string{secStart, secMid, secEnd} {
		if strings.Contains(logText, sec) {
			t.Fatalf("truncated log leaked secret %q", sec)
		}
	}
	var sum map[string]any
	if err := json.Unmarshal(blobs["diagnostic-summary.json"].Data, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum["log_truncated"].(bool) || sum["log_bytes_dropped"].(float64) <= 0 {
		t.Fatalf("expected log_truncated=true and log_bytes_dropped>0, got %+v", sum)
	}
}

func TestStage4CrashEvidenceRedactionFailureFailClosed(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	cases := []struct {
		name     string
		redactor func(string, int) (string, error)
		secret   string
	}{
		{
			name: "error",
			redactor: func(string, int) (string, error) {
				return "", errors.New("redactor unavailable")
			},
			secret: "SYN_REDACT_ERR_1234", // #nosec G101 -- synthetic test marker
		},
		{
			name: "panic",
			redactor: func(string, int) (string, error) {
				panic("redactor boom")
			},
			secret: "SYN_REDACT_PANIC_5678", // #nosec G101 -- synthetic test marker
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newStage4FakeRuntime()
			rt.waitFn = func(_ context.Context, cid string) (runtime.WaitResult, error) {
				return runtime.WaitResult{ContainerID: cid, ExitCode: 9, ErrorMessage: "err " + tc.secret}, nil
			}
			rt.streamLogsFn = func(_ context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
				onLine(runtime.ContainerLogLine{Stream: "stderr", Line: "SUPER_SENSITIVE " + tc.secret, Timestamp: time.Now().UTC()})
				return nil
			}
			_, job := seedPDFCrashJob(t, ctx, h, "s4-redfail-"+tc.name, 60)
			mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), tc.redactor)
			if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
				t.Fatalf("StepOnce = (%d, %v)", n, err)
			}
			waitJobTerminal(t, h.execSvc, job.ID)
			mgr.Wait()

			_, _, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
			logText := string(blobs["container-stdio.log"].Data)
			sumText := string(blobs["diagnostic-summary.json"].Data)
			if strings.Contains(logText, tc.secret) || strings.Contains(sumText, tc.secret) {
				t.Fatalf("raw secret leaked on redaction %s! log=%q sum=%q", tc.name, logText, sumText)
			}
			if !strings.Contains(logText, "[LOG_REDACTION_FAILED: raw line discarded]") {
				t.Fatalf("expected fail-closed redaction marker, got %q", logText)
			}
			var sum map[string]any
			if err := json.Unmarshal(blobs["diagnostic-summary.json"].Data, &sum); err != nil {
				t.Fatalf("unmarshal summary: %v", err)
			}
			if !sum["redaction_failed"].(bool) || sum["redaction_errors"].(float64) < 1 {
				t.Fatalf("expected redaction_failed=true and redaction_errors>=1, got %+v", sum)
			}
			assertNoSecretInAuditLogs(t, ctx, h, job.ID, tc.secret)
		})
	}
}

func TestStage4CrashEvidenceConcurrentCleanupVsLogCollector(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, _, _ = setupIngestionService(t, h)
	ctx := context.Background()

	stoppedCh := make(chan struct{})
	rt := newStage4FakeRuntime()
	rt.waitFn = func(wCtx context.Context, cid string) (runtime.WaitResult, error) {
		select {
		case <-stoppedCh:
		case <-wCtx.Done():
		}
		return runtime.WaitResult{ContainerID: cid, ExitCode: 137}, nil
	}
	rt.stopFn = func(_ context.Context, cid string, _ time.Duration) (runtime.StopResult, error) {
		select {
		case <-stoppedCh:
		default:
			close(stoppedCh)
		}
		return runtime.StopResult{ContainerID: cid, Graceful: true}, nil
	}
	rt.streamLogsFn = func(lCtx context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
		for i := 0; i < 40; i++ {
			if lCtx.Err() != nil {
				return nil
			}
			onLine(runtime.ContainerLogLine{Stream: "stdout", Line: fmt.Sprintf("race-line-%d", i), Timestamp: time.Now().UTC()})
			time.Sleep(2 * time.Millisecond)
		}
		return nil
	}

	_, job := seedPDFCrashJob(t, ctx, h, "s4-race-clean", 60)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}

	// Hammer TerminateExecution concurrently while log collector and persistence run.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = mgr.TerminateExecution(ctx, job.ID)
		}()
	}
	wg.Wait()
	mgr.Wait()
}

func TestStage4CrashEvidenceRestartRecoveryPartialAndIdempotency(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	workRoot := shortStage4WorkDir(t)
	pngBytes := makeStage4PNG(t)
	const orphanSecret = "SYN_ORPHAN_RESTART_SECRET_9001" // #nosec G101 -- synthetic test marker

	// Create a job stuck in Failed status as if Control Plane crashed before harvesting its exited container & /work/out.
	_, job := seedPDFCrashJob(t, ctx, h, "s4-restart", 60)
	claimed, ok, err := h.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "dead-mgr-w1", WorkerTypes: []string{"playwright"}})
	if err != nil || !ok || claimed.ID != job.ID {
		t.Fatalf("ClaimNextJob = (%+v, %v, %v)", claimed, ok, err)
	}
	cid := "orphan-ctr-" + job.ID[:8]
	if _, err := h.execSvc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{ContainerID: &cid, Reason: "test"}); err != nil {
		t.Fatalf("Transition Running: %v", err)
	}
	fc := execution.FailureWorkerCrash
	msg := "previous control plane crashed"
	if _, err := h.execSvc.Transition(ctx, job.ID, execution.StatusFailed, execution.TransitionOptions{FailureClassification: &fc, ErrorMessage: &msg, Reason: "restart"}); err != nil {
		t.Fatalf("Transition Failed: %v", err)
	}

	// Populate orphan workDir with 1 valid PNG, 1 incomplete .tmp, 1 incomplete .part, and 1 corrupt JSON.
	orphanOut := filepath.Join(workRoot, fmt.Sprintf("%s-a%d", job.ID, claimed.AttemptNumber), "out")
	_ = os.MkdirAll(filepath.Join(orphanOut, "screenshots"), 0o700)
	_ = os.WriteFile(filepath.Join(orphanOut, "screenshots", "valid-before-crash.png"), pngBytes, 0o600)
	_ = os.WriteFile(filepath.Join(orphanOut, "screenshots", "incomplete.png.tmp"), []byte("half-written"), 0o600)
	_ = os.WriteFile(filepath.Join(orphanOut, "screenshots", "partial.part"), []byte("half-written"), 0o600)
	_ = os.WriteFile(filepath.Join(orphanOut, "corrupt.json"), []byte("{truncated"), 0o600)

	rt := newStage4FakeRuntime()
	rt.managed = append(rt.managed, ownedFakeManagedContainer(t, h, cid, "sentriq-orphan", job.ID, "worker", false))
	rt.infoMap[cid] = runtime.ContainerInfo{ID: cid, ExitCode: 137, OOMKilled: true, Running: false}
	rt.logsMap[cid] = []runtime.ContainerLogLine{
		{Stream: "stderr", Line: "orphan crash api_key=" + orphanSecret + " last-seen-url=/login", Timestamp: time.Now().UTC()},
	}

	// First recovery via Manager.Start (calls reapOrphansSafe before dispatch).
	mgr1 := newStage4Manager(t, h, rt, workRoot, nil)
	ctx1, cancel1 := context.WithCancel(ctx)
	if err := mgr1.Start(ctx1); err != nil {
		t.Fatalf("mgr1.Start: %v", err)
	}
	cancel1()
	mgr1.Wait()

	resCnt1, evCnt1 := countEvidenceRows(t, ctx, h, job.ID)
	if resCnt1 != 1 || evCnt1 != 3 { // container-stdio.log + diagnostic-summary.json + valid-before-crash.png
		t.Fatalf("after 1st recovery: resCnt=%d evCnt=%d (want 1, 3)", resCnt1, evCnt1)
	}

	_, outcome, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	if outcome != "Error" {
		t.Fatalf("outcome = %s, want Error", outcome)
	}
	if _, ok := blobs["valid-before-crash.png"]; !ok {
		t.Fatalf("missing valid-before-crash.png in recovered blobs: %v", blobs)
	}
	for _, badName := range []string{"incomplete.png.tmp", "partial.part", "corrupt.json"} {
		if _, exists := blobs[badName]; exists {
			t.Fatalf("incomplete/corrupt artifact %s must NOT be promoted", badName)
		}
	}
	logText := string(blobs["container-stdio.log"].Data)
	if strings.Contains(logText, orphanSecret) {
		t.Fatalf("orphan recovered log leaked secret")
	}
	if !strings.Contains(logText, "last-seen-url=/login") {
		t.Fatalf("expected orphan diagnostic line preserved, got: %s", logText)
	}
	var sum map[string]any
	if err := json.Unmarshal(blobs["diagnostic-summary.json"].Data, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum["oom_killed"].(bool) || int(sum["partial_artifacts_saved"].(float64)) != 1 || int(sum["partial_artifacts_skipped"].(float64)) != 1 {
		t.Fatalf("unexpected restart diagnostic summary: %+v", sum)
	}
	if remaining, _ := rt.ListManagedContainers(ctx); len(remaining) != 0 {
		t.Fatalf("expected orphan container removed, got %+v", remaining)
	}
	if _, statErr := os.Stat(filepath.Dir(orphanOut)); !os.IsNotExist(statErr) {
		t.Fatalf("expected orphan workDir removed after recovery, statErr=%v", statErr)
	}

	// Re-run recovery a second time with the same container + workDir: MUST produce zero duplicates!
	_ = os.MkdirAll(filepath.Join(orphanOut, "screenshots"), 0o700)
	_ = os.WriteFile(filepath.Join(orphanOut, "screenshots", "valid-before-crash.png"), pngBytes, 0o600)
	rt.managed = append(rt.managed, ownedFakeManagedContainer(t, h, cid, "sentriq-orphan", job.ID, "worker", false))
	mgr2 := newStage4Manager(t, h, rt, workRoot, nil)
	ctx2, cancel2 := context.WithCancel(ctx)
	if err := mgr2.Start(ctx2); err != nil {
		t.Fatalf("mgr2.Start: %v", err)
	}
	cancel2()
	mgr2.Wait()

	resCnt2, evCnt2 := countEvidenceRows(t, ctx, h, job.ID)
	if resCnt2 != resCnt1 || evCnt2 != evCnt1 {
		t.Fatalf("repeated recovery duplicated rows: before=(%d,%d) after=(%d,%d)", resCnt1, evCnt1, resCnt2, evCnt2)
	}
}

func ownedFakeManagedContainer(t *testing.T, h *execHarness, id, name, execID, comp string, running bool) runtime.ManagedContainerInfo {
	t.Helper()
	dbScope, err := runtime.ResolveDBScopeFromSQL(context.Background(), h.db, "")
	if err != nil {
		t.Fatalf("ResolveDBScopeFromSQL: %v", err)
	}
	instID, err := runtime.GenerateInstanceID("mgr-s4")
	if err != nil {
		t.Fatalf("GenerateInstanceID: %v", err)
	}
	return runtime.ManagedContainerInfo{
		ID: id, Name: name, ExecutionID: execID, Component: comp, Running: running,
		AttemptNumber: 1, DBScope: dbScope, InstanceID: instID,
		Labels: map[string]string{
			runtime.LabelManaged:       runtime.LabelManagedValue,
			runtime.LabelComponent:     comp,
			runtime.LabelExecutionID:   execID,
			runtime.LabelWorkerID:      "fake-w1",
			runtime.LabelAttemptNumber: "1",
			runtime.LabelWorkerType:    "playwright",
			runtime.LabelDBScope:       dbScope,
			runtime.LabelInstanceID:    instID,
		},
	}
}

func TestStage4CrashEvidencePartialRecoveryRejectsSymlink(t *testing.T) {
	h := setupExecutionHarness(t)
	_, _, store, _ := setupIngestionService(t, h)
	ctx := context.Background()

	outsideSecret := filepath.Join(t.TempDir(), "host-secret.txt")
	const hostData = "HOST_FILE_MUST_NEVER_BE_READ_999"
	_ = os.WriteFile(outsideSecret, []byte(hostData), 0o600)

	rt := newStage4FakeRuntime()
	rt.workDirHook = func(_ string, spec runtime.ContainerSpec) {
		for _, m := range spec.Mounts {
			if m.Target == "/work/out" {
				_ = os.WriteFile(filepath.Join(m.Source, "good.png"), makeStage4PNG(t), 0o600)
				_ = os.Symlink(outsideSecret, filepath.Join(m.Source, "evil.log"))
			}
		}
	}
	rt.waitFn = func(_ context.Context, cid string) (runtime.WaitResult, error) {
		return runtime.WaitResult{ContainerID: cid, ExitCode: 2}, nil
	}
	rt.streamLogsFn = func(_ context.Context, _ string, _ runtime.LogStreamOptions, onLine func(runtime.ContainerLogLine)) error {
		onLine(runtime.ContainerLogLine{Stream: "stderr", Line: "worker-crashed-with-symlink", Timestamp: time.Now().UTC()})
		return nil
	}

	_, job := seedPDFCrashJob(t, ctx, h, "s4-symlink", 60)
	mgr := newStage4Manager(t, h, rt, shortStage4WorkDir(t), nil)
	if n, err := mgr.StepOnce(ctx); err != nil || n != 1 {
		t.Fatalf("StepOnce = (%d, %v)", n, err)
	}
	waitJobTerminal(t, h.execSvc, job.ID)
	mgr.Wait()

	_, _, blobs := loadAllPersistedEvidence(t, ctx, h, store, job.ID)
	for name, b := range blobs {
		if strings.Contains(string(b.Data), hostData) {
			t.Fatalf("blob %s leaked symlinked host file contents", name)
		}
	}
	if _, ok := blobs["evil.log"]; ok {
		t.Fatalf("symlink artifact evil.log must never be recovered")
	}
	var sum map[string]any
	if err := json.Unmarshal(blobs["diagnostic-summary.json"].Data, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum["partial_recovery_aborted"].(bool) {
		t.Fatalf("expected partial_recovery_aborted=true on symlink, got %+v", sum)
	}
	if !strings.Contains(string(blobs["container-stdio.log"].Data), "worker-crashed-with-symlink") {
		t.Fatalf("expected redacted container log preserved even when partial recovery aborted")
	}
}

func TestStage4CrashEvidenceReaperProtectsActiveStaged(t *testing.T) {
	evRoot := t.TempDir()
	store, err := evidence.NewLocalFSStore(evRoot)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	ctx := context.Background()
	projID := "11111111-1111-4111-8111-111111111111"
	execID := "22222222-2222-4222-8222-222222222222"

	staged, err := store.Stage(ctx, projID, execID, "host-logs/container-stdio.log", evidence.TypeExecutionLog, "text/plain", "", 1<<20, strings.NewReader("crash diagnostic line\n"))
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}

	// Simulate reaper running while execution is still active (isExecutionTerminal returns false).
	rep, err := store.ReapOrphans(ctx, 0,
		func(_ context.Context, id string) (bool, error) {
			if id == execID {
				return false, nil
			}
			return true, nil
		},
		func(context.Context, string) (bool, error) { return true, nil },
	)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if rep.RemovedStagingDirs != 0 {
		t.Fatalf("reaper deleted active staged directory: %+v", rep)
	}
	if _, ok, hErr := store.HasStaged(ctx, projID, execID, "host-logs/container-stdio.log"); hErr != nil || !ok {
		t.Fatalf("active staged file disappeared after ReapOrphans: ok=%v err=%v", ok, hErr)
	}
	stored, err := store.Promote(ctx, projID, execID, "host-logs/container-stdio.log", staged.SHA256Digest)
	if err != nil {
		t.Fatalf("Promote after reaper: %v", err)
	}
	rc, _, err := store.OpenVerified(ctx, stored.StoragePath, stored.SHA256Digest)
	if err != nil {
		t.Fatalf("OpenVerified after reaper: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "crash diagnostic line\n" {
		t.Fatalf("unexpected promoted payload: %q", string(got))
	}
}
