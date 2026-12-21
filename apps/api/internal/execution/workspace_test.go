package execution

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/crypto"
)

func TestWorkspaceSecureReadbackRejectsSymlinksAndTraversal(t *testing.T) {
	t.Parallel()

	outDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "host-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("DO_NOT_READ"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(outDir, "screenshots"), 0o750); err != nil {
		t.Fatalf("mkdir screenshots: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "heartbeat.json"), []byte(`{"timestamp":"2026-12-16T04:00:00Z","phase":"running"}`), 0o600); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "screenshots", "step1.png"), []byte("png-bytes"), 0o600); err != nil {
		t.Fatalf("write screenshot: %v", err)
	}

	// Valid heartbeat and artifact read cleanly.
	_, at, ok, err := ReadWorkerHeartbeat(outDir)
	if err != nil || !ok || at.IsZero() {
		t.Fatalf("ReadWorkerHeartbeat failed: ok=%v at=%v err=%v", ok, at, err)
	}
	arts, err := CollectWorkerArtifacts(outDir, 1024, 10)
	if err != nil || len(arts) != 1 || arts[0].RelativePath != "screenshots/step1.png" || arts[0].EvidenceType != "screenshot" {
		t.Fatalf("CollectWorkerArtifacts failed: arts=%+v err=%v", arts, err)
	}

	// Traversal & leading-slash paths MUST be rejected.
	for _, bad := range []string{"../host-secret.txt", "/etc/passwd", "screenshots/../../etc/passwd", ""} {
		if _, _, err := OpenWorkspaceFileNoSymlink(outDir, bad, 1024); !errors.Is(err, ErrWorkspaceSecurity) {
			t.Fatalf("expected ErrWorkspaceSecurity for %q, got %v", bad, err)
		}
	}

	// Symlink to outside file MUST be rejected.
	symlinkEscape := filepath.Join(outDir, "escape.txt")
	if err := os.Symlink(outsideFile, symlinkEscape); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := OpenWorkspaceFileNoSymlink(outDir, "escape.txt", 1024); !errors.Is(err, ErrWorkspaceSecurity) {
		t.Fatalf("expected ErrWorkspaceSecurity on outside symlink, got %v", err)
	}
	if _, err := CollectWorkerArtifacts(outDir, 1024, 10); !errors.Is(err, ErrWorkspaceSecurity) {
		t.Fatalf("expected CollectWorkerArtifacts to fail on symlink, got %v", err)
	}
	_ = os.Remove(symlinkEscape)

	// Intra-root symlink MUST also be rejected (O_NOFOLLOW + Lstat).
	intraLink := filepath.Join(outDir, "intra.png")
	if err := os.Symlink("screenshots/step1.png", intraLink); err != nil {
		t.Fatalf("intra symlink: %v", err)
	}
	if _, _, err := OpenWorkspaceFileNoSymlink(outDir, "intra.png", 1024); !errors.Is(err, ErrWorkspaceSecurity) {
		t.Fatalf("expected ErrWorkspaceSecurity on intra-root symlink, got %v", err)
	}
	_ = os.Remove(intraLink)

	// Directory symlink MUST be rejected.
	outsideDir := t.TempDir()
	dirLink := filepath.Join(outDir, "dirlink")
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Fatalf("dir symlink: %v", err)
	}
	if _, _, err := OpenWorkspaceFileNoSymlink(outDir, "dirlink/x.txt", 1024); !errors.Is(err, ErrWorkspaceSecurity) {
		t.Fatalf("expected ErrWorkspaceSecurity on directory symlink, got %v", err)
	}
	_ = os.Remove(dirLink)

	// FIFO (named pipe) MUST be rejected cleanly without blocking.
	fifoPath := filepath.Join(outDir, "pipe.log")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, _, err := OpenWorkspaceFileNoSymlink(outDir, "pipe.log", 1024); !errors.Is(err, ErrWorkspaceSecurity) {
		t.Fatalf("expected ErrWorkspaceSecurity on FIFO, got %v", err)
	}
}

func TestFileMaterializerStagesProxyTokenMode0400AndWipes(t *testing.T) {
	t.Parallel()

	key := make([]byte, crypto.MasterKeySize)
	for i := range key {
		key[i] = byte(i + 3)
	}
	vault, err := crypto.NewVault(key)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mat, err := NewFileSecretMaterializer(t.TempDir(), vault, stubSecretStore{})
	if err != nil {
		t.Fatalf("NewFileSecretMaterializer: %v", err)
	}

	job, app, _, now := buildValidDualGateFixture(t, false, nil)
	verified, _, err := VerifyDualGate(job, app, nil, now)
	if err != nil {
		t.Fatalf("VerifyDualGate: %v", err)
	}
	verified.SecretRefs = nil
	verified.TargetAccount = nil

	ms, err := mat.Materialize(context.Background(), verified)
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if ms.ProxyTokenFile == nil || *ms.ProxyTokenFile != "/work/secrets/proxy.token" || ms.ProxyTokenValue == "" {
		t.Fatalf("expected proxy.token materialized, got %+v", ms)
	}
	hostProxyFile := filepath.Join(ms.Mount.HostDir, DefaultProxyTokenFileName)
	st, err := os.Stat(hostProxyFile)
	if err != nil {
		t.Fatalf("stat proxy.token: %v", err)
	}
	if st.Mode().Perm() != 0o400 {
		t.Fatalf("proxy.token mode = %#o, want 0400", st.Mode().Perm())
	}
	raw, _, err := OpenWorkspaceFileNoSymlink(ms.Mount.HostDir, DefaultProxyTokenFileName, 1024)
	if err != nil {
		t.Fatalf("read proxy.token: %v", err)
	}
	if string(raw) != strings.ToLower(job.ID)+":"+ms.ProxyTokenValue {
		t.Fatalf("unexpected proxy.token format: %q", string(raw))
	}

	if err := ms.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if ms.ProxyTokenValue != "" {
		t.Fatal("ProxyTokenValue not zeroed after Cleanup")
	}
	if _, err := os.Stat(hostProxyFile); !os.IsNotExist(err) {
		t.Fatalf("expected proxy.token removed after Cleanup, err=%v", err)
	}
}

func TestE5T04CStreamingWorkspaceReaderAndLogBuffer(t *testing.T) {
	t.Parallel()

	outDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outDir, "har"), 0o750); err != nil {
		t.Fatalf("mkdir har: %v", err)
	}
	payload := bytes.Repeat([]byte("abc123"), 500)
	artPath := filepath.Join(outDir, "har", "traffic.har")
	if err := os.WriteFile(artPath, payload, 0o600); err != nil {
		t.Fatalf("write har: %v", err)
	}

	// Non-buffering tree validation succeeds on valid regular files.
	if err := ValidateWorkspaceTreeNoSymlink(outDir, 5); err != nil {
		t.Fatalf("ValidateWorkspaceTreeNoSymlink: %v", err)
	}

	// Streaming read in small chunks returns exact bytes.
	rc, st, err := OpenWorkspaceReadCloserNoSymlink(outDir, "har/traffic.har", int64(len(payload)))
	if err != nil {
		t.Fatalf("OpenWorkspaceReadCloserNoSymlink: %v", err)
	}
	if st.Size() != int64(len(payload)) {
		_ = rc.Close()
		t.Fatalf("stat.Size() = %d, want %d", st.Size(), len(payload))
	}
	var got bytes.Buffer
	chunk := make([]byte, 128)
	for {
		n, rErr := rc.Read(chunk)
		if n > 0 {
			got.Write(chunk[:n])
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = rc.Close()
			t.Fatalf("stream read: %v", rErr)
		}
	}
	_ = rc.Close()
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatal("streamed bytes mismatch")
	}

	// Reject oversized file before reading.
	if _, _, err := OpenWorkspaceReadCloserNoSymlink(outDir, "har/traffic.har", int64(len(payload)-1)); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation on size ceiling, got %v", err)
	}

	// Reject file that grows beyond maxBytes mid-stream (simulated via File append while streaming).
	rcGrow, _, err := OpenWorkspaceReadCloserNoSymlink(outDir, "har/traffic.har", int64(len(payload)))
	if err != nil {
		t.Fatalf("OpenWorkspaceReadCloserNoSymlink grow: %v", err)
	}
	if err := os.WriteFile(artPath, append(append([]byte(nil), payload...), 'X'), 0o600); err != nil {
		_ = rcGrow.Close()
		t.Fatalf("append har: %v", err)
	}
	_, growReadErr := io.ReadAll(rcGrow)
	_ = rcGrow.Close()
	if !errors.Is(growReadErr, ErrValidation) {
		t.Fatalf("expected ErrValidation when file grows mid-stream, got %v", growReadErr)
	}

	// ValidateWorkspaceTreeNoSymlink rejects excessive file count and symlinks.
	for i := 0; i < 6; i++ {
		name := filepath.Join(outDir, "har", string(rune('a'+i))+".log")
		if err := os.WriteFile(name, []byte("ok"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := ValidateWorkspaceTreeNoSymlink(outDir, 3); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation on artifact count > 3, got %v", err)
	}

	symDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "host.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	_ = os.Symlink(outside, filepath.Join(symDir, "escape.log"))
	if err := ValidateWorkspaceTreeNoSymlink(symDir, 10); !errors.Is(err, ErrWorkspaceSecurity) {
		t.Fatalf("expected ErrWorkspaceSecurity on symlink, got %v", err)
	}

	// containerLogBuffer redacts secrets and caps at 1 MiB cleanly.
	var logBuf containerLogBuffer
	ts := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	logBuf.Append("stdout", "Authorization: Bearer TOP_SECRET_BEARER_12345 connecting https://alice:pass123@example.com/app", ts)
	chunkLine := strings.Repeat("safe-log-line-", 120)
	for i := 0; i < 1200; i++ {
		logBuf.Append("stderr", chunkLine, ts)
	}
	logBytes := logBuf.Bytes()
	if len(logBytes) > maxCapturedContainerLogSize {
		t.Fatalf("containerLogBuffer exceeded 1 MiB cap: %d", len(logBytes))
	}
	logText := string(logBytes)
	if strings.Contains(logText, "TOP_SECRET_BEARER_12345") || strings.Contains(logText, "pass123") {
		t.Fatalf("containerLogBuffer leaked secret: %s", logText[:min(256, len(logText))])
	}
	if !strings.Contains(logText, containerLogTruncNotice) {
		t.Fatal("expected truncation marker in overflowing containerLogBuffer")
	}
}
