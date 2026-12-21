package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func testPNG(tag string) []byte {
	return append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte(tag)...)
}

func TestStage1PromoteVsReapOrphansConcurrencyAndDedupMtimeRefresh(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	store.nowFn = func() time.Time { return now }

	projID := "11111111-1111-4111-8111-111111111111"
	exec1 := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	exec2 := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	data := testPNG("dedup-race-payload")
	digest := shaHex(data)

	// Stage and promote once, then backdate permanent blob to simulate an old unreferenced orphan.
	if _, err := store.Stage(ctx, projID, exec1, "screenshots/s.png", TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); err != nil {
		t.Fatalf("Stage exec1: %v", err)
	}
	stored1, err := store.Promote(ctx, projID, exec1, "screenshots/s.png", digest)
	if err != nil {
		t.Fatalf("Promote exec1: %v", err)
	}
	blobAbs := filepath.Join(root, filepath.FromSlash(stored1.StoragePath))
	oldTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(blobAbs, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes old blob: %v", err)
	}

	// Stage identical content for exec2.
	if _, err := store.Stage(ctx, projID, exec2, "screenshots/s.png", TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); err != nil {
		t.Fatalf("Stage exec2: %v", err)
	}

	// Race Promote(exec2) (dedup reuse of old blob) against ReapOrphans reporting it unreferenced.
	enteredCallback := make(chan struct{})
	releaseCallback := make(chan struct{})
	var reapErr error
	var reapReport OrphanReapReport
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		reapReport, reapErr = store.ReapOrphans(ctx, 30*time.Minute,
			func(_ context.Context, _ string) (bool, error) { return false, nil },
			func(_ context.Context, sp string) (bool, error) {
				if sp == stored1.StoragePath {
					close(enteredCallback)
					<-releaseCallback
				}
				return false, nil
			},
		)
	}()

	<-enteredCallback
	// Promote reuses old blob and MUST refresh its mtime to now before ReapOrphans acquires blobMu.
	stored2, promErr := store.Promote(ctx, projID, exec2, "screenshots/s.png", digest)
	if promErr != nil {
		close(releaseCallback)
		wg.Wait()
		t.Fatalf("Promote exec2 failed: %v", promErr)
	}
	if stored2.StoragePath != stored1.StoragePath {
		close(releaseCallback)
		wg.Wait()
		t.Fatalf("dedup storage path mismatch: %q != %q", stored2.StoragePath, stored1.StoragePath)
	}
	close(releaseCallback)
	wg.Wait()

	if reapErr != nil {
		t.Fatalf("ReapOrphans error: %v", reapErr)
	}
	if reapReport.RemovedBlobs != 0 {
		t.Fatalf("ReapOrphans deleted reused permanent blob during Promote race! report=%+v", reapReport)
	}
	if _, _, err := store.OpenVerified(ctx, stored2.StoragePath, digest); err != nil {
		t.Fatalf("OpenVerified after race failed: %v", err)
	}
	info, err := os.Stat(blobAbs)
	if err != nil {
		t.Fatalf("stat reused blob: %v", err)
	}
	if info.ModTime().UTC().Before(now.Add(-time.Second)) {
		t.Fatalf("expected reused blob mtime refreshed near %v, got %v", now, info.ModTime().UTC())
	}
}

func TestStage1CorruptedPermanentBlobNeverSilentlyOverwritten(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	projID := "11111111-1111-4111-8111-111111111111"
	exec1 := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	data := testPNG("original-verified-bytes")
	digest := shaHex(data)

	if _, err := store.Stage(ctx, projID, exec1, "screenshots/a.png", TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	stored, err := store.Promote(ctx, projID, exec1, "screenshots/a.png", digest)
	if err != nil {
		t.Fatalf("Promote initial: %v", err)
	}

	// Corrupt permanent blob on disk.
	corruptPayload := []byte("CORRUPTED_TAMPERED_DATA")
	blobAbs := filepath.Join(root, filepath.FromSlash(stored.StoragePath))
	if err := os.WriteFile(blobAbs, corruptPayload, 0o600); err != nil {
		t.Fatalf("write corrupt blob: %v", err)
	}

	// Re-promoting valid staged artifact MUST fail closed with ErrHashMismatch and MUST NOT overwrite corrupt file.
	if _, err := store.Promote(ctx, projID, exec1, "screenshots/a.png", digest); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("Promote over corrupt permanent blob err = %v, want ErrHashMismatch", err)
	}
	onDisk, err := os.ReadFile(blobAbs) // #nosec G304 -- test tempdir
	if err != nil {
		t.Fatalf("read corrupt blob: %v", err)
	}
	if !bytes.Equal(onDisk, corruptPayload) {
		t.Fatalf("corrupted permanent blob was silently overwritten!")
	}
}

func TestStage1SymlinkHardlinkFIFOAndParentDirSwapRejected(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	projID := "11111111-1111-4111-8111-111111111111"
	execID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	data := testPNG("security-node-check")
	digest := shaHex(data)

	if _, err := store.Stage(ctx, projID, execID, "screenshots/ok.png", TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	stored, err := store.Promote(ctx, projID, execID, "screenshots/ok.png", digest)
	if err != nil {
		t.Fatalf("Promote: %v", err)
	}
	blobAbs := filepath.Join(root, filepath.FromSlash(stored.StoragePath))
	shardAbs := filepath.Dir(blobAbs)

	// 1. Hardlink on permanent blob (Nlink == 2) MUST be rejected by OpenVerified and Promote.
	hlPath := filepath.Join(t.TempDir(), "hardlink-copy")
	if err := os.Link(blobAbs, hlPath); err != nil {
		t.Skipf("hardlinks unsupported on filesystem: %v", err)
	}
	if _, _, err := store.OpenVerified(ctx, stored.StoragePath, digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("OpenVerified hardlink err = %v, want ErrUnsafePath", err)
	}
	if _, err := store.Promote(ctx, projID, execID, "screenshots/ok.png", digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Promote hardlink slot err = %v, want ErrUnsafePath", err)
	}
	_ = os.Remove(hlPath)

	// 2. FIFO on permanent blob slot MUST fail immediately (O_NONBLOCK) without hanging.
	_ = os.Remove(blobAbs)
	if err := syscall.Mkfifo(blobAbs, 0o600); err != nil {
		t.Skipf("mkfifo unsupported on filesystem: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, oErr := store.OpenVerified(ctx, stored.StoragePath, digest)
		done <- oErr
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenVerified FIFO err = %v, want ErrUnsafePath", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("OpenVerified hung on FIFO (missing O_NONBLOCK?)")
	}
	if _, err := store.Promote(ctx, projID, execID, "screenshots/ok.png", digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Promote FIFO slot err = %v, want ErrUnsafePath", err)
	}
	_ = os.Remove(blobAbs)

	// 3. Symlink on permanent blob slot rejected.
	decoy := filepath.Join(t.TempDir(), "decoy")
	_ = os.WriteFile(decoy, data, 0o600)
	if err := os.Symlink(decoy, blobAbs); err != nil {
		t.Fatalf("symlink blob: %v", err)
	}
	if _, err := store.Promote(ctx, projID, execID, "screenshots/ok.png", digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Promote symlink slot err = %v, want ErrUnsafePath", err)
	}
	_ = os.Remove(blobAbs)

	// 4. Parent directory swap (shard dir replaced with symlink pointing outside root).
	evilDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(evilDir, digest), data, 0o600)
	_ = os.RemoveAll(shardAbs)
	if err := os.Symlink(evilDir, shardAbs); err != nil {
		t.Fatalf("symlink shard dir: %v", err)
	}
	if _, _, err := store.OpenVerified(ctx, stored.StoragePath, digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("OpenVerified parent dir symlink err = %v, want ErrUnsafePath", err)
	}
	if _, err := store.Promote(ctx, projID, execID, "screenshots/ok.png", digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Promote parent dir symlink err = %v, want ErrUnsafePath", err)
	}

	// 5. Symlinked staging execution directory rejected by HasStaged & ListStagedFiles & DeleteStagedExecution.
	stageExecDir := filepath.Join(root, "staging", projID, execID)
	_ = os.RemoveAll(stageExecDir)
	if err := os.Symlink(evilDir, stageExecDir); err != nil {
		t.Fatalf("symlink staging exec dir: %v", err)
	}
	if _, _, err := store.HasStaged(ctx, projID, execID, "screenshots/ok.png"); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("HasStaged symlink dir err = %v, want ErrUnsafePath", err)
	}
	if _, err := store.ListStagedFiles(ctx, projID, execID); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("ListStagedFiles symlink dir err = %v, want ErrUnsafePath", err)
	}
	if err := store.DeleteStagedExecution(ctx, projID, execID); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("DeleteStagedExecution symlink dir err = %v, want ErrUnsafePath", err)
	}
}

func TestStage1ParentDirectoryFsyncEnforcedAndFailClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	var syncCount atomic.Int64
	store.syncDirFn = func(f *os.File) error {
		syncCount.Add(1)
		return f.Sync()
	}

	projID := "11111111-1111-4111-8111-111111111111"
	execID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	data := testPNG("fsync-check")
	digest := shaHex(data)

	if _, err := store.Stage(ctx, projID, execID, "screenshots/fs.png", TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	afterStage := syncCount.Load()
	if afterStage < 2 {
		t.Fatalf("expected parent dir fsyncs during Stage (blob + meta), got %d", afterStage)
	}

	if _, err := store.Promote(ctx, projID, execID, "screenshots/fs.png", digest); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	afterPromote := syncCount.Load()
	if afterPromote <= afterStage {
		t.Fatalf("expected parent dir fsync during Promote, before=%d after=%d", afterStage, afterPromote)
	}

	if err := store.DeleteStagedExecution(ctx, projID, execID); err != nil {
		t.Fatalf("DeleteStagedExecution: %v", err)
	}
	if syncCount.Load() <= afterPromote {
		t.Fatalf("expected parent dir fsync during DeleteStagedExecution")
	}

	// Simulate fsync error -> Stage must fail closed.
	sentinel := errors.New("injected dir fsync EIO")
	store.syncDirFn = func(_ *os.File) error { return sentinel }
	if _, err := store.Stage(ctx, projID, execID, "screenshots/fail.png", TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); !errors.Is(err, sentinel) {
		t.Fatalf("Stage with failing dir fsync err = %v, want %v", err, sentinel)
	}
}

func TestStage1InvalidStagedMetadataAndOrphanBlobQuotaFailClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalFSStore(root, WithExecutionQuota(512, 5))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	projID := "11111111-1111-4111-8111-111111111111"
	execID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	rel := "screenshots/meta.png"
	key := stagedKey(rel)
	data := testPNG("meta-validation-bytes")
	digest := shaHex(data)

	stageDir := filepath.Join(root, "staging", projID, execID)
	metaPath := filepath.Join(stageDir, key+".json")
	blobPath := filepath.Join(stageDir, key+".blob")

	resetValid := func() {
		t.Helper()
		_ = os.RemoveAll(stageDir)
		if _, sErr := store.Stage(ctx, projID, execID, rel, TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); sErr != nil {
			t.Fatalf("Stage resetValid: %v", sErr)
		}
	}

	// 1. Unknown field rejected.
	resetValid()
	badUnknown := fmt.Sprintf(`{"project_id":%q,"execution_id":%q,"relative_path":%q,"file_name":"meta.png","evidence_type":"screenshot","mime_type":"image/png","size_bytes":%d,"sha256_digest":%q,"staged_at":%q,"extra":1}`,
		projID, execID, rel, len(data), digest, time.Now().UTC().Format(time.RFC3339Nano))
	_ = os.WriteFile(metaPath, []byte(badUnknown), 0o600)
	if _, _, err := store.HasStaged(ctx, projID, execID, rel); !errors.Is(err, ErrValidation) {
		t.Fatalf("unknown field meta err = %v, want ErrValidation", err)
	}

	// 2. Disallowed MIME for evidence_type rejected.
	resetValid()
	badMIME, _ := json.Marshal(StagedBlob{
		ProjectID: projID, ExecutionID: execID, RelativePath: rel, FileName: "meta.png",
		EvidenceType: TypeScreenshot, MimeType: "application/json", SizeBytes: int64(len(data)),
		SHA256Digest: digest, StagedAt: time.Now().UTC(),
	})
	_ = os.WriteFile(metaPath, badMIME, 0o600)
	if _, _, err := store.HasStaged(ctx, projID, execID, rel); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("bad MIME meta err = %v, want ErrUnsupportedMediaType", err)
	}

	// 3. Invalid SHA256 digest format rejected.
	resetValid()
	badSHA, _ := json.Marshal(StagedBlob{
		ProjectID: projID, ExecutionID: execID, RelativePath: rel, FileName: "meta.png",
		EvidenceType: TypeScreenshot, MimeType: "image/png", SizeBytes: int64(len(data)),
		SHA256Digest: "not-a-sha256", StagedAt: time.Now().UTC(),
	})
	_ = os.WriteFile(metaPath, badSHA, 0o600)
	if _, _, err := store.HasStaged(ctx, projID, execID, rel); !errors.Is(err, ErrValidation) {
		t.Fatalf("bad SHA meta err = %v, want ErrValidation", err)
	}

	// 4. Backing .blob missing while .json present fails closed.
	resetValid()
	_ = os.Remove(blobPath)
	if _, _, err := store.HasStaged(ctx, projID, execID, rel); !errors.Is(err, ErrStagedArtifactMissing) {
		t.Fatalf("missing backing blob err = %v, want ErrStagedArtifactMissing", err)
	}

	// 5. Backing .blob size mismatch fails closed.
	resetValid()
	_ = os.WriteFile(blobPath, append(data, 'X'), 0o600)
	if _, _, err := store.HasStaged(ctx, projID, execID, rel); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("blob size mismatch err = %v, want ErrHashMismatch", err)
	}

	// 6. Corrupt .json causes ListStagedFiles to fail closed (never silently skipped).
	resetValid()
	_ = os.WriteFile(metaPath, []byte("{corrupt"), 0o600)
	if _, err := store.ListStagedFiles(ctx, projID, execID); !errors.Is(err, ErrValidation) {
		t.Fatalf("corrupt meta in ListStagedFiles err = %v, want ErrValidation", err)
	}

	// 7. Orphan .blob without .json is still counted toward quota.
	_ = os.RemoveAll(stageDir)
	_ = os.MkdirAll(stageDir, 0o700)
	orphanKey := stagedKey("screenshots/orphan.png")
	_ = os.WriteFile(filepath.Join(stageDir, orphanKey+".blob"), bytes.Repeat([]byte("Z"), 480), 0o600)
	small := testPNG(strings.Repeat("S", 60))
	if _, err := store.Stage(ctx, projID, execID, "screenshots/new.png", TypeScreenshot, "image/png", "", 512, bytes.NewReader(small)); !errors.Is(err, ErrExecutionQuotaExceeded) {
		t.Fatalf("orphan .blob bypass quota err = %v, want ErrExecutionQuotaExceeded", err)
	}
}

func TestStage1StoragePathSHAMismatchAndStaleTempCleanup(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	store.nowFn = func() time.Time { return now }

	projID := "11111111-1111-4111-8111-111111111111"
	execActive := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	data := testPNG("path-sha-consistency")
	digest := shaHex(data)

	if _, err := store.Stage(ctx, projID, execActive, "screenshots/p.png", TypeScreenshot, "image/png", digest, 1024, bytes.NewReader(data)); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	stored, err := store.Promote(ctx, projID, execActive, "screenshots/p.png", digest)
	if err != nil {
		t.Fatalf("Promote: %v", err)
	}

	// Canonical storage_path mismatch against expected SHA must fail closed.
	wrongDigest := strings.Repeat("a", 64)
	if _, _, err := store.OpenVerified(ctx, stored.StoragePath, wrongDigest); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("OpenVerified storage_path/SHA mismatch err = %v, want ErrHashMismatch", err)
	}
	expectedPath, err := ExpectedBlobStoragePath(projID, digest)
	if err != nil || expectedPath != stored.StoragePath {
		t.Fatalf("ExpectedBlobStoragePath = (%q, %v), want %q", expectedPath, err, stored.StoragePath)
	}

	// Create stale AND fresh temp dotfiles inside non-terminal execution staging & blob shard dirs.
	stageDir := filepath.Join(root, "staging", projID, execActive)
	shardDir := filepath.Dir(filepath.Join(root, filepath.FromSlash(stored.StoragePath)))
	staleTime := now.Add(-2 * time.Hour)

	staleFiles := []string{
		filepath.Join(stageDir, ".upload-stale1"),
		filepath.Join(stageDir, ".upload-stale1.scrub"),
		filepath.Join(stageDir, ".meta-stale2"),
		filepath.Join(shardDir, ".promote-stale3"),
	}
	freshFiles := []string{
		filepath.Join(stageDir, ".upload-fresh1"),
		filepath.Join(shardDir, ".promote-fresh2"),
	}
	for _, p := range staleFiles {
		_ = os.WriteFile(p, []byte("tmp"), 0o600)
		_ = os.Chtimes(p, staleTime, staleTime)
	}
	for _, p := range freshFiles {
		_ = os.WriteFile(p, []byte("tmp"), 0o600)
		_ = os.Chtimes(p, now, now)
	}

	rep, err := store.ReapOrphans(ctx, 30*time.Minute,
		func(_ context.Context, _ string) (bool, error) { return false, nil }, // non-terminal!
		func(_ context.Context, _ string) (bool, error) { return true, nil },  // referenced!
	)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if rep.RemovedTempFiles != len(staleFiles) || rep.RemovedStagingDirs != 0 || rep.RemovedBlobs != 0 {
		t.Fatalf("unexpected reap report: %+v (want RemovedTempFiles=%d)", rep, len(staleFiles))
	}
	for _, p := range staleFiles {
		if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
			t.Fatalf("stale temp file not removed: %s", p)
		}
	}
	for _, p := range freshFiles {
		if _, statErr := os.Stat(p); statErr != nil {
			t.Fatalf("fresh temp file wrongly removed: %s (%v)", p, statErr)
		}
	}
}

func TestStage1ConcurrentStageAndPromote(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	const workers = 12
	store, err := NewLocalFSStore(root, WithExecutionQuota(10<<20, 100), WithMaxConcurrentUploads(workers))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	projID := "11111111-1111-4111-8111-111111111111"
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			execID := fmt.Sprintf("00000000-0000-4000-8000-%012d", idx+1)
			rel := fmt.Sprintf("screenshots/shot-%d.png", idx)
			// Half share identical bytes (dedup promotion contention), half unique.
			tag := fmt.Sprintf("unique-%d", idx)
			if idx%2 == 0 {
				tag = "shared-dedup-content"
			}
			data := testPNG(tag)
			digest := shaHex(data)

			if _, err := store.Stage(ctx, projID, execID, rel, TypeScreenshot, "image/png", digest, 4096, bytes.NewReader(data)); err != nil {
				errs <- fmt.Errorf("stage %d: %w", idx, err)
				return
			}
			stored, err := store.Promote(ctx, projID, execID, rel, digest)
			if err != nil {
				errs <- fmt.Errorf("promote %d: %w", idx, err)
				return
			}
			rc, _, err := store.OpenVerified(ctx, stored.StoragePath, digest)
			if err != nil {
				errs <- fmt.Errorf("open %d: %w", idx, err)
				return
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, data) {
				errs <- fmt.Errorf("data mismatch %d", idx)
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Stage/Promote failure: %v", err)
	}
}
