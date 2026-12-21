package evidence

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestValidateRelativePathAndFilenameSanitization(t *testing.T) {
	rel, fn, err := ValidateRelativePath("screenshots/tc-001/step_2.png")
	if err != nil {
		t.Fatalf("valid relative_path failed: %v", err)
	}
	if rel != "screenshots/tc-001/step_2.png" || fn != "step_2.png" {
		t.Fatalf("got rel=%q fn=%q", rel, fn)
	}

	for _, bad := range []string{
		"",
		"/etc/passwd",
		"../secret.png",
		"screenshots/../../etc/shadow",
		`screenshots\evil.png`,
		"screenshots/./step.png",
		"a//b.png",
		"file\x00.png",
		"C:evil.png",
		"screenshots/sub space.png",
	} {
		if _, _, err := ValidateRelativePath(bad); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("ValidateRelativePath(%q) err = %v, want ErrUnsafePath", bad, err)
		}
	}

	if got := SanitizeFileName("../../bad name;rm -rf.png"); strings.ContainsAny(got, `/\;`) || got == "" {
		t.Fatalf("SanitizeFileName failed: %q", got)
	}
}

func TestEvidenceContentValidationRejectsDangerousAndMismatchedPayloads(t *testing.T) {
	pngHeader := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00}
	if mime, err := ValidateContentForEvidenceType(TypeScreenshot, "image/png", func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(pngHeader)), nil
	}); err != nil || mime != "image/png" {
		t.Fatalf("valid PNG err=%v mime=%q", err, mime)
	}

	// ELF executable spoofed as PNG or execution_log MUST fail.
	elfPayload := []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}
	for _, tc := range []struct {
		evType string
		mime   string
	}{
		{TypeScreenshot, "image/png"},
		{TypeExecutionLog, "text/plain"},
		{TypePlaywrightTrace, "application/zip"},
	} {
		if _, err := ValidateContentForEvidenceType(tc.evType, tc.mime, func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(elfPayload)), nil
		}); !errors.Is(err, ErrUnsupportedMediaType) {
			t.Fatalf("ELF as %s/%s err = %v, want ErrUnsupportedMediaType", tc.evType, tc.mime, err)
		}
	}

	// SVG & JS MUST be rejected even as screenshot or DOM snapshot.
	if _, err := ValidateContentForEvidenceType(TypeScreenshot, "image/svg+xml", func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("<svg onload=alert(1)/>")), nil
	}); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("SVG screenshot err = %v, want ErrUnsupportedMediaType", err)
	}
	if _, err := ValidateContentForEvidenceType(TypeDOMSnapshot, "application/javascript", func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("alert(1)")), nil
	}); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("JS snapshot err = %v, want ErrUnsupportedMediaType", err)
	}

	// Invalid JSON rejected for zap_report/network_har.
	if _, err := ValidateContentForEvidenceType(TypeZAPReport, "application/json", func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("{not-valid-json")), nil
	}); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("invalid json err = %v, want ErrUnsupportedMediaType", err)
	}
}

func TestLocalFSStoreStagePromoteVerifySymlinkDefenseAndOrphanReap(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	projID := "11111111-1111-4111-8111-111111111111"
	exec1 := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	exec2 := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	pngData := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'I', 'H', 'D', 'R'}
	wantHash := shaHex(pngData)

	// 1. Oversize rejected.
	if _, err := store.Stage(ctx, projID, exec1, "screenshots/oversize.png", TypeScreenshot, "image/png", wantHash, 4, bytes.NewReader(pngData)); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("oversize stage err = %v, want ErrFileTooLarge", err)
	}

	// 2. Hash mismatch rejected.
	if _, err := store.Stage(ctx, projID, exec1, "screenshots/badhash.png", TypeScreenshot, "image/png", strings.Repeat("0", 64), 1024, bytes.NewReader(pngData)); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("hash mismatch err = %v, want ErrHashMismatch", err)
	}

	// 3. Valid Stage + Promote for exec1 & deduplicated Promote for exec2 (identical content).
	staged1, err := store.Stage(ctx, projID, exec1, "screenshots/step1.png", TypeScreenshot, "image/png", wantHash, 1024, bytes.NewReader(pngData))
	if err != nil {
		t.Fatalf("Stage exec1: %v", err)
	}
	if staged1.SHA256Digest != wantHash || staged1.FileName != "step1.png" {
		t.Fatalf("unexpected staged metadata: %+v", staged1)
	}

	promoted1, err := store.Promote(ctx, projID, exec1, "screenshots/step1.png", wantHash)
	if err != nil {
		t.Fatalf("Promote exec1: %v", err)
	}
	if _, err := store.Stage(ctx, projID, exec2, "screenshots/step1.png", TypeScreenshot, "image/png", wantHash, 1024, bytes.NewReader(pngData)); err != nil {
		t.Fatalf("Stage exec2: %v", err)
	}
	promoted2, err := store.Promote(ctx, projID, exec2, "screenshots/step1.png", wantHash)
	if err != nil {
		t.Fatalf("Promote exec2 idempotent content-addressed: %v", err)
	}
	if promoted1.StoragePath != promoted2.StoragePath {
		t.Fatalf("expected content-addressed deduplication: %q != %q", promoted1.StoragePath, promoted2.StoragePath)
	}

	// 4. OpenVerified returns intact bytes, then detects tampering on disk (ErrHashMismatch).
	rc, size, err := store.OpenVerified(ctx, promoted1.StoragePath, wantHash)
	if err != nil {
		t.Fatalf("OpenVerified: %v", err)
	}
	gotBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if size != int64(len(pngData)) || !bytes.Equal(gotBytes, pngData) {
		t.Fatalf("downloaded bytes mismatch")
	}

	fullBlobPath := filepath.Join(root, filepath.FromSlash(promoted1.StoragePath))
	if err := os.WriteFile(fullBlobPath, []byte("corrupted"), 0o600); err != nil {
		t.Fatalf("corrupt blob: %v", err)
	}
	if _, _, err := store.OpenVerified(ctx, promoted1.StoragePath, wantHash); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("tampered blob err = %v, want ErrHashMismatch", err)
	}

	// 5. Symlink defense via O_NOFOLLOW.
	_ = os.Remove(fullBlobPath)
	secretTarget := filepath.Join(t.TempDir(), "etc_passwd_sim")
	_ = os.WriteFile(secretTarget, pngData, 0o600)
	if err := os.Symlink(secretTarget, fullBlobPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, _, err := store.OpenVerified(ctx, promoted1.StoragePath, wantHash); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink open err = %v, want ErrUnsafePath", err)
	}

	// 6. Orphan reaper preserves referenced blobs and cleans unreferenced old blobs.
	_ = os.Remove(fullBlobPath)
	_ = os.WriteFile(fullBlobPath, pngData, 0o600)
	orphanHash := shaHex([]byte("orphan-blob"))
	orphanShard := filepath.Join(root, "blobs", projID, orphanHash[:2])
	_ = os.MkdirAll(orphanShard, 0o700)
	orphanRel := filepath.ToSlash(filepath.Join("blobs", projID, orphanHash[:2], orphanHash))
	_ = os.WriteFile(filepath.Join(orphanShard, orphanHash), []byte("orphan-blob"), 0o600)

	// Make timestamps older than grace window.
	oldTime := time.Now().UTC().Add(-2 * time.Hour)
	_ = os.Chtimes(fullBlobPath, oldTime, oldTime)
	_ = os.Chtimes(filepath.Join(orphanShard, orphanHash), oldTime, oldTime)
	_ = os.Chtimes(filepath.Join(root, "staging", projID, exec1), oldTime, oldTime)

	rep, err := store.ReapOrphans(ctx, 30*time.Minute,
		func(_ context.Context, execID string) (bool, error) {
			return execID == exec1, nil // exec1 terminal, exec2 active
		},
		func(_ context.Context, storagePath string) (bool, error) {
			return storagePath == promoted1.StoragePath, nil // promoted1 referenced, orphanRel unreferenced
		},
	)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if rep.RemovedStagingDirs != 1 || rep.RemovedBlobs != 1 {
		t.Fatalf("unexpected orphan report: %+v", rep)
	}
	if _, err := os.Stat(fullBlobPath); err != nil {
		t.Fatalf("referenced blob should be preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(orphanRel))); !os.IsNotExist(err) {
		t.Fatalf("unreferenced orphan blob should be deleted")
	}
}

func makeTestZipBytes(t *testing.T, build func(*zip.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	build(zw)
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestE5T04ATraceZipValidationSizeSyncAndExecutionQuota(t *testing.T) {
	ctx := context.Background()

	// 1. Valid trace ZIP passes.
	validZip := makeTestZipBytes(t, func(zw *zip.Writer) {
		w, _ := zw.Create("trace.trace")
		_, _ = w.Write([]byte(`{"type":"context-options"}` + "\n"))
	})
	if mime, err := ValidateContentForEvidenceTypeWithLimit(TypePlaywrightTrace, "application/zip", DefaultMaxFileSizeBytes, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(validZip)), nil
	}); err != nil || mime != "application/zip" {
		t.Fatalf("valid trace zip err=%v mime=%q", err, mime)
	}

	// 2. Corrupt ZIP rejected.
	corruptZip := []byte{'P', 'K', 0x03, 0x04, 0xff, 0x00, 0x01}
	if _, err := ValidateContentForEvidenceType(TypePlaywrightTrace, "application/zip", func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(corruptZip)), nil
	}); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("corrupt zip err = %v, want ErrUnsupportedMediaType", err)
	}

	// 3. ZIP traversal member (../evil) rejected.
	traversalZip := makeTestZipBytes(t, func(zw *zip.Writer) {
		w, _ := zw.Create("../etc/passwd")
		_, _ = w.Write([]byte("root:x:0:0"))
	})
	if _, err := ValidateContentForEvidenceType(TypePlaywrightTrace, "application/zip", func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(traversalZip)), nil
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("traversal zip err = %v, want ErrUnsafePath", err)
	}

	// 4. ZIP symlink member rejected.
	symlinkZip := makeTestZipBytes(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "link.trace", Method: zip.Deflate}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("/etc/shadow"))
	})
	if _, err := ValidateContentForEvidenceType(TypePlaywrightTrace, "application/zip", func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(symlinkZip)), nil
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink zip err = %v, want ErrUnsafePath", err)
	}

	// 5. Encrypted ZIP entry rejected.
	encryptedZip := makeTestZipBytes(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "enc.trace", Method: zip.Deflate, Flags: 0x1}
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("cipher"))
	})
	if _, err := ValidateContentForEvidenceType(TypePlaywrightTrace, "application/zip", func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(encryptedZip)), nil
	}); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("encrypted zip err = %v, want ErrUnsupportedMediaType", err)
	}

	// 6. Entry count ceiling (> DefaultMaxTraceZipEntries) rejected.
	tooManyZip := makeTestZipBytes(t, func(zw *zip.Writer) {
		for i := 0; i <= DefaultMaxTraceZipEntries; i++ {
			w, _ := zw.Create(fmt.Sprintf("f-%d.txt", i))
			_, _ = w.Write([]byte("x"))
		}
	})
	if _, err := ValidateContentForEvidenceType(TypePlaywrightTrace, "application/zip", func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(tooManyZip)), nil
	}); !errors.Is(err, ErrExecutionQuotaExceeded) {
		t.Fatalf("too many zip entries err = %v, want ErrExecutionQuotaExceeded", err)
	}

	// 7. JSON/UTF-8 validation limit synchronized with configured maxBytes (>32 MiB accepted when maxBytes=50 MiB).
	bigJSON := make([]byte, (33<<20)+2)
	bigJSON[0] = '"'
	for i := 1; i < len(bigJSON)-1; i++ {
		bigJSON[i] = 'a'
	}
	bigJSON[len(bigJSON)-1] = '"'
	if _, err := ValidateContentForEvidenceTypeWithLimit(TypeNetworkHAR, "application/json", DefaultMaxFileSizeBytes, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bigJSON)), nil
	}); err != nil {
		t.Fatalf("33 MiB valid JSON rejected under 50 MiB ceiling: %v", err)
	}
	if _, err := ValidateContentForEvidenceTypeWithLimit(TypeNetworkHAR, "application/json", 1<<20, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bigJSON[:(1<<20)+10])), nil
	}); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("exceeding custom 1 MiB JSON ceiling err = %v, want ErrFileTooLarge", err)
	}

	// 8. Per-execution aggregate byte quota and artifact count quota enforced on Stage.
	root := t.TempDir()
	qStore, err := NewLocalFSStore(root, WithExecutionQuota(1024, 2))
	if err != nil {
		t.Fatalf("NewLocalFSStore(quota): %v", err)
	}
	projID := "11111111-1111-4111-8111-111111111111"
	execID := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	payload600 := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte("A"), 592)...)
	if _, err := qStore.Stage(ctx, projID, execID, "s/1.png", TypeScreenshot, "image/png", "", 1024, bytes.NewReader(payload600)); err != nil {
		t.Fatalf("stage 1 (600B): %v", err)
	}
	// Exceeding 1024 aggregate bytes rejected cleanly.
	if _, err := qStore.Stage(ctx, projID, execID, "s/2.png", TypeScreenshot, "image/png", "", 1024, bytes.NewReader(payload600)); !errors.Is(err, ErrExecutionQuotaExceeded) {
		t.Fatalf("aggregate byte quota err = %v, want ErrExecutionQuotaExceeded", err)
	}
	// Idempotent overwrite of s/1.png succeeds (does not double-count), then adding 2nd & rejecting 3rd tests count cap (2).
	payload200 := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte("B"), 192)...)
	if _, err := qStore.Stage(ctx, projID, execID, "s/1.png", TypeScreenshot, "image/png", "", 1024, bytes.NewReader(payload200)); err != nil {
		t.Fatalf("overwrite stage 1: %v", err)
	}
	if _, err := qStore.Stage(ctx, projID, execID, "s/2.png", TypeScreenshot, "image/png", "", 1024, bytes.NewReader(payload200)); err != nil {
		t.Fatalf("stage 2: %v", err)
	}
	if _, err := qStore.Stage(ctx, projID, execID, "s/3.png", TypeScreenshot, "image/png", "", 1024, bytes.NewReader(payload200)); !errors.Is(err, ErrExecutionQuotaExceeded) {
		t.Fatalf("artifact count quota err = %v, want ErrExecutionQuotaExceeded", err)
	}
}
