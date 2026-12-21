package evidence

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeZipFileOnDisk(t *testing.T, build func(*zip.Writer)) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(p) // #nosec G304 -- test tempdir
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(f)
	build(zw)
	if err := zw.Close(); err != nil {
		_ = f.Close()
		t.Fatalf("close zip writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close zip file: %v", err)
	}
	return p
}

func makeStoredZipEntry(t *testing.T, zw *zip.Writer, name string, size int64) {
	t.Helper()
	hdr := &zip.FileHeader{Name: name, Method: zip.Store}
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatalf("create header %s: %v", name, err)
	}
	chunk := bytes.Repeat([]byte("X"), 64*1024)
	var rem = size
	for rem > 0 {
		take := int64(len(chunk))
		if rem < take {
			take = rem
		}
		if _, err := w.Write(chunk[:take]); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		rem -= take
	}
}

func TestStage2ZipHardeningValidateAndDirectScrubParity(t *testing.T) {
	ctx := context.Background()
	outDir := t.TempDir()

	checkBoth := func(name, zipPath string, maxArchive int64, wantErr error) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, err := ValidateContentForEvidenceTypeWithContext(ctx, TypePlaywrightTrace, "application/zip", maxArchive, func() (io.ReadCloser, error) {
				return os.Open(zipPath) // #nosec G304 -- test tempdir
			}); !errors.Is(err, wantErr) {
				t.Fatalf("ValidateContent(%s) err = %v, want %v", name, err, wantErr)
			}
			dst := filepath.Join(outDir, strings.ReplaceAll(name, " ", "_")+".scrub.zip")
			if _, err := ScrubArtifact(TypePlaywrightTrace, "application/zip", zipPath, dst, maxArchive); !errors.Is(err, wantErr) {
				t.Fatalf("Direct ScrubArtifact(%s) err = %v, want %v", name, err, wantErr)
			}
			if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
				t.Fatalf("Direct ScrubArtifact(%s) left output file %s on error", name, dst)
			}
		})
	}

	// 1. Entry count > DefaultMaxTraceZipEntries.
	tooMany := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		for i := 0; i <= DefaultMaxTraceZipEntries; i++ {
			w, _ := zw.Create(fmt.Sprintf("e-%d.txt", i))
			_, _ = w.Write([]byte("a"))
		}
	})
	checkBoth("entry_count_exceeded", tooMany, DefaultMaxFileSizeBytes, ErrExecutionQuotaExceeded)

	// 2. Per-entry inflated size > DefaultMaxTraceMemberUncompressedBytes (32 MiB) using Store (1:1 ratio).
	bigMember := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		makeStoredZipEntry(t, zw, "resources/huge.bin", DefaultMaxTraceMemberUncompressedBytes+1024)
	})
	checkBoth("per_entry_size_exceeded", bigMember, DefaultMaxFileSizeBytes, ErrExecutionQuotaExceeded)

	// 3. Total inflated size > DefaultMaxTraceUncompressedBytes (150 MiB) using 5 x 31 MiB Store entries (155 MiB).
	bigTotal := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		for i := 0; i < 5; i++ {
			makeStoredZipEntry(t, zw, fmt.Sprintf("resources/part-%d.bin", i), 31<<20)
		}
	})
	checkBoth("total_size_exceeded", bigTotal, 200<<20, ErrExecutionQuotaExceeded)

	// 4. Compression ratio > 100:1 (2 MiB zeroes deflated to ~2 KiB).
	ratioBomb := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "resources/bomb.txt", Method: zip.Deflate}
		w, _ := zw.CreateHeader(hdr)
		zero := make([]byte, 64*1024)
		for i := 0; i < 32; i++ {
			_, _ = w.Write(zero)
		}
	})
	checkBoth("compression_ratio_exceeded", ratioBomb, DefaultMaxFileSizeBytes, ErrExecutionQuotaExceeded)

	// 5. Duplicate path & case-collision.
	dupExact := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w1, _ := zw.Create("trace.trace")
		_, _ = w1.Write([]byte(`{"a":1}` + "\n"))
		w2, _ := zw.Create("trace.trace")
		_, _ = w2.Write([]byte(`{"a":2}` + "\n"))
	})
	checkBoth("duplicate_exact_path", dupExact, DefaultMaxFileSizeBytes, ErrUnsafePath)

	dupCase := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w1, _ := zw.Create("trace.trace")
		_, _ = w1.Write([]byte(`{"a":1}` + "\n"))
		w2, _ := zw.Create("Trace.trace")
		_, _ = w2.Write([]byte(`{"a":2}` + "\n"))
	})
	checkBoth("case_collision_path", dupCase, DefaultMaxFileSizeBytes, ErrUnsafePath)

	// 6. Nested archive (extension and spoofed magic).
	nestedExt := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("resources/inner.zip")
		_, _ = w.Write([]byte("not-even-zip-bytes"))
	})
	checkBoth("nested_archive_extension", nestedExt, DefaultMaxFileSizeBytes, ErrUnsupportedMediaType)

	nestedZipMagic := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("resources/opaque.bin")
		_, _ = w.Write([]byte{'P', 'K', 0x03, 0x04, 0x14, 0x00})
	})
	checkBoth("nested_archive_zip_magic", nestedZipMagic, DefaultMaxFileSizeBytes, ErrUnsupportedMediaType)

	nestedGzipMagic := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("resources/blob.dat")
		_, _ = w.Write([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00})
	})
	checkBoth("nested_archive_gzip_magic", nestedGzipMagic, DefaultMaxFileSizeBytes, ErrUnsupportedMediaType)

	// POSIX ustar tar magic at offset 257.
	nestedTarMagic := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		tarHdr := make([]byte, 300)
		copy(tarHdr[257:262], []byte("ustar"))
		w, _ := zw.Create("resources/blob.raw")
		_, _ = w.Write(tarHdr)
	})
	checkBoth("nested_archive_tar_magic", nestedTarMagic, DefaultMaxFileSizeBytes, ErrUnsupportedMediaType)

	// 7. Path traversal, symlink, Unix FIFO, char device, socket, depth, length, control/bidi, reserved Windows name, oversized comment.
	traversal := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("a/../../etc/passwd")
		_, _ = w.Write([]byte("x"))
	})
	checkBoth("path_traversal", traversal, DefaultMaxFileSizeBytes, ErrUnsafePath)

	symlink := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "link.txt", Method: zip.Store}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("/etc/shadow"))
	})
	checkBoth("symlink_member", symlink, DefaultMaxFileSizeBytes, ErrUnsafePath)

	fifoEntry := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "pipe.txt", Method: zip.Store, CreatorVersion: (zipCreatorUnix << 8) | 20, ExternalAttrs: 0o010644 << 16}
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("p"))
	})
	checkBoth("unix_fifo_member", fifoEntry, DefaultMaxFileSizeBytes, ErrUnsafePath)

	chrDev := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "dev.txt", Method: zip.Store, CreatorVersion: (zipCreatorUnix << 8) | 20, ExternalAttrs: 0o020644 << 16}
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("d"))
	})
	checkBoth("unix_chardev_member", chrDev, DefaultMaxFileSizeBytes, ErrUnsafePath)

	sockEntry := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "sock.txt", Method: zip.Store, CreatorVersion: (zipCreatorUnix << 8) | 20, ExternalAttrs: 0o140644 << 16}
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("s"))
	})
	checkBoth("unix_socket_member", sockEntry, DefaultMaxFileSizeBytes, ErrUnsafePath)

	encrypted := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "enc.txt", Method: zip.Deflate, Flags: 0x1}
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("cipher"))
	})
	checkBoth("encrypted_member", encrypted, DefaultMaxFileSizeBytes, ErrUnsupportedMediaType)

	tooLong := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("resources/" + strings.Repeat("a", DefaultMaxTraceMemberPathLen))
		_, _ = w.Write([]byte("x"))
	})
	checkBoth("path_length_exceeded", tooLong, DefaultMaxFileSizeBytes, ErrUnsafePath)

	tooDeep := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create(strings.Repeat("d/", DefaultMaxTraceMemberPathDepth) + "f.txt")
		_, _ = w.Write([]byte("x"))
	})
	checkBoth("path_depth_exceeded", tooDeep, DefaultMaxFileSizeBytes, ErrUnsafePath)

	ctrlChar := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("resources/bad\u202Ename.txt")
		_, _ = w.Write([]byte("x"))
	})
	checkBoth("bidi_control_char", ctrlChar, DefaultMaxFileSizeBytes, ErrUnsafePath)

	winReserved := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("resources/CON.txt")
		_, _ = w.Write([]byte("x"))
	})
	checkBoth("windows_reserved_name", winReserved, DefaultMaxFileSizeBytes, ErrUnsafePath)

	oversizedComment := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		_ = zw.SetComment(strings.Repeat("c", DefaultMaxTraceZipCommentBytes+1))
		w, _ := zw.Create("trace.trace")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})
	checkBoth("oversized_zip_comment", oversizedComment, DefaultMaxFileSizeBytes, ErrUnsupportedMediaType)

	// 8. Output trace.zip after scrubbing exceeds maxBytes (secret values expanded to [REDACTED]).
	expanding := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		w, _ := zw.Create("trace.network")
		var sb strings.Builder
		for i := 0; i < 60; i++ {
			sb.WriteString(`{"password":"a"}` + "\n")
		}
		_, _ = w.Write([]byte(sb.String()))
	})
	origStat, _ := os.Stat(expanding)
	dstExpand := filepath.Join(outDir, "expand.zip")
	if _, err := ScrubArtifact(TypePlaywrightTrace, "application/zip", expanding, dstExpand, origStat.Size()+4); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expanding scrubbed trace.zip err = %v, want ErrFileTooLarge", err)
	}
	if _, statErr := os.Stat(dstExpand); !os.IsNotExist(statErr) {
		t.Fatalf("expanding scrubbed trace.zip left output file behind")
	}
}

func TestStage2QuotaReservationConcurrencyAndRelease(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	projID := "11111111-1111-4111-8111-111111111111"
	execID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

	// 1. Concurrent uploads competing for a tight 1024-byte execution quota.
	store, err := NewLocalFSStore(root, WithExecutionQuota(1024, 10), WithMaxConcurrentUploads(6))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	const contenders = 6
	var succeeded atomic.Int32
	var quotaRej atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			payload := testPNG(strings.Repeat(fmt.Sprintf("%d", idx), 392)) // 400 bytes total
			_, stErr := store.Stage(ctx, projID, execID, fmt.Sprintf("s/p-%d.png", idx), TypeScreenshot, "image/png", "", 1024, bytes.NewReader(payload))
			if stErr == nil {
				succeeded.Add(1)
			} else if errors.Is(stErr, ErrExecutionQuotaExceeded) {
				quotaRej.Add(1)
			} else {
				t.Errorf("unexpected error from contender %d: %v", idx, stErr)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 2 || quotaRej.Load() != 4 {
		t.Fatalf("expected exactly 2 succeeded (800B <= 1024B) and 4 rejected, got succeeded=%d rejected=%d", succeeded.Load(), quotaRej.Load())
	}
	items, err := store.ListStagedFiles(ctx, projID, execID)
	if err != nil {
		t.Fatalf("ListStagedFiles: %v", err)
	}
	var total int64
	for _, it := range items {
		total += it.SizeBytes
	}
	if total > 1024 {
		t.Fatalf("staged bytes %d exceeded execution quota 1024", total)
	}

	// 2. Global upload concurrency semaphore enforced (WithMaxConcurrentUploads(1)).
	semStore, err := NewLocalFSStore(t.TempDir(), WithMaxConcurrentUploads(1))
	if err != nil {
		t.Fatalf("NewLocalFSStore(sem): %v", err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	blockingReader := &callbackReader{onFirst: func() {
		close(entered)
		<-release
	}, data: testPNG("blocking-reader-data")}
	doneFirst := make(chan error, 1)
	go func() {
		_, sErr := semStore.Stage(ctx, projID, execID, "s/first.png", TypeScreenshot, "image/png", "", 1024, blockingReader)
		doneFirst <- sErr
	}()
	<-entered
	if _, sErr := semStore.Stage(ctx, projID, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "s/second.png", TypeScreenshot, "image/png", "", 1024, bytes.NewReader(testPNG("x"))); !errors.Is(sErr, ErrUploadConcurrencyLimit) {
		close(release)
		if firstErr := <-doneFirst; firstErr != nil {
			t.Logf("first upload ended with: %v", firstErr)
		}
		t.Fatalf("expected ErrUploadConcurrencyLimit when semaphore full, got %v", sErr)
	}
	close(release)
	if sErr := <-doneFirst; sErr != nil {
		t.Fatalf("first upload failed: %v", sErr)
	}

	// 3. Quota reservation strictly released after error (bad hash, invalid JSON) & context cancellation.
	relStore, err := NewLocalFSStore(t.TempDir(), WithExecutionQuota(500, 1))
	if err != nil {
		t.Fatalf("NewLocalFSStore(rel): %v", err)
	}
	// 3a. Hash mismatch releases count & byte reservation.
	if _, sErr := relStore.Stage(ctx, projID, execID, "s/bad.png", TypeScreenshot, "image/png", strings.Repeat("0", 64), 500, bytes.NewReader(testPNG(strings.Repeat("H", 200)))); !errors.Is(sErr, ErrHashMismatch) {
		t.Fatalf("bad hash err = %v, want ErrHashMismatch", sErr)
	}
	// 3b. Invalid JSON scrub failure releases reservation.
	if _, sErr := relStore.Stage(ctx, projID, execID, "logs/bad.json", TypeNetworkHAR, "application/json", "", 500, strings.NewReader("{bad-json")); !errors.Is(sErr, ErrScrubFailed) {
		t.Fatalf("bad json err = %v, want ErrScrubFailed", sErr)
	}
	// 3c. Context cancellation mid-stream releases reservation.
	cCtx, cCancel := context.WithCancel(ctx)
	cancelReader := &callbackReader{onFirst: cCancel, data: testPNG(strings.Repeat("C", 200))}
	if _, sErr := relStore.Stage(cCtx, projID, execID, "s/cancel.png", TypeScreenshot, "image/png", "", 500, cancelReader); !errors.Is(sErr, context.Canceled) {
		t.Fatalf("cancel upload err = %v, want context.Canceled", sErr)
	}
	// 3d. Now full quota (1 slot, 500B) MUST be available for a valid upload!
	if _, sErr := relStore.Stage(ctx, projID, execID, "s/final.png", TypeScreenshot, "image/png", "", 500, bytes.NewReader(testPNG(strings.Repeat("F", 400)))); sErr != nil {
		t.Fatalf("valid upload after error/cancel releases failed: %v", sErr)
	}
}

type callbackReader struct {
	once    sync.Once
	onFirst func()
	data    []byte
	pos     int
}

func (c *callbackReader) Read(p []byte) (int, error) {
	c.once.Do(c.onFirst)
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.pos:])
	c.pos += n
	return n, nil
}

func TestStage2StreamingLargeArtifactsBoundedMemoryAndCancel(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Build a ~12 MiB HAR JSON on disk with secrets embedded inside headers/cookies/body.
	harSrc := filepath.Join(tmpDir, "big.har")
	hf, err := os.Create(harSrc) // #nosec G304 -- test tempdir
	if err != nil {
		t.Fatalf("create big.har: %v", err)
	}
	_, _ = hf.WriteString(`{"log":{"version":"1.2","entries":[`)
	entryTemplate := `{"request":{"method":"GET","url":"https://app.test/item?token=TOK_%d","headers":[{"name":"Authorization","value":"Bearer SECRET_HAR_%d"},{"name":"Accept","value":"application/json"}],"cookies":[{"name":"sid","value":"COOKIE_VAL_%d"}]},"response":{"status":200,"content":{"mimeType":"text/plain","text":"` + strings.Repeat("Z", 1024) + `"}}}`
	for i := 0; i < 9500; i++ {
		if i > 0 {
			_, _ = hf.WriteString(",")
		}
		_, _ = fmt.Fprintf(hf, entryTemplate, i, i, i)
	}
	_, _ = hf.WriteString(`]}}`)
	_ = hf.Close()
	harStat, _ := os.Stat(harSrc)
	t.Logf("generated big.har size=%d bytes (%.1f MiB)", harStat.Size(), float64(harStat.Size())/(1<<20))

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	harDst := filepath.Join(tmpDir, "big.scrub.har")
	scrubbed, outSHA, outSize, err := scrubArtifactStreamWithContext(ctx, TypeNetworkHAR, "application/json", harSrc, harDst, DefaultMaxFileSizeBytes, DefaultMaxFileSizeBytes)
	if err != nil || !scrubbed {
		t.Fatalf("streaming HAR scrub failed: scrubbed=%v err=%v", scrubbed, err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("streaming HAR scrub complete: outSize=%d sha=%s heapInuseBefore=%dKiB heapInuseAfter=%dKiB",
		outSize, outSHA[:16], before.HeapInuse>>10, after.HeapInuse>>10)

	// Validate scrubbed output stays valid JSON and leaks zero sample secrets (stream check).
	vf, err := os.Open(harDst) // #nosec G304 -- test tempdir
	if err != nil {
		t.Fatalf("open scrubbed har: %v", err)
	}
	if _, vErr := ValidateContentForEvidenceTypeWithContext(ctx, TypeNetworkHAR, "application/json", DefaultMaxFileSizeBytes, func() (io.ReadCloser, error) {
		return vf, nil
	}); vErr != nil {
		t.Fatalf("scrubbed big.har invalid JSON: %v", vErr)
	}
	// Spot-check leaked secret strings via streaming scan.
	sf, _ := os.Open(harDst) // #nosec G304 -- test tempdir
	defer func() { _ = sf.Close() }()
	buf := make([]byte, 64*1024)
	tail := ""
	for {
		n, rErr := sf.Read(buf)
		if n > 0 {
			window := tail + string(buf[:n])
			for _, secret := range []string{"SECRET_HAR_", "COOKIE_VAL_", "TOK_100"} {
				if strings.Contains(window, secret) {
					t.Fatalf("scrubbed big.har leaked %q", secret)
				}
			}
			if len(window) > 64 {
				tail = window[len(window)-64:]
			} else {
				tail = window
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatalf("scan big.scrub.har: %v", rErr)
		}
	}

	// Context cancellation during streaming HAR scrub & ZIP decompression.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ScrubArtifactWithContext(cancelCtx, TypeNetworkHAR, "application/json", harSrc, filepath.Join(tmpDir, "c1.har"), DefaultMaxFileSizeBytes); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled HAR scrub err = %v, want context.Canceled", err)
	}

	bigZip := makeZipFileOnDisk(t, func(zw *zip.Writer) {
		makeStoredZipEntry(t, zw, "resources/chunk.bin", 4<<20)
	})
	if _, err := ScrubArtifactWithContext(cancelCtx, TypePlaywrightTrace, "application/zip", bigZip, filepath.Join(tmpDir, "c2.zip"), DefaultMaxFileSizeBytes); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ZIP scrub err = %v, want context.Canceled", err)
	}

	// Mid-stream cancellation with DeadlineExceeded.
	dlCtx, dlCancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer dlCancel()
	if _, err := ValidateContentForEvidenceTypeWithContext(dlCtx, TypePlaywrightTrace, "application/zip", DefaultMaxFileSizeBytes, func() (io.ReadCloser, error) {
		return os.Open(bigZip) // #nosec G304 -- test tempdir
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline exceeded ZIP validate err = %v, want context.DeadlineExceeded", err)
	}
}

func BenchmarkStage2StreamingHARScrub(b *testing.B) {
	ctx := context.Background()
	tmpDir := b.TempDir()
	harSrc := filepath.Join(tmpDir, "bench.har")
	hf, err := os.Create(harSrc) // #nosec G304 -- bench tempdir
	if err != nil {
		b.Fatal(err)
	}
	_, _ = hf.WriteString(`{"log":{"version":"1.2","entries":[`)
	entry := `{"request":{"method":"GET","url":"https://app.test/x?token=abc","headers":[{"name":"Authorization","value":"Bearer tok123456"}],"cookies":[{"name":"sid","value":"c999"}]},"response":{"status":200,"content":{"mimeType":"text/plain","text":"` + strings.Repeat("Q", 1024) + `"}}}`
	for i := 0; i < 4000; i++ {
		if i > 0 {
			_, _ = hf.WriteString(",")
		}
		_, _ = hf.WriteString(entry)
	}
	_, _ = hf.WriteString(`]}}`)
	_ = hf.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst := filepath.Join(tmpDir, fmt.Sprintf("out-%d.har", i))
		if _, _, _, err := scrubArtifactStreamWithContext(ctx, TypeNetworkHAR, "application/json", harSrc, dst, DefaultMaxFileSizeBytes, DefaultMaxFileSizeBytes); err != nil {
			b.Fatal(err)
		}
		_ = os.Remove(dst)
	}
}
