package evidence

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

var (
	// Strict confinement pattern for permanent content-addressed evidence blobs.
	permanentBlobPathRegex = regexp.MustCompile(`^blobs/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{2}/[0-9a-f]{64}$`)
	stagedMetaFileRegex    = regexp.MustCompile(`^[0-9a-f]{64}\.json$`)
	stagedBlobFileRegex    = regexp.MustCompile(`^[0-9a-f]{64}\.blob$`)
	staleTempFileRegex     = regexp.MustCompile(`^\.(upload|meta|promote)-[A-Za-z0-9._-]+$`)
	shardDirRegex          = regexp.MustCompile(`^[0-9a-f]{2}$`)
)

// BlobStore abstracts server-controlled evidence binary storage away from local filesystem specifics.
// LocalFSStore provides a single-node POSIX os.Root + O_NOFOLLOW + O_NONBLOCK local adapter; production
// multi-node deployments should swap in an object store (S3/MinIO) implementation behind this interface.
type BlobStore interface {
	Stage(ctx context.Context, projectID, executionID, relPath, evidenceType, declaredMIME, expectedSHA256 string, maxBytes int64, r io.Reader) (StagedBlob, error)
	HasStaged(ctx context.Context, projectID, executionID, relPath string) (StagedBlob, bool, error)
	Promote(ctx context.Context, projectID, executionID, relPath, expectedSHA256 string) (StoredBlob, error)
	OpenVerified(ctx context.Context, storagePath, expectedSHA256 string) (io.ReadCloser, int64, error)
	DeleteStagedExecution(ctx context.Context, projectID, executionID string) error
	ReapOrphans(ctx context.Context, olderThan time.Duration, isExecutionTerminal func(ctx context.Context, executionID string) (bool, error), isBlobReferenced func(ctx context.Context, storagePath string) (bool, error)) (OrphanReapReport, error)
}

// LocalFSStoreOption customizes LocalFSStore quotas or clock behavior.
type LocalFSStoreOption func(*LocalFSStore)

// WithExecutionQuota configures per-execution aggregate evidence byte and artifact count caps.
func WithExecutionQuota(maxTotalBytes int64, maxArtifacts int) LocalFSStoreOption {
	return func(s *LocalFSStore) {
		if maxTotalBytes > 0 {
			s.maxExecutionBytes = maxTotalBytes
		}
		if maxArtifacts > 0 {
			s.maxArtifactsPerExecution = maxArtifacts
		}
	}
}

// WithMaxConcurrentUploads configures the global concurrent Stage upload semaphore capacity.
func WithMaxConcurrentUploads(maxConcurrent int) LocalFSStoreOption {
	return func(s *LocalFSStore) {
		if maxConcurrent > 0 {
			s.maxConcurrentUploads = maxConcurrent
		}
	}
}

type execReservation struct {
	count      int
	bytes      int64
	activeRels map[string]struct{}
}

type stageReservation struct {
	store          *LocalFSStore
	execUUID       string
	relPath        string
	reservedBytes  int64
	maxTotalBytes  int64
	baseOtherBytes int64 // existing bytes on disk excluding relPath if overwriting
	released       bool
}

func (r *stageReservation) reserve(delta int64) error {
	if delta <= 0 {
		return nil
	}
	r.store.stageMu.Lock()
	defer r.store.stageMu.Unlock()
	res := r.store.reservations[r.execUUID]
	if res == nil {
		return ErrExecutionQuotaExceeded
	}
	// Check execution aggregate bytes across all other reservations + existing committed files.
	if r.store.maxExecutionBytes > 0 {
		otherReserved := res.bytes - r.reservedBytes
		if r.baseOtherBytes+otherReserved+r.reservedBytes+delta > r.store.maxExecutionBytes {
			return fmt.Errorf("%w: execution exceeds maximum %d total bytes", ErrExecutionQuotaExceeded, r.store.maxExecutionBytes)
		}
	}
	res.bytes += delta
	r.reservedBytes += delta
	return nil
}

func (r *stageReservation) maxAllowedForOutput(perFileMax int64) int64 {
	r.store.stageMu.Lock()
	defer r.store.stageMu.Unlock()
	capBytes := perFileMax
	if r.store.maxExecutionBytes > 0 {
		if res := r.store.reservations[r.execUUID]; res != nil {
			otherReserved := res.bytes - r.reservedBytes
			rem := r.store.maxExecutionBytes - (r.baseOtherBytes + otherReserved)
			if rem < capBytes {
				capBytes = rem
			}
		}
	}
	if capBytes < 0 {
		return 0
	}
	return capBytes
}

func (r *stageReservation) adjustTo(finalBytes int64) error {
	r.store.stageMu.Lock()
	defer r.store.stageMu.Unlock()
	res := r.store.reservations[r.execUUID]
	if res == nil {
		return ErrExecutionQuotaExceeded
	}
	delta := finalBytes - r.reservedBytes
	if r.store.maxExecutionBytes > 0 && delta > 0 {
		if r.baseOtherBytes+res.bytes+delta > r.store.maxExecutionBytes {
			return fmt.Errorf("%w: execution exceeds maximum %d total bytes", ErrExecutionQuotaExceeded, r.store.maxExecutionBytes)
		}
	}
	res.bytes += delta
	r.reservedBytes = finalBytes
	return nil
}

func (r *stageReservation) release() {
	r.store.stageMu.Lock()
	defer r.store.stageMu.Unlock()
	if r.released {
		return
	}
	r.released = true
	res := r.store.reservations[r.execUUID]
	if res == nil {
		return
	}
	res.count--
	res.bytes -= r.reservedBytes
	delete(res.activeRels, r.relPath)
	if res.count <= 0 && res.bytes <= 0 && len(res.activeRels) == 0 {
		delete(r.store.reservations, r.execUUID)
	}
}

type reservingWriter struct {
	w   io.Writer
	res *stageReservation
}

func (rw *reservingWriter) Write(p []byte) (int, error) {
	if err := rw.res.reserve(int64(len(p))); err != nil {
		return 0, err
	}
	return rw.w.Write(p)
}

// LocalFSStore stores evidence staging artifacts and content-addressed permanent blobs
// under a server-controlled POSIX directory with os.Root confinement, O_NOFOLLOW | O_NONBLOCK,
// single-link (Nlink == 1) validation, global upload concurrency limit, pre-write quota reservation,
// and parent-directory fsync durability.
// NOTE: This is a single-host local filesystem storage adapter, not distributed production storage.
type LocalFSStore struct {
	rootDir                  string
	nowFn                    func() time.Time
	syncDirFn                func(*os.File) error
	maxExecutionBytes        int64
	maxArtifactsPerExecution int
	maxConcurrentUploads     int
	uploadSem                chan struct{}
	reservations             map[string]*execReservation
	stageMu                  sync.Mutex
	blobMu                   sync.Mutex
}

// NewLocalFSStore initializes staging/ and blobs/ directories under rootDir with 0700 permissions
// and rejects symlinked root paths.
func NewLocalFSStore(rootDir string, opts ...LocalFSStoreOption) (*LocalFSStore, error) {
	cleaned := filepath.Clean(strings.TrimSpace(rootDir))
	if cleaned == "" || cleaned == "." || !filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("%w: evidence storage rootDir must be an absolute path", ErrValidation)
	}
	if err := ensureDirNoSymlink(cleaned, true); err != nil {
		return nil, err
	}
	store := &LocalFSStore{
		rootDir:                  cleaned,
		nowFn:                    func() time.Time { return time.Now().UTC() },
		syncDirFn:                func(f *os.File) error { return f.Sync() },
		maxExecutionBytes:        DefaultMaxExecutionEvidenceBytes,
		maxArtifactsPerExecution: DefaultMaxArtifactsPerExecution,
		maxConcurrentUploads:     DefaultMaxConcurrentUploads,
		reservations:             make(map[string]*execReservation),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(store)
		}
	}
	if store.maxConcurrentUploads <= 0 {
		store.maxConcurrentUploads = DefaultMaxConcurrentUploads
	}
	store.uploadSem = make(chan struct{}, store.maxConcurrentUploads)

	root, err := store.openStorageRoot()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	stagingRoot, err := store.openSubdirRootNoSymlink(root, "staging", true)
	if err != nil {
		return nil, err
	}
	_ = stagingRoot.Close()

	blobsRoot, err := store.openSubdirRootNoSymlink(root, "blobs", true)
	if err != nil {
		return nil, err
	}
	_ = blobsRoot.Close()

	return store, nil
}

// Stage streams r into a private temporary file up to maxBytes, computes SHA-256, checks expectedSHA256
// (if supplied), validates MIME + magic bytes/UTF-8/JSON structure for evidenceType, runs deterministic
// scrubbing, enforces per-execution quota, and atomically commits .blob + .json with parent dir fsync.
func (s *LocalFSStore) Stage(
	ctx context.Context,
	projectID, executionID, relPath, evidenceType, declaredMIME, expectedSHA256 string,
	maxBytes int64,
	r io.Reader,
) (StagedBlob, error) {
	if err := ctx.Err(); err != nil {
		return StagedBlob{}, err
	}
	if r == nil {
		return StagedBlob{}, fmt.Errorf("%w: empty reader", ErrValidation)
	}
	projUUID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return StagedBlob{}, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	execUUID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return StagedBlob{}, fmt.Errorf("%w: invalid execution_id", ErrValidation)
	}
	normRel, baseName, err := ValidateRelativePath(relPath)
	if err != nil {
		return StagedBlob{}, err
	}
	if !IsValidEvidenceType(evidenceType) {
		return StagedBlob{}, fmt.Errorf("%w: invalid evidence_type %q", ErrValidation, evidenceType)
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileSizeBytes
	}
	normExpected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if normExpected != "" && !IsValidSHA256Hex(normExpected) {
		return StagedBlob{}, fmt.Errorf("%w: invalid expected sha256 digest format", ErrValidation)
	}

	// Acquire global concurrent upload slot before touching disk or allocating buffers.
	select {
	case s.uploadSem <- struct{}{}:
		defer func() { <-s.uploadSem }()
	default:
		return StagedBlob{}, ErrUploadConcurrencyLimit
	}

	root, err := s.openStorageRoot()
	if err != nil {
		return StagedBlob{}, err
	}
	defer func() { _ = root.Close() }()

	stageRoot, stageDirPath, err := s.ensureExecutionStageRoot(root, projUUID, execUUID)
	if err != nil {
		return StagedBlob{}, err
	}
	defer func() { _ = stageRoot.Close() }()

	// Pre-write quota slot reservation prevents concurrent uploads from exceeding aggregate caps on disk.
	resHandle, err := s.acquireStageReservation(stageRoot, projUUID, execUUID, normRel)
	if err != nil {
		return StagedBlob{}, err
	}
	defer resHandle.release()

	tmpFile, tmpName, err := createTempInRoot(stageRoot, ".upload-")
	if err != nil {
		return StagedBlob{}, fmt.Errorf("create staging temp file: %w", err)
	}
	cleanupTmp := true
	scrubName := tmpName + ".scrub"
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = stageRoot.Remove(tmpName)
			_ = stageRoot.Remove(scrubName)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		return StagedBlob{}, fmt.Errorf("chmod staging temp file: %w", err)
	}

	hasher := sha256.New()
	resWriter := &reservingWriter{w: io.MultiWriter(tmpFile, hasher), res: resHandle}
	limited := ctxReader{ctx: ctx, r: io.LimitReader(r, maxBytes+1)}
	written, err := io.CopyBuffer(resWriter, limited, make([]byte, streamChunkSize))
	if err != nil {
		if errors.Is(err, ErrExecutionQuotaExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return StagedBlob{}, err
		}
		return StagedBlob{}, fmt.Errorf("write staging artifact: %w", err)
	}
	if written > maxBytes {
		return StagedBlob{}, fmt.Errorf("%w: artifact size exceeded %d byte limit", ErrFileTooLarge, maxBytes)
	}
	if err := tmpFile.Sync(); err != nil {
		return StagedBlob{}, fmt.Errorf("fsync staging artifact: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return StagedBlob{}, fmt.Errorf("close staging artifact: %w", err)
	}

	computedSHA := hex.EncodeToString(hasher.Sum(nil))
	if normExpected != "" && computedSHA != normExpected {
		return StagedBlob{}, fmt.Errorf("%w: expected %s got %s", ErrHashMismatch, normExpected, computedSHA)
	}

	// Fast header-only check (64 bytes): executable magic & screenshot/video/ZIP signatures.
	hdrFile, _, err := openRegularInRoot(stageRoot, tmpName)
	if err != nil {
		return StagedBlob{}, err
	}
	normMIME, _, hdrErr := readAndValidateHeader(ctx, evidenceType, declaredMIME, hdrFile)
	_ = hdrFile.Close()
	if hdrErr != nil {
		return StagedBlob{}, hdrErr
	}

	// Single-pass streaming validation, scrubbing, output-bound enforcement, and final SHA-256/size
	// computation (eliminates triple-reading/decompressing non-binary artifacts).
	activeName := tmpName
	tmpFullPath := filepath.Join(stageDirPath, tmpName)
	scrubFullPath := filepath.Join(stageDirPath, scrubName)
	outputCap := resHandle.maxAllowedForOutput(maxBytes)
	scrubbed, sanitizedSHA, sanitizedSize, err := scrubArtifactStreamWithContext(ctx, evidenceType, normMIME, tmpFullPath, scrubFullPath, maxBytes, outputCap)
	if err != nil {
		if errors.Is(err, ErrFileTooLarge) && outputCap < maxBytes {
			return StagedBlob{}, fmt.Errorf("%w: sanitized output exceeds remaining execution quota", ErrExecutionQuotaExceeded)
		}
		return StagedBlob{}, err
	}
	if scrubbed {
		if err := resHandle.adjustTo(sanitizedSize); err != nil {
			return StagedBlob{}, err
		}
		computedSHA = sanitizedSHA
		written = sanitizedSize
		activeName = scrubName
		_ = stageRoot.Remove(tmpName)
	}

	key := stagedKey(normRel)
	blobName := key + ".blob"
	metaName := key + ".json"

	// Final serialized quota verification & atomic commit against concurrent uploads/reaper.
	s.stageMu.Lock()
	defer s.stageMu.Unlock()

	if err := s.enforceExecutionStagingQuotaInRoot(stageRoot, projUUID, execUUID, normRel, written); err != nil {
		return StagedBlob{}, err
	}
	if err := rejectSymlinkOrNonRegularIfExists(stageRoot, blobName); err != nil {
		return StagedBlob{}, err
	}
	if err := stageRoot.Rename(activeName, blobName); err != nil {
		return StagedBlob{}, fmt.Errorf("commit staged blob: %w", err)
	}
	if err := s.syncRootDir(stageRoot); err != nil {
		return StagedBlob{}, fmt.Errorf("fsync staging dir after blob rename: %w", err)
	}
	cleanupTmp = false

	meta := StagedBlob{
		ProjectID:    projUUID,
		ExecutionID:  execUUID,
		RelativePath: normRel,
		FileName:     baseName,
		EvidenceType: evidenceType,
		MimeType:     normMIME,
		SizeBytes:    written,
		SHA256Digest: computedSHA,
		StagedAt:     s.nowFn(),
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		_ = stageRoot.Remove(blobName)
		_ = s.syncRootDir(stageRoot)
		return StagedBlob{}, err
	}
	if err := s.writeFileAtomicInRoot(stageRoot, metaName, metaBytes); err != nil {
		_ = stageRoot.Remove(blobName)
		_ = s.syncRootDir(stageRoot)
		return StagedBlob{}, err
	}

	return meta, nil
}

// HasStaged inspects whether relPath has been validly staged for (projectID, executionID),
// verifying os.Root confinement, strict metadata schema/consistency, and staged blob presence/size.
func (s *LocalFSStore) HasStaged(ctx context.Context, projectID, executionID, relPath string) (StagedBlob, bool, error) {
	if err := ctx.Err(); err != nil {
		return StagedBlob{}, false, err
	}
	projUUID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return StagedBlob{}, false, fmt.Errorf("%w: invalid project_id", ErrValidation)
	}
	execUUID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return StagedBlob{}, false, fmt.Errorf("%w: invalid execution_id", ErrValidation)
	}
	normRel, baseName, err := ValidateRelativePath(relPath)
	if err != nil {
		return StagedBlob{}, false, err
	}

	root, err := s.openStorageRoot()
	if err != nil {
		return StagedBlob{}, false, err
	}
	defer func() { _ = root.Close() }()

	stageRoot, err := s.openExecutionStageRootExisting(root, projUUID, execUUID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StagedBlob{}, false, nil
		}
		return StagedBlob{}, false, err
	}
	defer func() { _ = stageRoot.Close() }()

	key := stagedKey(normRel)
	metaFile, _, err := openRegularInRoot(stageRoot, key+".json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StagedBlob{}, false, nil
		}
		return StagedBlob{}, false, err
	}
	meta, decErr := strictDecodeAndValidateStagedMeta(metaFile, projUUID, execUUID, normRel, baseName)
	_ = metaFile.Close()
	if decErr != nil {
		return StagedBlob{}, false, decErr
	}

	// Verify backing staged blob exists, is regular (Nlink == 1), and matches declared size_bytes.
	blobFile, blobInfo, err := openRegularInRoot(stageRoot, key+".blob")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StagedBlob{}, false, fmt.Errorf("%w: staged metadata present but backing blob missing for %s", ErrStagedArtifactMissing, normRel)
		}
		return StagedBlob{}, false, err
	}
	_ = blobFile.Close()
	if blobInfo.Size() != meta.SizeBytes {
		return StagedBlob{}, false, fmt.Errorf("%w: staged blob size %d != metadata size %d", ErrHashMismatch, blobInfo.Size(), meta.SizeBytes)
	}

	return meta, true, nil
}

// Promote copies and hash-verifies a staged artifact into idempotent content-addressed permanent storage:
// blobs/<projectID>/<sha256[:2]>/<sha256>. Runs BEFORE PostgreSQL commit; never silently overwrites a
// corrupted permanent blob, refreshes mtime on valid dedup reuse, and fsyncs parent directory on rename.
func (s *LocalFSStore) Promote(ctx context.Context, projectID, executionID, relPath, expectedSHA256 string) (StoredBlob, error) {
	meta, found, err := s.HasStaged(ctx, projectID, executionID, relPath)
	if err != nil {
		return StoredBlob{}, err
	}
	if !found {
		return StoredBlob{}, fmt.Errorf("%w: %s", ErrStagedArtifactMissing, relPath)
	}
	normExpected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if normExpected != "" && meta.SHA256Digest != normExpected {
		return StoredBlob{}, fmt.Errorf("%w: staged metadata digest mismatch", ErrHashMismatch)
	}

	relStoragePath, pathErr := ExpectedBlobStoragePath(meta.ProjectID, meta.SHA256Digest)
	if pathErr != nil {
		return StoredBlob{}, pathErr
	}

	root, err := s.openStorageRoot()
	if err != nil {
		return StoredBlob{}, err
	}
	defer func() { _ = root.Close() }()

	stageRoot, err := s.openExecutionStageRootExisting(root, meta.ProjectID, meta.ExecutionID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StoredBlob{}, fmt.Errorf("%w: %s", ErrStagedArtifactMissing, meta.RelativePath)
		}
		return StoredBlob{}, err
	}
	defer func() { _ = stageRoot.Close() }()

	src, _, err := openRegularInRoot(stageRoot, stagedKey(meta.RelativePath)+".blob")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StoredBlob{}, fmt.Errorf("%w: %s", ErrStagedArtifactMissing, meta.RelativePath)
		}
		return StoredBlob{}, err
	}
	defer func() { _ = src.Close() }()

	blobsRoot, err := s.openSubdirRootNoSymlink(root, "blobs", true)
	if err != nil {
		return StoredBlob{}, err
	}
	defer func() { _ = blobsRoot.Close() }()

	projBlobRoot, err := s.openSubdirRootNoSymlink(blobsRoot, meta.ProjectID, true)
	if err != nil {
		return StoredBlob{}, err
	}
	defer func() { _ = projBlobRoot.Close() }()

	shardRoot, err := s.openSubdirRootNoSymlink(projBlobRoot, meta.SHA256Digest[:2], true)
	if err != nil {
		return StoredBlob{}, err
	}
	defer func() { _ = shardRoot.Close() }()

	// Stream and re-verify source digest into a temp file outside blobMu lock.
	tmpDest, tmpName, err := createTempInRoot(shardRoot, ".promote-")
	if err != nil {
		return StoredBlob{}, fmt.Errorf("create permanent blob temp file: %w", err)
	}
	cleanTmp := true
	defer func() {
		if cleanTmp {
			_ = tmpDest.Close()
			_ = shardRoot.Remove(tmpName)
		}
	}()
	if err := tmpDest.Chmod(0o600); err != nil {
		return StoredBlob{}, err
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmpDest, h), src)
	if err != nil {
		return StoredBlob{}, fmt.Errorf("copy staged blob: %w", err)
	}
	if n != meta.SizeBytes {
		return StoredBlob{}, fmt.Errorf("%w: staged blob size changed during promotion", ErrHashMismatch)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if actualSHA != meta.SHA256Digest {
		return StoredBlob{}, fmt.Errorf("%w: staged blob failed SHA-256 verification on promotion", ErrHashMismatch)
	}
	if err := tmpDest.Sync(); err != nil {
		return StoredBlob{}, err
	}
	if err := tmpDest.Close(); err != nil {
		return StoredBlob{}, err
	}

	// Coordinate permanent blob existence check, corrupt-blob refusal, mtime refresh, and atomic rename
	// against concurrent Promote and ReapOrphans calls.
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	if _, lstatErr := shardRoot.Lstat(meta.SHA256Digest); lstatErr == nil {
		existing, _, openErr := openRegularInRoot(shardRoot, meta.SHA256Digest)
		if openErr != nil {
			// Symlink, FIFO, device, or hardlink at permanent blob slot: fail closed, never overwrite.
			return StoredBlob{}, openErr
		}
		exHash, exSize, verErr := hashFileAndSize(existing)
		if verErr != nil || exHash != meta.SHA256Digest || exSize != n {
			_ = existing.Close()
			// Existing permanent blob is corrupted/tampered: FAIL CLOSED and never silently overwrite!
			return StoredBlob{}, fmt.Errorf("%w: existing permanent blob %s failed integrity verification", ErrHashMismatch, relStoragePath)
		}
		// Refresh mtime directly on the verified open FD (immune to symlink swap) so ReapOrphans
		// cannot unlink an older unreferenced blob while IngestWorkerResult commits the DB row.
		now := s.nowFn()
		tv := syscall.NsecToTimeval(now.UnixNano())
		if err := syscall.Futimes(int(existing.Fd()), []syscall.Timeval{tv, tv}); err != nil {
			_ = existing.Close()
			return StoredBlob{}, fmt.Errorf("refresh promoted blob mtime: %w", err)
		}
		_ = existing.Close()
		_ = shardRoot.Remove(tmpName)
		cleanTmp = false
		if err := s.syncRootDir(shardRoot); err != nil {
			return StoredBlob{}, fmt.Errorf("fsync shard dir after dedup reuse: %w", err)
		}
		return StoredBlob{
			StoragePath:  relStoragePath,
			SizeBytes:    n,
			SHA256Digest: meta.SHA256Digest,
		}, nil
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return StoredBlob{}, fmt.Errorf("lstat permanent blob slot: %w", lstatErr)
	}

	if err := shardRoot.Rename(tmpName, meta.SHA256Digest); err != nil {
		return StoredBlob{}, fmt.Errorf("finalize permanent blob: %w", err)
	}
	cleanTmp = false
	if err := s.syncRootDir(shardRoot); err != nil {
		return StoredBlob{}, fmt.Errorf("fsync shard dir after permanent blob rename: %w", err)
	}

	return StoredBlob{
		StoragePath:  relStoragePath,
		SizeBytes:    n,
		SHA256Digest: meta.SHA256Digest,
	}, nil
}

// OpenVerified validates canonical storagePath <-> expectedSHA256 consistency, traverses using
// os.Root, opens the regular single-link file with O_NOFOLLOW | O_NONBLOCK, verifies full SHA-256,
// rewinds to offset 0, and returns it.
func (s *LocalFSStore) OpenVerified(ctx context.Context, storagePath, expectedSHA256 string) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	cleanRel := strings.TrimSpace(strings.ReplaceAll(storagePath, "\\", "/"))
	if !permanentBlobPathRegex.MatchString(cleanRel) {
		return nil, 0, fmt.Errorf("%w: invalid storage_path", ErrUnsafePath)
	}
	normExpected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if !IsValidSHA256Hex(normExpected) {
		return nil, 0, fmt.Errorf("%w: invalid expected sha256_digest", ErrHashMismatch)
	}

	parts := strings.Split(cleanRel, "/")
	if len(parts) != 4 {
		return nil, 0, fmt.Errorf("%w: invalid storage_path format", ErrUnsafePath)
	}
	projUUID := parts[1]
	expectedRel, expErr := ExpectedBlobStoragePath(projUUID, normExpected)
	if expErr != nil || cleanRel != expectedRel {
		return nil, 0, fmt.Errorf("%w: storage_path does not match expected sha256_digest", ErrHashMismatch)
	}

	root, err := s.openStorageRoot()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = root.Close() }()

	blobsRoot, err := s.openSubdirRootNoSymlink(root, "blobs", false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	defer func() { _ = blobsRoot.Close() }()

	projRoot, err := s.openSubdirRootNoSymlink(blobsRoot, projUUID, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	defer func() { _ = projRoot.Close() }()

	shardRoot, err := s.openSubdirRootNoSymlink(projRoot, normExpected[:2], false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	defer func() { _ = shardRoot.Close() }()

	f, _, err := openRegularInRoot(shardRoot, normExpected)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}

	actualSHA, sizeBytes, err := hashFileAndSize(f)
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if actualSHA != normExpected {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%w: stored blob digest %s != %s", ErrHashMismatch, actualSHA, normExpected)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("rewind verified evidence blob: %w", err)
	}
	return f, sizeBytes, nil
}

// DeleteStagedExecution performs confined best-effort cleanup of staging files after DB persistence succeeds.
func (s *LocalFSStore) DeleteStagedExecution(ctx context.Context, projectID, executionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	projUUID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return ErrValidation
	}
	execUUID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return ErrValidation
	}

	root, err := s.openStorageRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	stagingRoot, err := s.openSubdirRootNoSymlink(root, "staging", false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = stagingRoot.Close() }()

	projRoot, err := s.openSubdirRootNoSymlink(stagingRoot, projUUID, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = projRoot.Close() }()

	s.stageMu.Lock()
	defer s.stageMu.Unlock()

	info, err := projRoot.Lstat(execUUID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: staging directory component is symlink or non-directory", ErrUnsafePath)
	}
	if err := projRoot.RemoveAll(execUUID); err != nil {
		return err
	}
	return s.syncRootDir(projRoot)
}

// ReapOrphans sweeps:
//  1. Stale temp dotfiles (.upload-*, .upload-*.scrub, .meta-*, .promote-*) older than olderThan in both
//     staging/ (including non-terminal executions) and blobs/.
//  2. Expired staging directories belonging to terminal executions.
//  3. Unreferenced permanent blobs older than olderThan, re-checked under blobMu lock against Promote reuse.
func (s *LocalFSStore) ReapOrphans(
	ctx context.Context,
	olderThan time.Duration,
	isExecutionTerminal func(ctx context.Context, executionID string) (bool, error),
	isBlobReferenced func(ctx context.Context, storagePath string) (bool, error),
) (OrphanReapReport, error) {
	if isExecutionTerminal == nil || isBlobReferenced == nil {
		return OrphanReapReport{}, fmt.Errorf("%w: orphan callbacks must not be nil", ErrValidation)
	}
	if olderThan <= 0 {
		olderThan = 10 * time.Minute
	}
	cutoff := s.nowFn().Add(-olderThan)
	var report OrphanReapReport

	root, err := s.openStorageRoot()
	if err != nil {
		return report, err
	}
	defer func() { _ = root.Close() }()

	// 1. Sweep staging/ projects & executions.
	if stagingRoot, sErr := s.openSubdirRootNoSymlink(root, "staging", false); sErr == nil {
		func() {
			defer func() { _ = stagingRoot.Close() }()
			projNames, _ := readDirNamesInRoot(stagingRoot)
			for _, pName := range projNames {
				if ctx.Err() != nil {
					return
				}
				projUUID, ok := project.NormalizeUUID(pName)
				if !ok || projUUID != pName {
					continue
				}
				projRoot, pErr := s.openSubdirRootNoSymlink(stagingRoot, projUUID, false)
				if pErr != nil {
					continue
				}
				execNames, _ := readDirNamesInRoot(projRoot)
				for _, eName := range execNames {
					if ctx.Err() != nil {
						break
					}
					execUUID, ok := project.NormalizeUUID(eName)
					if !ok || execUUID != eName {
						continue
					}
					info, iErr := projRoot.Lstat(execUUID)
					if iErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
						continue
					}

					// Clean stale temp dotfiles even when execution is non-terminal.
					if execRoot, eErr := s.openSubdirRootNoSymlink(projRoot, execUUID, false); eErr == nil {
						removedTemps := s.reapStaleTempFilesInRoot(ctx, execRoot, cutoff, &s.stageMu)
						report.RemovedTempFiles += removedTemps
						_ = execRoot.Close()
					}

					// Re-stat modtime before terminal callback and again under stageMu lock before removal.
					info, iErr = projRoot.Lstat(execUUID)
					if iErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.ModTime().UTC().After(cutoff) {
						continue
					}
					terminal, tErr := isExecutionTerminal(ctx, execUUID)
					if tErr != nil || !terminal {
						continue
					}
					s.stageMu.Lock()
					_, hasActiveRes := s.reservations[execUUID]
					lockedInfo, lErr := projRoot.Lstat(execUUID)
					if !hasActiveRes && lErr == nil && lockedInfo.Mode()&os.ModeSymlink == 0 && lockedInfo.IsDir() && !lockedInfo.ModTime().UTC().After(cutoff) {
						if remErr := projRoot.RemoveAll(execUUID); remErr == nil {
							_ = s.syncRootDir(projRoot)
							report.RemovedStagingDirs++
						}
					}
					s.stageMu.Unlock()
				}
				_ = projRoot.Close()
			}
		}()
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
	}

	// 2. Sweep blobs/ stale .promote-* temp files and unreferenced expired permanent blobs.
	if blobsRoot, bErr := s.openSubdirRootNoSymlink(root, "blobs", false); bErr == nil {
		func() {
			defer func() { _ = blobsRoot.Close() }()
			projNames, _ := readDirNamesInRoot(blobsRoot)
			for _, pName := range projNames {
				if ctx.Err() != nil {
					return
				}
				projUUID, ok := project.NormalizeUUID(pName)
				if !ok || projUUID != pName {
					continue
				}
				projRoot, pErr := s.openSubdirRootNoSymlink(blobsRoot, projUUID, false)
				if pErr != nil {
					continue
				}
				shards, _ := readDirNamesInRoot(projRoot)
				for _, shardName := range shards {
					if ctx.Err() != nil {
						break
					}
					if !shardDirRegex.MatchString(shardName) {
						continue
					}
					shardRoot, shErr := s.openSubdirRootNoSymlink(projRoot, shardName, false)
					if shErr != nil {
						continue
					}

					// First clean stale .promote-* dotfiles older than cutoff under blobMu.
					removedTemps := s.reapStaleTempFilesInRoot(ctx, shardRoot, cutoff, &s.blobMu)
					report.RemovedTempFiles += removedTemps

					fileNames, _ := readDirNamesInRoot(shardRoot)
					for _, fName := range fileNames {
						if ctx.Err() != nil {
							break
						}
						if !IsValidSHA256Hex(fName) || fName[:2] != shardName {
							continue
						}
						info, iErr := shardRoot.Lstat(fName)
						if iErr != nil || !info.Mode().IsRegular() || !isSingleHardlink(info) || info.ModTime().UTC().After(cutoff) {
							continue
						}
						relPath := "blobs/" + projUUID + "/" + shardName + "/" + fName
						if !permanentBlobPathRegex.MatchString(relPath) {
							continue
						}
						referenced, rErr := isBlobReferenced(ctx, relPath)
						if rErr != nil || referenced {
							continue
						}

						// Re-stat under blobMu lock: if Promote reused and refreshed mtime in the race window,
						// ModTime is now strictly after cutoff and deletion is aborted cleanly!
						s.blobMu.Lock()
						lockedInfo, lErr := shardRoot.Lstat(fName)
						if lErr == nil && lockedInfo.Mode().IsRegular() && isSingleHardlink(lockedInfo) && !lockedInfo.ModTime().UTC().After(cutoff) {
							if remErr := shardRoot.Remove(fName); remErr == nil {
								_ = s.syncRootDir(shardRoot)
								report.RemovedBlobs++
							}
						}
						s.blobMu.Unlock()
					}
					_ = shardRoot.Close()
				}
				_ = projRoot.Close()
			}
		}()
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
	}

	return report, nil
}

func (s *LocalFSStore) reapStaleTempFilesInRoot(ctx context.Context, dirRoot *os.Root, cutoff time.Time, mu *sync.Mutex) int {
	names, err := readDirNamesInRoot(dirRoot)
	if err != nil {
		return 0
	}
	removed := 0
	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		if !staleTempFileRegex.MatchString(name) {
			continue
		}
		mu.Lock()
		info, lErr := dirRoot.Lstat(name)
		if lErr == nil && info.Mode().IsRegular() && isSingleHardlink(info) && !info.ModTime().UTC().After(cutoff) {
			if remErr := dirRoot.Remove(name); remErr == nil {
				removed++
			}
		}
		mu.Unlock()
	}
	if removed > 0 {
		_ = s.syncRootDir(dirRoot)
	}
	return removed
}

// ListStagedFiles returns validated staged metadata descriptors currently present for (projectID, executionID).
// Fails closed if the staging directory is a symlink or contains corrupt/unsafe metadata files.
func (s *LocalFSStore) ListStagedFiles(ctx context.Context, projectID, executionID string) ([]StagedBlob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	projUUID, ok := project.NormalizeUUID(projectID)
	if !ok {
		return nil, ErrValidation
	}
	execUUID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return nil, ErrValidation
	}

	root, err := s.openStorageRoot()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	stageRoot, err := s.openExecutionStageRootExisting(root, projUUID, execUUID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = stageRoot.Close() }()

	names, err := readDirNamesInRoot(stageRoot)
	if err != nil {
		return nil, err
	}
	out := make([]StagedBlob, 0, len(names)/2)
	for _, name := range names {
		if !stagedMetaFileRegex.MatchString(name) {
			continue
		}
		f, _, err := openRegularInRoot(stageRoot, name)
		if err != nil {
			return nil, err
		}
		meta, decErr := strictDecodeAndValidateStagedMeta(f, projUUID, execUUID, "", "")
		_ = f.Close()
		if decErr != nil {
			return nil, decErr
		}
		if stagedKey(meta.RelativePath)+".json" != name {
			return nil, fmt.Errorf("%w: staged metadata key mismatch for %s", ErrUnsafePath, name)
		}
		out = append(out, meta)
	}
	return out, nil
}

func (s *LocalFSStore) acquireStageReservation(stageRoot *os.Root, projUUID, execUUID, incomingRel string) (*stageReservation, error) {
	s.stageMu.Lock()
	defer s.stageMu.Unlock()

	existingCount, existingBytes, err := s.measureExecutionStagingInRoot(stageRoot, projUUID, execUUID, incomingRel)
	if err != nil {
		return nil, err
	}
	res := s.reservations[execUUID]
	if res == nil {
		res = &execReservation{activeRels: make(map[string]struct{})}
		s.reservations[execUUID] = res
	}
	if _, dup := res.activeRels[incomingRel]; dup {
		return nil, fmt.Errorf("%w: concurrent upload already active for %s", ErrUploadConcurrencyLimit, incomingRel)
	}
	if s.maxArtifactsPerExecution > 0 && existingCount+res.count+1 > s.maxArtifactsPerExecution {
		return nil, fmt.Errorf("%w: execution exceeds maximum %d artifacts", ErrExecutionQuotaExceeded, s.maxArtifactsPerExecution)
	}
	if s.maxExecutionBytes > 0 && existingBytes+res.bytes >= s.maxExecutionBytes {
		return nil, fmt.Errorf("%w: execution exceeds maximum %d total bytes", ErrExecutionQuotaExceeded, s.maxExecutionBytes)
	}
	res.count++
	res.activeRels[incomingRel] = struct{}{}
	return &stageReservation{
		store:          s,
		execUUID:       execUUID,
		relPath:        incomingRel,
		maxTotalBytes:  s.maxExecutionBytes,
		baseOtherBytes: existingBytes,
	}, nil
}

func (s *LocalFSStore) measureExecutionStagingInRoot(stageRoot *os.Root, projUUID, execUUID, incomingRel string) (count int, totalBytes int64, err error) {
	names, err := readDirNamesInRoot(stageRoot)
	if err != nil {
		return 0, 0, err
	}
	seenBlobKeys := make(map[string]struct{}, len(names)/2)

	for _, name := range names {
		if !stagedMetaFileRegex.MatchString(name) {
			continue
		}
		f, _, err := openRegularInRoot(stageRoot, name)
		if err != nil {
			return 0, 0, err
		}
		meta, decErr := strictDecodeAndValidateStagedMeta(f, projUUID, execUUID, "", "")
		_ = f.Close()
		if decErr != nil {
			return 0, 0, decErr
		}
		key := stagedKey(meta.RelativePath)
		if key+".json" != name {
			return 0, 0, fmt.Errorf("%w: staged metadata key mismatch for %s", ErrUnsafePath, name)
		}
		seenBlobKeys[key] = struct{}{}
		if meta.RelativePath == incomingRel {
			continue
		}
		totalBytes += meta.SizeBytes
		count++
	}

	for _, name := range names {
		if !stagedBlobFileRegex.MatchString(name) {
			continue
		}
		f, info, err := openRegularInRoot(stageRoot, name)
		if err != nil {
			return 0, 0, err
		}
		_ = f.Close()
		key := strings.TrimSuffix(name, ".blob")
		if _, accounted := seenBlobKeys[key]; !accounted {
			totalBytes += info.Size()
			count++
		}
	}
	return count, totalBytes, nil
}

func (s *LocalFSStore) enforceExecutionStagingQuotaInRoot(stageRoot *os.Root, projUUID, execUUID, incomingRel string, incomingBytes int64) error {
	count, totalBytes, err := s.measureExecutionStagingInRoot(stageRoot, projUUID, execUUID, incomingRel)
	if err != nil {
		return err
	}
	if s.maxArtifactsPerExecution > 0 && count+1 > s.maxArtifactsPerExecution {
		return fmt.Errorf("%w: execution exceeds maximum %d artifacts", ErrExecutionQuotaExceeded, s.maxArtifactsPerExecution)
	}
	if s.maxExecutionBytes > 0 && totalBytes+incomingBytes > s.maxExecutionBytes {
		return fmt.Errorf("%w: execution exceeds maximum %d total bytes", ErrExecutionQuotaExceeded, s.maxExecutionBytes)
	}
	return nil
}

func (s *LocalFSStore) openStorageRoot() (*os.Root, error) {
	lstatInfo, err := os.Lstat(s.rootDir)
	if err != nil {
		return nil, err
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.IsDir() {
		return nil, fmt.Errorf("%w: evidence storage rootDir is symlink or non-directory", ErrUnsafePath)
	}
	root, err := os.OpenRoot(s.rootDir)
	if err != nil {
		return nil, fmt.Errorf("open evidence storage root: %w", err)
	}
	dotInfo, err := root.Stat(".")
	if err != nil || !dotInfo.IsDir() || !sameFileInode(lstatInfo, dotInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("%w: evidence storage rootDir changed during open", ErrUnsafePath)
	}
	return root, nil
}

func (s *LocalFSStore) openSubdirRootNoSymlink(parent *os.Root, seg string, create bool) (*os.Root, error) {
	if !isSafeSingleSegment(seg) {
		return nil, fmt.Errorf("%w: invalid directory segment %q", ErrUnsafePath, seg)
	}
	created := false
	if create {
		if err := parent.Mkdir(seg, 0o700); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return nil, fmt.Errorf("mkdir %s: %w", seg, err)
			}
		} else {
			created = true
		}
	}
	lstatInfo, err := parent.Lstat(seg)
	if err != nil {
		return nil, err
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.IsDir() {
		return nil, fmt.Errorf("%w: directory component %q is symlink or non-directory", ErrUnsafePath, seg)
	}
	sub, err := parent.OpenRoot(seg)
	if err != nil {
		if isRootEscapeOrSymlinkErr(err) {
			return nil, fmt.Errorf("%w: symlink or escape rejected at %q", ErrUnsafePath, seg)
		}
		return nil, err
	}
	dotInfo, err := sub.Stat(".")
	if err != nil || !dotInfo.IsDir() || !sameFileInode(lstatInfo, dotInfo) {
		_ = sub.Close()
		return nil, fmt.Errorf("%w: directory swap detected at %q", ErrUnsafePath, seg)
	}
	if created {
		if err := s.syncRootDir(parent); err != nil {
			_ = sub.Close()
			return nil, fmt.Errorf("fsync parent after mkdir %q: %w", seg, err)
		}
	}
	return sub, nil
}

func (s *LocalFSStore) ensureExecutionStageRoot(root *os.Root, projUUID, execUUID string) (*os.Root, string, error) {
	stagingRoot, err := s.openSubdirRootNoSymlink(root, "staging", true)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = stagingRoot.Close() }()

	projRoot, err := s.openSubdirRootNoSymlink(stagingRoot, projUUID, true)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = projRoot.Close() }()

	execRoot, err := s.openSubdirRootNoSymlink(projRoot, execUUID, true)
	if err != nil {
		return nil, "", err
	}
	return execRoot, filepath.Join(s.rootDir, "staging", projUUID, execUUID), nil
}

func (s *LocalFSStore) openExecutionStageRootExisting(root *os.Root, projUUID, execUUID string) (*os.Root, error) {
	stagingRoot, err := s.openSubdirRootNoSymlink(root, "staging", false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stagingRoot.Close() }()

	projRoot, err := s.openSubdirRootNoSymlink(stagingRoot, projUUID, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = projRoot.Close() }()

	return s.openSubdirRootNoSymlink(projRoot, execUUID, false)
}

func (s *LocalFSStore) syncRootDir(root *os.Root) error {
	f, err := root.OpenFile(".", os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	syncErr := s.syncDirFn(f)
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (s *LocalFSStore) writeFileAtomicInRoot(root *os.Root, destName string, data []byte) error {
	if !isSafeSingleSegment(destName) {
		return fmt.Errorf("%w: invalid target filename %q", ErrUnsafePath, destName)
	}
	tmp, tmpName, err := createTempInRoot(root, ".meta-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = root.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := rejectSymlinkOrNonRegularIfExists(root, destName); err != nil {
		return err
	}
	if err := root.Rename(tmpName, destName); err != nil {
		return err
	}
	cleanup = false
	return s.syncRootDir(root)
}

func strictDecodeAndValidateStagedMeta(
	r io.Reader,
	expectedProjUUID string,
	expectedExecUUID string,
	expectedRel string,
	expectedBase string,
) (StagedBlob, error) {
	var meta StagedBlob
	dec := json.NewDecoder(io.LimitReader(r, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&meta); err != nil {
		return StagedBlob{}, fmt.Errorf("%w: corrupt staged metadata", ErrValidation)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return StagedBlob{}, fmt.Errorf("%w: trailing content in staged metadata", ErrValidation)
	}

	if meta.ProjectID != expectedProjUUID || meta.ExecutionID != expectedExecUUID {
		return StagedBlob{}, fmt.Errorf("%w: staged metadata scope mismatch", ErrUnsafePath)
	}
	normRel, baseName, err := ValidateRelativePath(meta.RelativePath)
	if err != nil || normRel != meta.RelativePath {
		return StagedBlob{}, fmt.Errorf("%w: invalid staged metadata relative_path", ErrUnsafePath)
	}
	if expectedRel != "" && normRel != expectedRel {
		return StagedBlob{}, fmt.Errorf("%w: staged metadata relative_path mismatch", ErrUnsafePath)
	}
	if meta.FileName == "" || meta.FileName != baseName || (expectedBase != "" && meta.FileName != expectedBase) {
		return StagedBlob{}, fmt.Errorf("%w: invalid staged metadata file_name", ErrValidation)
	}
	if !IsValidEvidenceType(meta.EvidenceType) {
		return StagedBlob{}, fmt.Errorf("%w: invalid staged metadata evidence_type", ErrValidation)
	}
	normMIME, mErr := NormalizeMIMEType(meta.MimeType)
	if mErr != nil || meta.MimeType != normMIME || !IsAllowedMIMEForType(meta.EvidenceType, normMIME) {
		return StagedBlob{}, fmt.Errorf("%w: invalid staged metadata mime_type", ErrUnsupportedMediaType)
	}
	if meta.SizeBytes < 0 {
		return StagedBlob{}, fmt.Errorf("%w: negative staged metadata size_bytes", ErrValidation)
	}
	if !IsValidSHA256Hex(meta.SHA256Digest) {
		return StagedBlob{}, fmt.Errorf("%w: invalid staged metadata sha256_digest", ErrValidation)
	}
	if meta.StagedAt.IsZero() {
		return StagedBlob{}, fmt.Errorf("%w: missing staged metadata timestamp", ErrValidation)
	}
	return meta, nil
}

func openRegularInRoot(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	if !isSafeSingleSegment(name) {
		return nil, nil, fmt.Errorf("%w: invalid file segment %q", ErrUnsafePath, name)
	}
	lstatInfo, lErr := root.Lstat(name)
	if lErr != nil {
		if isRootEscapeOrSymlinkErr(lErr) {
			return nil, nil, fmt.Errorf("%w: symlink or escape rejected at %s", ErrUnsafePath, name)
		}
		return nil, nil, lErr
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: symlink rejected at %s", ErrUnsafePath, name)
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: non-regular file rejected", ErrUnsafePath)
	}
	if !isSingleHardlink(lstatInfo) {
		return nil, nil, fmt.Errorf("%w: hardlink rejected", ErrUnsafePath)
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if isRootEscapeOrSymlinkErr(err) {
			return nil, nil, fmt.Errorf("%w: symlink rejected at %s", ErrUnsafePath, name)
		}
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: non-regular file rejected", ErrUnsafePath)
	}
	if !isSingleHardlink(info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: hardlink rejected", ErrUnsafePath)
	}
	if !sameFileInode(lstatInfo, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: file swapped during open at %s", ErrUnsafePath, name)
	}
	return f, info, nil
}

func isRootEscapeOrSymlinkErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ELOOP) {
		return true
	}
	return strings.Contains(err.Error(), "path escapes from parent")
}

func createTempInRoot(root *os.Root, prefix string) (*os.File, string, error) {
	var randBuf [16]byte
	for i := 0; i < 8; i++ {
		if _, err := rand.Read(randBuf[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(randBuf[:])
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return nil, "", err
		}
		return f, name, nil
	}
	return nil, "", errors.New("failed to allocate unique temp file in root")
}

func rejectSymlinkOrNonRegularIfExists(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: destination %q is symlink or non-regular file", ErrUnsafePath, name)
	}
	if !isSingleHardlink(info) {
		return fmt.Errorf("%w: destination %q has multiple hardlinks", ErrUnsafePath, name)
	}
	return nil
}

func readDirNamesInRoot(root *os.Root) ([]string, error) {
	f, err := root.OpenFile(".", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	entries, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func isSafeSingleSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	if strings.ContainsAny(seg, `/\`) || strings.ContainsRune(seg, 0) {
		return false
	}
	return true
}

func isSingleHardlink(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return false
	}
	return st.Nlink == 1
}

func sameFileInode(a, b os.FileInfo) bool {
	sa, okA := a.Sys().(*syscall.Stat_t)
	sb, okB := b.Sys().(*syscall.Stat_t)
	if !okA || !okB || sa == nil || sb == nil {
		return os.SameFile(a, b)
	}
	return sa.Dev == sb.Dev && sa.Ino == sb.Ino
}

func stagedKey(relPath string) string {
	sum := sha256.Sum256([]byte(relPath))
	return hex.EncodeToString(sum[:])
}

func hashFileAndSize(f *os.File) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func openRegularNoFollow(path string) (*os.File, error) {
	// #nosec G304 -- Caller validates path confinement and non-symlink hierarchy before opening with O_NOFOLLOW | O_NONBLOCK.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: symlink rejected at %s", ErrUnsafePath, filepath.Base(path))
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: non-regular file rejected", ErrUnsafePath)
	}
	if !isSingleHardlink(info) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: hardlink rejected", ErrUnsafePath)
	}
	return f, nil
}

func ensureDirNoSymlink(dir string, create bool) error {
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	return verifyParentDirNoSymlink(dir)
}

func verifyParentDirNoSymlink(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: directory component is symlink or non-directory", ErrUnsafePath)
	}
	return nil
}
