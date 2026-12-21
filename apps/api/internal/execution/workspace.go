package execution

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
)

const (
	// MaxHeartbeatFileBytes bounds /work/out/heartbeat.json reads against memory exhaustion.
	MaxHeartbeatFileBytes int64 = 16 << 10 // 16 KiB
)

var (
	// ErrWorkspaceSecurity indicates a symlink, traversal, or non-regular file violation in /work/out.
	ErrWorkspaceSecurity = errors.New("execution: unsafe symlink or path violation in worker output workspace")
)

// WorkerHeartbeat represents the JSON heartbeat emitted into /work/out/heartbeat.json by workers.
type WorkerHeartbeat struct {
	Timestamp     string `json:"timestamp,omitempty"`
	ExecutionID   string `json:"execution_id,omitempty"`
	WorkerID      string `json:"worker_id,omitempty"`
	AttemptNumber int    `json:"attempt_number,omitempty"`
	Phase         string `json:"phase,omitempty"`
	Message       string `json:"message,omitempty"`
}

// CollectedArtifact represents a validated regular output artifact inside /work/out.
type CollectedArtifact struct {
	RelativePath string
	FileName     string
	EvidenceType string
	MimeType     string
	Data         []byte
}

// OpenWorkspaceFileNoSymlink opens and reads relPath strictly inside rootDir using os.Root + syscall.O_NOFOLLOW,
// verifying via descriptor Stat() that the opened target is a regular file within maxBytes.
// Rejects symlinks, parent traversal, absolute paths, directories, FIFOs, and device files race-free.
func OpenWorkspaceFileNoSymlink(rootDir, relPath string, maxBytes int64) ([]byte, os.FileInfo, error) {
	rc, stat, err := OpenWorkspaceReadCloserNoSymlink(rootDir, relPath, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rc.Close() }()

	data, err := io.ReadAll(rc)
	if err != nil {
		if errors.Is(err, ErrValidation) || errors.Is(err, ErrWorkspaceSecurity) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("read workspace file %q: %w", relPath, err)
	}
	return data, stat, nil
}

// OpenWorkspaceReadCloserNoSymlink opens relPath strictly inside rootDir using os.Root + syscall.O_NOFOLLOW
// and returns a bounded streaming io.ReadCloser without buffering the full file in memory.
func OpenWorkspaceReadCloserNoSymlink(rootDir, relPath string, maxBytes int64) (io.ReadCloser, os.FileInfo, error) {
	f, stat, cleanRel, err := openWorkspaceFileHandleNoSymlink(rootDir, relPath, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	return &boundedWorkspaceFile{
		f:        f,
		rel:      cleanRel,
		maxBytes: maxBytes,
	}, stat, nil
}

func openWorkspaceFileHandleNoSymlink(rootDir, relPath string, maxBytes int64) (*os.File, os.FileInfo, string, error) {
	cleanRel, err := sanitizeWorkspaceRelPath(relPath)
	if err != nil {
		return nil, nil, "", err
	}

	root, err := os.OpenRoot(filepath.Clean(rootDir))
	if err != nil {
		return nil, nil, "", fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = root.Close() }()

	parts := strings.Split(cleanRel, "/")
	curRoot := root
	var openedRoots []*os.Root
	defer func() {
		for i := len(openedRoots) - 1; i >= 0; i-- {
			_ = openedRoots[i].Close()
		}
	}()

	for _, dirPart := range parts[:len(parts)-1] {
		info, lErr := curRoot.Lstat(dirPart)
		if lErr != nil {
			return nil, nil, "", lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, "", fmt.Errorf("%w: directory %q is a symlink", ErrWorkspaceSecurity, dirPart)
		}
		if !info.IsDir() {
			return nil, nil, "", fmt.Errorf("%w: %q is not a directory", ErrWorkspaceSecurity, dirPart)
		}
		nextRoot, oErr := curRoot.OpenRoot(dirPart)
		if oErr != nil {
			return nil, nil, "", fmt.Errorf("%w: open directory %q: %v", ErrWorkspaceSecurity, dirPart, oErr)
		}
		openedRoots = append(openedRoots, nextRoot)
		curRoot = nextRoot
	}

	leaf := parts[len(parts)-1]
	lInfo, lErr := curRoot.Lstat(leaf)
	if lErr != nil {
		return nil, nil, "", lErr
	}
	if lInfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, "", fmt.Errorf("%w: file %q is a symlink", ErrWorkspaceSecurity, cleanRel)
	}
	if !lInfo.Mode().IsRegular() {
		return nil, nil, "", fmt.Errorf("%w: %q is not a regular file", ErrWorkspaceSecurity, cleanRel)
	}

	// Include O_NONBLOCK so a TOCTOU swap to a FIFO/named pipe never blocks in kernel open(2).
	f, err := curRoot.OpenFile(leaf, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, "", fmt.Errorf("%w: symlink refused at %q", ErrWorkspaceSecurity, cleanRel)
		}
		return nil, nil, "", fmt.Errorf("%w: open %q: %v", ErrWorkspaceSecurity, cleanRel, err)
	}

	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, "", fmt.Errorf("stat opened workspace file %q: %w", cleanRel, err)
	}
	if !stat.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, "", fmt.Errorf("%w: %q is not a regular file", ErrWorkspaceSecurity, cleanRel)
	}
	if sysSt, ok := stat.Sys().(*syscall.Stat_t); ok && sysSt.Nlink > 1 {
		_ = f.Close()
		return nil, nil, "", fmt.Errorf("%w: %q is a hardlink (nlink=%d)", ErrWorkspaceSecurity, cleanRel, sysSt.Nlink)
	}
	if maxBytes > 0 && stat.Size() > maxBytes {
		_ = f.Close()
		return nil, nil, "", fmt.Errorf("%w: %q size (%d) exceeds limit (%d)", ErrValidation, cleanRel, stat.Size(), maxBytes)
	}
	return f, stat, cleanRel, nil
}

type boundedWorkspaceFile struct {
	f         *os.File
	rel       string
	maxBytes  int64
	readBytes int64
}

func (b *boundedWorkspaceFile) Read(p []byte) (int, error) {
	if b.maxBytes <= 0 {
		return b.f.Read(p)
	}
	if b.readBytes >= b.maxBytes {
		var probe [1]byte
		n, err := b.f.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: %q exceeds limit (%d)", ErrValidation, b.rel, b.maxBytes)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	rem := b.maxBytes - b.readBytes
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := b.f.Read(p)
	b.readBytes += int64(n)
	return n, err
}

func (b *boundedWorkspaceFile) Close() error {
	return b.f.Close()
}

// ReadWorkerHeartbeat safely reads and parses /work/out/heartbeat.json without following symlinks.
// Returns (hb, true, nil) if present and valid; (zero, false, nil) if not yet written.
func ReadWorkerHeartbeat(outDir string) (WorkerHeartbeat, time.Time, bool, error) {
	raw, stat, err := OpenWorkspaceFileNoSymlink(outDir, "heartbeat.json", MaxHeartbeatFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return WorkerHeartbeat{}, time.Time{}, false, nil
		}
		return WorkerHeartbeat{}, time.Time{}, false, err
	}
	var hb WorkerHeartbeat
	if len(strings.TrimSpace(string(raw))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		if jErr := dec.Decode(&hb); jErr != nil {
			// Fall back to file mtime if worker wrote partial/non-JSON heartbeat marker.
			return WorkerHeartbeat{}, stat.ModTime().UTC(), true, nil
		}
	}
	at := stat.ModTime().UTC()
	if strings.TrimSpace(hb.Timestamp) != "" {
		if parsed, pErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(hb.Timestamp)); pErr == nil {
			at = parsed.UTC()
		}
	}
	return hb, at, true, nil
}

// ReadWorkerResultBytes safely reads /work/out/result.json confined strictly to outDir without symlinks.
func ReadWorkerResultBytes(outDir string, maxResultBytes int64) ([]byte, bool, error) {
	if maxResultBytes <= 0 {
		maxResultBytes = DefaultMaxResultPayloadBytes
	}
	raw, _, err := OpenWorkspaceFileNoSymlink(outDir, "result.json", maxResultBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return raw, true, nil
}

// ValidateWorkspaceTreeNoSymlink walks outDir using os.Root + O_NOFOLLOW without reading file contents,
// rejecting any symlinks, non-regular files, illegal names, or excessive artifact counts.
func ValidateWorkspaceTreeNoSymlink(outDir string, maxArtifacts int) error {
	if maxArtifacts <= 0 {
		maxArtifacts = DefaultMaxArtifactsPerResult
	}
	root, err := os.OpenRoot(filepath.Clean(outDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open output workspace root: %w", err)
	}
	defer func() { _ = root.Close() }()

	var relPaths []string
	var counts workspaceWalkCounters
	if err := collectRootFiles(root, "", &relPaths, &counts, maxArtifacts); err != nil {
		return err
	}
	artifactCount := 0
	for _, rel := range relPaths {
		if rel == "heartbeat.json" || rel == "result.json" || strings.HasPrefix(rel, "live/") || strings.HasPrefix(rel, "ipc/") {
			continue
		}
		artifactCount++
		if artifactCount > maxArtifacts {
			return fmt.Errorf("%w: artifact count exceeds limit %d", ErrValidation, maxArtifacts)
		}
	}
	return nil
}

// CollectWorkerArtifacts securely enumerates regular output files under outDir (excluding
// heartbeat.json and result.json) using os.Root + O_NOFOLLOW, rejecting any symlink or traversal.
func CollectWorkerArtifacts(outDir string, maxArtifactBytes int64, maxArtifacts int) ([]CollectedArtifact, error) {
	if maxArtifactBytes <= 0 {
		maxArtifactBytes = DefaultMaxArtifactBytes
	}
	if maxArtifacts <= 0 {
		maxArtifacts = DefaultMaxArtifactsPerResult
	}
	root, err := os.OpenRoot(filepath.Clean(outDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open output workspace root: %w", err)
	}
	defer func() { _ = root.Close() }()

	var relPaths []string
	var counts workspaceWalkCounters
	if err := collectRootFiles(root, "", &relPaths, &counts, maxArtifacts); err != nil {
		return nil, err
	}
	sort.Strings(relPaths)

	artifacts := make([]CollectedArtifact, 0, len(relPaths))
	for _, rel := range relPaths {
		if rel == "heartbeat.json" || rel == "result.json" || strings.HasPrefix(rel, "live/") || strings.HasPrefix(rel, "ipc/") {
			continue
		}
		if len(artifacts) >= maxArtifacts {
			return nil, fmt.Errorf("%w: artifact count exceeds limit %d", ErrValidation, maxArtifacts)
		}
		data, _, openErr := OpenWorkspaceFileNoSymlink(outDir, rel, maxArtifactBytes)
		if openErr != nil {
			return nil, openErr
		}
		base := path.Base(rel)
		evType, mimeType := classifyArtifactMeta(rel)
		artifacts = append(artifacts, CollectedArtifact{
			RelativePath: rel,
			FileName:     base,
			EvidenceType: evType,
			MimeType:     mimeType,
			Data:         data,
		})
	}
	return artifacts, nil
}

type workspaceWalkCounters struct {
	artifactFiles int
	ipcFiles      int
	ipcBytes      int64
}

func collectRootFiles(curRoot *os.Root, prefix string, out *[]string, counts *workspaceWalkCounters, maxFiles int) error {
	dirFile, err := curRoot.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%w: open directory %q: %v", ErrWorkspaceSecurity, prefix, err)
	}
	entries, readErr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return fmt.Errorf("read workspace dir %q: %w", prefix, readErr)
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if name == "." || name == ".." || strings.ContainsAny(name, "\\\x00") {
			return fmt.Errorf("%w: illegal directory entry %q", ErrWorkspaceSecurity, name)
		}
		rel := name
		if prefix != "" {
			rel = prefix + "/" + name
		}
		info, lErr := curRoot.Lstat(name)
		if lErr != nil {
			return lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q rejected inside worker workspace", ErrWorkspaceSecurity, rel)
		}
		if info.IsDir() {
			subRoot, subErr := curRoot.OpenRoot(name)
			if subErr != nil {
				return fmt.Errorf("%w: open subdirectory %q: %v", ErrWorkspaceSecurity, rel, subErr)
			}
			err := collectRootFiles(subRoot, rel, out, counts, maxFiles)
			_ = subRoot.Close()
			if err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: non-regular file %q rejected inside worker workspace", ErrWorkspaceSecurity, rel)
		}
		if sysSt, ok := info.Sys().(*syscall.Stat_t); ok && sysSt.Nlink != 1 {
			return fmt.Errorf("%w: hardlink %q (nlink=%d) rejected inside worker workspace", ErrWorkspaceSecurity, rel, sysSt.Nlink)
		}
		if strings.HasPrefix(rel, "ipc/") {
			if info.Mode().Perm()&0o002 != 0 {
				return fmt.Errorf("%w: world-writable IPC file %q prohibited", ErrWorkspaceSecurity, rel)
			}
			counts.ipcFiles++
			if counts.ipcFiles > MaxIPCFilesHardCap {
				return fmt.Errorf("%w: ipc file count (%d) exceeds limit %d", ErrIPCQuotaExceeded, counts.ipcFiles, MaxIPCFilesHardCap)
			}
			counts.ipcBytes += info.Size()
			if counts.ipcBytes > MaxIPCTotalBytes {
				return fmt.Errorf("%w: ipc bytes (%d) exceeds limit %d", ErrIPCQuotaExceeded, counts.ipcBytes, MaxIPCTotalBytes)
			}
			*out = append(*out, rel)
			continue
		}
		if rel != "heartbeat.json" && rel != "result.json" && !strings.HasPrefix(rel, "live/") {
			counts.artifactFiles++
			if counts.artifactFiles > maxFiles+2 {
				return fmt.Errorf("%w: artifact count exceeds limit %d", ErrValidation, maxFiles)
			}
		}
		*out = append(*out, rel)
	}
	return nil
}

func sanitizeWorkspaceRelPath(rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") || strings.Contains(trimmed, "\x00") {
		return "", fmt.Errorf("%w: workspace path must be relative without leading slash", ErrWorkspaceSecurity)
	}
	clean := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("%w: path traversal rejected (%q)", ErrWorkspaceSecurity, rel)
	}
	return clean, nil
}

func classifyArtifactMeta(rel string) (string, string) {
	lower := strings.ToLower(rel)
	ext := strings.ToLower(path.Ext(lower))
	switch {
	case ext == ".png":
		return evidence.TypeScreenshot, "image/png"
	case ext == ".jpg" || ext == ".jpeg":
		return evidence.TypeScreenshot, "image/jpeg"
	case ext == ".webp":
		return evidence.TypeScreenshot, "image/webp"
	case ext == ".webm":
		return evidence.TypeVideo, "video/webm"
	case ext == ".mp4":
		return evidence.TypeVideo, "video/mp4"
	case ext == ".har":
		return evidence.TypeNetworkHAR, "application/json"
	case strings.Contains(lower, "trace") && ext == ".zip":
		return evidence.TypePlaywrightTrace, "application/zip"
	case ext == ".jsonl" || strings.Contains(lower, "nuclei"):
		return evidence.TypeNucleiJSONL, "application/x-ndjson"
	case ext == ".json" && strings.Contains(lower, "zap"):
		return evidence.TypeZAPReport, "application/json"
	case ext == ".json" && (strings.Contains(lower, "sarif") || strings.Contains(lower, "semgrep") || strings.Contains(lower, "gitleaks")):
		return evidence.TypeStaticScanJSON, "application/json"
	case ext == ".html" || ext == ".xhtml":
		return evidence.TypeDOMSnapshot, "text/html"
	case ext == ".json":
		return evidence.TypeExecutionLog, "application/json"
	case strings.Contains(lower, "console"):
		return evidence.TypeConsoleLog, "text/plain"
	default:
		return evidence.TypeExecutionLog, "text/plain"
	}
}

// WriteSpecFileReadOnly writes JobSpec JSON to hostSpecPath with mode 0400/0444 read-only permissions.
func WriteSpecFileReadOnly(hostSpecPath string, spec JobSpec) error {
	raw, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal job spec: %w", err)
	}
	return writeReadOnlySecretFile(hostSpecPath, raw)
}
