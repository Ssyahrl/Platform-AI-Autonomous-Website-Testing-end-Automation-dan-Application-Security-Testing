package evidence

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	zipCreatorUnix       uint16 = 3
	zipUnixModeTypeMask  uint32 = 0o170000
	zipUnixModeRegular   uint32 = 0o100000
	zipUnixModeDirectory uint32 = 0o040000

	streamChunkSize = 32 * 1024
)

var (
	validEvidenceTypes = map[string]struct{}{
		TypeScreenshot:      {},
		TypeVideo:           {},
		TypeConsoleLog:      {},
		TypeNetworkHAR:      {},
		TypeExecutionLog:    {},
		TypePlaywrightTrace: {},
		TypeDOMSnapshot:     {},
		TypeExplorationLog:  {},
		TypeZAPReport:       {},
		TypeNucleiJSONL:     {},
		TypeStaticScanJSON:  {},
		TypeAuditLedger:     {},
	}

	relativePathRegex = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)
	sha256HexRegex    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	safeFilenameChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

	forbiddenMIMEs = map[string]struct{}{
		"application/x-executable":                      {},
		"application/x-elf":                             {},
		"application/x-mach-binary":                     {},
		"application/x-msdownload":                      {},
		"application/x-dosexec":                         {},
		"application/x-sh":                              {},
		"application/x-shellscript":                     {},
		"application/javascript":                        {},
		"text/javascript":                               {},
		"application/ecmascript":                        {},
		"image/svg+xml":                                 {},
		"application/vnd.microsoft.portable-executable": {},
	}

	allowedMIMEByType = map[string]map[string]struct{}{
		TypeScreenshot: {
			"image/png":  {},
			"image/jpeg": {},
			"image/webp": {},
		},
		TypeVideo: {
			"video/webm": {},
			"video/mp4":  {},
		},
		TypePlaywrightTrace: {
			"application/zip":              {},
			"application/x-zip-compressed": {},
		},
		TypeConsoleLog: {
			"text/plain":           {},
			"application/json":     {},
			"application/x-ndjson": {},
		},
		TypeExecutionLog: {
			"text/plain":           {},
			"application/json":     {},
			"application/x-ndjson": {},
		},
		TypeExplorationLog: {
			"text/plain":           {},
			"application/json":     {},
			"application/x-ndjson": {},
		},
		TypeNucleiJSONL: {
			"application/x-ndjson": {},
			"application/jsonl":    {},
			"text/plain":           {},
			"application/json":     {},
		},
		TypeNetworkHAR: {
			"application/json": {},
		},
		TypeZAPReport: {
			"application/json": {},
		},
		TypeStaticScanJSON: {
			"application/json": {},
		},
		TypeAuditLedger: {
			"application/json": {},
		},
		TypeDOMSnapshot: {
			"text/html":             {},
			"application/xhtml+xml": {},
			"text/plain":            {},
		},
	}

	nestedArchiveExtensions = map[string]struct{}{
		".zip": {}, ".tar": {}, ".gz": {}, ".tgz": {}, ".bz2": {}, ".xz": {},
		".7z": {}, ".rar": {}, ".zst": {}, ".jar": {}, ".war": {}, ".ear": {},
		".apk": {}, ".whl": {},
	}

	windowsReservedNames = map[string]struct{}{
		"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
		"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
		"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
	}
)

// ctxReader checks ctx.Err() before every Read so streaming I/O stops immediately on cancellation.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			return 0, err
		}
	}
	return c.r.Read(p)
}

// boundedWriter writes to w while enforcing total written bytes <= max.
type boundedWriter struct {
	w       io.Writer
	max     int64
	written int64
}

func (b *boundedWriter) Write(p []byte) (int, error) {
	if b.max > 0 && b.written+int64(len(p)) > b.max {
		return 0, fmt.Errorf("%w: output exceeds %d byte ceiling", ErrFileTooLarge, b.max)
	}
	n, err := b.w.Write(p)
	b.written += int64(n)
	return n, err
}

// utf8CheckReader wraps an io.Reader and validates UTF-8 across chunk boundaries (optionally rejecting NUL).
type utf8CheckReader struct {
	ctx       context.Context
	r         io.Reader
	rejectNUL bool
	carry     [utf8.UTFMax]byte
	carryLen  int
	eof       bool
	seen      int64
	maxBytes  int64
	stickyErr error
}

func newUTF8CheckReader(ctx context.Context, r io.Reader, maxBytes int64, rejectNUL bool) *utf8CheckReader {
	return &utf8CheckReader{ctx: ctx, r: r, maxBytes: maxBytes, rejectNUL: rejectNUL}
}

func (u *utf8CheckReader) Read(p []byte) (int, error) {
	if u.stickyErr != nil {
		return 0, u.stickyErr
	}
	if u.ctx != nil {
		if err := u.ctx.Err(); err != nil {
			u.stickyErr = err
			return 0, err
		}
	}
	if u.eof {
		return 0, io.EOF
	}
	n, err := u.r.Read(p)
	if n > 0 {
		u.seen += int64(n)
		if u.maxBytes > 0 && u.seen > u.maxBytes {
			u.stickyErr = fmt.Errorf("%w: stream exceeds %d byte limit", ErrFileTooLarge, u.maxBytes)
			return 0, u.stickyErr
		}
		if u.rejectNUL && bytes.IndexByte(p[:n], 0) >= 0 {
			u.stickyErr = fmt.Errorf("%w: text/DOM evidence contains NUL byte", ErrUnsupportedMediaType)
			return 0, u.stickyErr
		}
		if vErr := u.validateChunk(p[:n], errors.Is(err, io.EOF)); vErr != nil {
			u.stickyErr = vErr
			return 0, vErr
		}
	}
	if errors.Is(err, io.EOF) {
		u.eof = true
		if u.carryLen > 0 {
			u.stickyErr = fmt.Errorf("%w: truncated invalid UTF-8 sequence at EOF", ErrUnsupportedMediaType)
			return 0, u.stickyErr
		}
	}
	return n, err
}

func (u *utf8CheckReader) validateChunk(chunk []byte, atEOF bool) error {
	var data []byte
	if u.carryLen > 0 {
		data = make([]byte, u.carryLen+len(chunk))
		copy(data, u.carry[:u.carryLen])
		copy(data[u.carryLen:], chunk)
		u.carryLen = 0
	} else {
		data = chunk
	}
	i := 0
	for i < len(data) {
		if data[i] < utf8.RuneSelf {
			i++
			continue
		}
		if utf8.FullRune(data[i:]) {
			r, size := utf8.DecodeRune(data[i:])
			if r == utf8.RuneError && size == 1 {
				return fmt.Errorf("%w: invalid UTF-8 byte sequence", ErrUnsupportedMediaType)
			}
			i += size
			continue
		}
		if atEOF {
			return fmt.Errorf("%w: incomplete UTF-8 sequence at EOF", ErrUnsupportedMediaType)
		}
		rem := len(data) - i
		if rem > len(u.carry) {
			return fmt.Errorf("%w: invalid UTF-8 sequence", ErrUnsupportedMediaType)
		}
		copy(u.carry[:rem], data[i:])
		u.carryLen = rem
		return nil
	}
	return nil
}

// IsValidEvidenceType reports whether t is one of the 12 schema-approved evidence types.
func IsValidEvidenceType(t string) bool {
	_, ok := validEvidenceTypes[t]
	return ok
}

// IsValidSHA256Hex reports whether digest is 64 lowercase hexadecimal characters.
func IsValidSHA256Hex(digest string) bool {
	return sha256HexRegex.MatchString(digest)
}

// IsAllowedMIMEForType reports whether normMIME is permitted for evidenceType.
func IsAllowedMIMEForType(evidenceType, normMIME string) bool {
	allowedSet, ok := allowedMIMEByType[evidenceType]
	if !ok {
		return false
	}
	_, permitted := allowedSet[strings.ToLower(strings.TrimSpace(normMIME))]
	return permitted
}

// ExpectedBlobStoragePath returns the canonical content-addressed storage path
// ("blobs/<projectUUID>/<sha256[:2]>/<sha256>") for projectID and sha256Digest.
func ExpectedBlobStoragePath(projectID, sha256Digest string) (string, error) {
	proj := strings.ToLower(strings.TrimSpace(projectID))
	digest := strings.ToLower(strings.TrimSpace(sha256Digest))
	if len(proj) != 36 {
		return "", fmt.Errorf("%w: invalid project_id for storage_path", ErrValidation)
	}
	if !IsValidSHA256Hex(digest) {
		return "", fmt.Errorf("%w: invalid sha256_digest for storage_path", ErrValidation)
	}
	candidate := "blobs/" + proj + "/" + digest[:2] + "/" + digest
	if !permanentBlobPathRegex.MatchString(candidate) {
		return "", fmt.Errorf("%w: invalid canonical blob storage_path", ErrUnsafePath)
	}
	return candidate, nil
}

// ValidateRelativePath enforces worker-result.v1 relative_path rules without traversal,
// leading slash, Windows separators, null bytes, or empty/dot segments, and returns
// the canonical relative path plus a DB-safe sanitized base filename.
func ValidateRelativePath(raw string) (relPath string, fileName string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 512 {
		return "", "", fmt.Errorf("%w: relative_path must be 1..512 characters", ErrUnsafePath)
	}
	if strings.HasPrefix(trimmed, "/") ||
		strings.Contains(trimmed, "\\") ||
		strings.Contains(trimmed, "..") ||
		strings.ContainsRune(trimmed, 0) ||
		strings.Contains(trimmed, ":") {
		return "", "", fmt.Errorf("%w: invalid characters or path traversal in relative_path", ErrUnsafePath)
	}
	if !relativePathRegex.MatchString(trimmed) {
		return "", "", fmt.Errorf("%w: relative_path contains disallowed characters", ErrUnsafePath)
	}

	parts := strings.Split(trimmed, "/")
	if len(parts) > 8 {
		return "", "", fmt.Errorf("%w: relative_path exceeds maximum directory depth", ErrUnsafePath)
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", fmt.Errorf("%w: relative_path contains invalid path segment", ErrUnsafePath)
		}
	}

	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, "..") {
		return "", "", fmt.Errorf("%w: cleaned relative_path escaped confinement", ErrUnsafePath)
	}

	base := SanitizeFileName(path.Base(cleaned))
	if base == "" {
		return "", "", fmt.Errorf("%w: invalid base filename", ErrUnsafePath)
	}
	return cleaned, base, nil
}

// SanitizeFileName reduces raw filename to a safe basename compatible with PostgreSQL
// evidence.file_name CHECK constraints and Content-Disposition attachment headers.
func SanitizeFileName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.ReplaceAll(trimmed, "\\", "/")
	base := path.Base(trimmed)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "artifact.bin"
	}
	sanitized := safeFilenameChars.ReplaceAllString(base, "_")
	sanitized = strings.Trim(sanitized, ".")
	if sanitized == "" || sanitized == "." || sanitized == ".." {
		return "artifact.bin"
	}
	if len(sanitized) > 255 {
		ext := path.Ext(sanitized)
		if len(ext) > 16 {
			ext = ""
		}
		sanitized = sanitized[:255-len(ext)] + ext
	}
	return sanitized
}

// NormalizeMIMEType parses media type without parameters and rejects dangerous/malformed values.
func NormalizeMIMEType(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 3 || len(trimmed) > 120 {
		return "", fmt.Errorf("%w: mime_type length must be 3..120", ErrUnsupportedMediaType)
	}
	mt, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: malformed mime_type", ErrUnsupportedMediaType)
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	if _, forbidden := forbiddenMIMEs[mt]; forbidden {
		return "", fmt.Errorf("%w: forbidden executable or active media type %q", ErrUnsupportedMediaType, mt)
	}
	return mt, nil
}

// ValidateContentForEvidenceType verifies declared MIME is allowed for evidenceType,
// rejects executable magic headers, verifies binary/ZIP signatures, and checks UTF-8/JSON structure
// using DefaultMaxFileSizeBytes as inspection ceiling.
func ValidateContentForEvidenceType(
	evidenceType string,
	declaredMIME string,
	openContent func() (io.ReadCloser, error),
) (string, error) {
	return ValidateContentForEvidenceTypeWithLimit(evidenceType, declaredMIME, DefaultMaxFileSizeBytes, openContent)
}

// ValidateContentForEvidenceTypeWithLimit enforces evidenceType content verification aligned
// with the configured maxBytes limit.
func ValidateContentForEvidenceTypeWithLimit(
	evidenceType string,
	declaredMIME string,
	maxBytes int64,
	openContent func() (io.ReadCloser, error),
) (string, error) {
	return ValidateContentForEvidenceTypeWithContext(context.Background(), evidenceType, declaredMIME, maxBytes, openContent)
}

// ValidateContentForEvidenceTypeWithContext enforces streaming evidence validation with context cancellation.
func ValidateContentForEvidenceTypeWithContext(
	ctx context.Context,
	evidenceType string,
	declaredMIME string,
	maxBytes int64,
	openContent func() (io.ReadCloser, error),
) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	if !IsValidEvidenceType(evidenceType) {
		return "", fmt.Errorf("%w: unknown evidence_type %q", ErrValidation, evidenceType)
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileSizeBytes
	}
	normMIME, err := NormalizeMIMEType(declaredMIME)
	if err != nil {
		return "", err
	}
	if !IsAllowedMIMEForType(evidenceType, normMIME) {
		return "", fmt.Errorf("%w: mime_type %q is not allowed for evidence_type %q", ErrUnsupportedMediaType, normMIME, evidenceType)
	}

	rc, err := openContent()
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()

	head := make([]byte, 64)
	n, readErr := io.ReadFull(ctxReader{ctx: ctx, r: rc}, head)
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		return "", readErr
	}
	head = head[:n]

	if hasExecutableMagic(head) {
		return "", fmt.Errorf("%w: executable binary signature rejected", ErrUnsupportedMediaType)
	}

	switch evidenceType {
	case TypeScreenshot:
		if !matchesScreenshotMagic(normMIME, head) {
			return "", fmt.Errorf("%w: screenshot bytes do not match declared %s signature", ErrUnsupportedMediaType, normMIME)
		}
	case TypeVideo:
		if !matchesVideoMagic(normMIME, head) {
			return "", fmt.Errorf("%w: video bytes do not match declared %s signature", ErrUnsupportedMediaType, normMIME)
		}
	case TypePlaywrightTrace:
		if !matchesZipMagic(head) {
			return "", fmt.Errorf("%w: playwright_trace must be a valid ZIP archive", ErrUnsupportedMediaType)
		}
		if err := validateTraceZipArchive(ctx, rc, bytes.NewReader(head), maxBytes); err != nil {
			return "", err
		}
	case TypeNetworkHAR, TypeZAPReport, TypeStaticScanJSON, TypeAuditLedger:
		if err := validateJSONStream(ctx, bytes.NewReader(head), rc, maxBytes); err != nil {
			return "", err
		}
	case TypeNucleiJSONL:
		if err := validateJSONLStream(ctx, bytes.NewReader(head), rc, maxBytes); err != nil {
			return "", err
		}
	case TypeConsoleLog, TypeExecutionLog, TypeExplorationLog, TypeDOMSnapshot:
		if err := validateUTF8TextStream(ctx, bytes.NewReader(head), rc, maxBytes); err != nil {
			return "", err
		}
	}

	return normMIME, nil
}

func readAndValidateHeader(ctx context.Context, evidenceType, declaredMIME string, f *os.File) (string, []byte, error) {
	if !IsValidEvidenceType(evidenceType) {
		return "", nil, fmt.Errorf("%w: unknown evidence_type %q", ErrValidation, evidenceType)
	}
	normMIME, err := NormalizeMIMEType(declaredMIME)
	if err != nil {
		return "", nil, err
	}
	if !IsAllowedMIMEForType(evidenceType, normMIME) {
		return "", nil, fmt.Errorf("%w: mime_type %q is not allowed for evidence_type %q", ErrUnsupportedMediaType, normMIME, evidenceType)
	}
	head := make([]byte, 64)
	n, readErr := io.ReadFull(ctxReader{ctx: ctx, r: f}, head)
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		return "", nil, readErr
	}
	head = head[:n]
	if hasExecutableMagic(head) {
		return "", nil, fmt.Errorf("%w: executable binary signature rejected", ErrUnsupportedMediaType)
	}
	switch evidenceType {
	case TypeScreenshot:
		if !matchesScreenshotMagic(normMIME, head) {
			return "", nil, fmt.Errorf("%w: screenshot bytes do not match declared %s signature", ErrUnsupportedMediaType, normMIME)
		}
	case TypeVideo:
		if !matchesVideoMagic(normMIME, head) {
			return "", nil, fmt.Errorf("%w: video bytes do not match declared %s signature", ErrUnsupportedMediaType, normMIME)
		}
	case TypePlaywrightTrace:
		if !matchesZipMagic(head) {
			return "", nil, fmt.Errorf("%w: playwright_trace must be a valid ZIP archive", ErrUnsupportedMediaType)
		}
	}
	return normMIME, head, nil
}

func hasExecutableMagic(head []byte) bool {
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return true // ELF
	}
	if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' {
		return true // PE/COFF MZ
	}
	if len(head) >= 4 && (bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xce}) ||
		bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(head[:4], []byte{0xca, 0xfe, 0xba, 0xbe}) ||
		bytes.Equal(head[:4], []byte{0xcf, 0xfa, 0xed, 0xfe})) {
		return true // Mach-O
	}
	if len(head) >= 2 && head[0] == '#' && head[1] == '!' {
		return true // Shebang script
	}
	return false
}

func hasNestedArchiveMagic(head []byte) bool {
	if len(head) >= 4 && (bytes.Equal(head[:4], []byte{'P', 'K', 0x03, 0x04}) ||
		bytes.Equal(head[:4], []byte{'P', 'K', 0x05, 0x06}) ||
		bytes.Equal(head[:4], []byte{'P', 'K', 0x07, 0x08})) {
		return true // ZIP
	}
	if len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b {
		return true // gzip
	}
	if len(head) >= 3 && head[0] == 'B' && head[1] == 'Z' && head[2] == 'h' {
		return true // bzip2
	}
	if len(head) >= 6 && bytes.Equal(head[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) {
		return true // xz
	}
	if len(head) >= 6 && bytes.Equal(head[:6], []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}) {
		return true // 7z
	}
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		return true // zstd
	}
	if len(head) >= 7 && bytes.Equal(head[:7], []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00}) {
		return true // RAR4
	}
	if len(head) >= 8 && bytes.Equal(head[:8], []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00}) {
		return true // RAR5
	}
	if len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")) {
		return true // POSIX tar
	}
	return false
}

func isNestedArchiveExtension(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	_, bad := nestedArchiveExtensions[ext]
	return bad
}

func matchesScreenshotMagic(mimeType string, head []byte) bool {
	switch mimeType {
	case "image/png":
		return len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	case "image/jpeg":
		return len(head) >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff
	case "image/webp":
		return len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP"))
	default:
		return false
	}
}

func matchesVideoMagic(mimeType string, head []byte) bool {
	switch mimeType {
	case "video/webm":
		return len(head) >= 4 && bytes.Equal(head[:4], []byte{0x1a, 0x45, 0xdf, 0xa3})
	case "video/mp4":
		return len(head) >= 8 && bytes.Equal(head[4:8], []byte("ftyp"))
	default:
		return false
	}
}

func matchesZipMagic(head []byte) bool {
	return len(head) >= 4 && (bytes.Equal(head[:4], []byte{'P', 'K', 0x03, 0x04}) ||
		bytes.Equal(head[:4], []byte{'P', 'K', 0x05, 0x06}))
}

func validateTraceZipMetadata(zr *zip.Reader) error {
	if len(zr.Comment) > DefaultMaxTraceZipCommentBytes {
		return fmt.Errorf("%w: playwright_trace ZIP comment exceeds %d bytes", ErrUnsupportedMediaType, DefaultMaxTraceZipCommentBytes)
	}
	if len(zr.File) == 0 {
		return fmt.Errorf("%w: playwright_trace ZIP archive is empty", ErrUnsupportedMediaType)
	}
	if len(zr.File) > DefaultMaxTraceZipEntries {
		return fmt.Errorf("%w: playwright_trace ZIP exceeds max %d entries", ErrExecutionQuotaExceeded, DefaultMaxTraceZipEntries)
	}
	seenPaths := make(map[string]string, len(zr.File))
	var declaredTotal uint64
	for _, entry := range zr.File {
		if err := validateTraceZipEntryHeader(entry, seenPaths); err != nil {
			return err
		}
		if entry.UncompressedSize64 > uint64(DefaultMaxTraceUncompressedBytes)-declaredTotal {
			return fmt.Errorf("%w: playwright_trace ZIP total uncompressed size exceeds %d bytes", ErrExecutionQuotaExceeded, DefaultMaxTraceUncompressedBytes)
		}
		declaredTotal += entry.UncompressedSize64
	}
	return nil
}

func validateTraceZipEntryHeader(entry *zip.File, seenLowerPaths map[string]string) error {
	if len(entry.Comment) > DefaultMaxTraceZipCommentBytes {
		return fmt.Errorf("%w: ZIP member comment exceeds %d bytes", ErrUnsupportedMediaType, DefaultMaxTraceZipCommentBytes)
	}
	if entry.Flags&0x1 != 0 {
		return fmt.Errorf("%w: encrypted entry rejected inside playwright_trace ZIP", ErrUnsupportedMediaType)
	}
	isDir := entry.FileInfo().IsDir() || strings.HasSuffix(entry.Name, "/")
	if err := validateZipMemberPath(entry.Name, isDir); err != nil {
		return err
	}

	// Reject symlinks and non-regular Unix file types (FIFO, socket, char/block device).
	mode := entry.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink member %q rejected inside playwright_trace ZIP", ErrUnsafePath, entry.Name)
	}
	if entry.CreatorVersion>>8 == zipCreatorUnix {
		unixType := (entry.ExternalAttrs >> 16) & zipUnixModeTypeMask
		if unixType != 0 {
			if isDir && unixType != zipUnixModeDirectory {
				return fmt.Errorf("%w: non-directory Unix mode on dir entry %q", ErrUnsafePath, entry.Name)
			}
			if !isDir && unixType != zipUnixModeRegular {
				return fmt.Errorf("%w: non-regular Unix mode on member %q", ErrUnsafePath, entry.Name)
			}
		}
	}
	if !isDir && !mode.IsRegular() && mode != 0 {
		return fmt.Errorf("%w: non-regular member %q rejected inside playwright_trace ZIP", ErrUnsafePath, entry.Name)
	}
	if !isDir && isNestedArchiveExtension(entry.Name) {
		return fmt.Errorf("%w: nested archive member %q rejected inside playwright_trace ZIP", ErrUnsupportedMediaType, entry.Name)
	}

	// Reject exact duplicate and case-colliding member paths (prevents parser differentials).
	canonical := strings.TrimSuffix(entry.Name, "/")
	lowerKey := strings.ToLower(canonical)
	if prev, dup := seenLowerPaths[lowerKey]; dup {
		return fmt.Errorf("%w: duplicate or case-colliding ZIP member %q (conflicts with %q)", ErrUnsafePath, entry.Name, prev)
	}
	seenLowerPaths[lowerKey] = entry.Name

	if !isDir {
		if entry.UncompressedSize64 > uint64(DefaultMaxTraceMemberUncompressedBytes) {
			return fmt.Errorf("%w: playwright_trace member exceeds per-entry uncompressed size limit", ErrExecutionQuotaExceeded)
		}
		if entry.UncompressedSize64 > uint64(DefaultMaxTraceUncompressedBytes) {
			return fmt.Errorf("%w: playwright_trace member exceeds total uncompressed size limit", ErrExecutionQuotaExceeded)
		}
		if entry.UncompressedSize64 > uint64(DefaultMaxTraceRatioGraceBytes) {
			denom := entry.CompressedSize64
			if denom == 0 {
				denom = 1
			}
			if entry.UncompressedSize64/denom > uint64(DefaultMaxTraceCompressionRatio) {
				return fmt.Errorf("%w: playwright_trace member compression ratio exceeds %d:1", ErrExecutionQuotaExceeded, DefaultMaxTraceCompressionRatio)
			}
		}
	}
	return nil
}

func checkZipMemberRatio(inflated int64, compressed uint64) error {
	if inflated <= DefaultMaxTraceRatioGraceBytes {
		return nil
	}
	denom := compressed
	if denom == 0 {
		denom = 1
	}
	if uint64(inflated)/denom > uint64(DefaultMaxTraceCompressionRatio) {
		return fmt.Errorf("%w: playwright_trace member compression ratio exceeds %d:1", ErrExecutionQuotaExceeded, DefaultMaxTraceCompressionRatio)
	}
	return nil
}

// zipMemberStreamReader enforces per-entry byte cap, total byte cap, actual compression ratio,
// nested-archive magic inspection, and context cancellation during streaming inflation.
type zipMemberStreamReader struct {
	ctx           context.Context
	src           io.ReadCloser
	memberName    string
	compressed    uint64
	memberCap     int64
	totalCap      int64
	totalSoFar    *int64
	memberSeen    int64
	headerChecked bool
	headerBuf     []byte
}

func (z *zipMemberStreamReader) Read(p []byte) (int, error) {
	if z.ctx != nil {
		if err := z.ctx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := z.src.Read(p)
	if n > 0 {
		z.memberSeen += int64(n)
		*z.totalSoFar += int64(n)
		if z.memberSeen > z.memberCap {
			return n, fmt.Errorf("%w: playwright_trace member %q exceeds per-entry limit %d", ErrExecutionQuotaExceeded, z.memberName, z.memberCap)
		}
		if *z.totalSoFar > z.totalCap {
			return n, fmt.Errorf("%w: playwright_trace ZIP uncompressed size exceeds %d bytes", ErrExecutionQuotaExceeded, z.totalCap)
		}
		if rErr := checkZipMemberRatio(z.memberSeen, z.compressed); rErr != nil {
			return n, rErr
		}
		if !z.headerChecked {
			need := 264 - len(z.headerBuf)
			if need > 0 {
				take := n
				if take > need {
					take = need
				}
				z.headerBuf = append(z.headerBuf, p[:take]...)
			}
			if len(z.headerBuf) >= 262 || errors.Is(err, io.EOF) {
				z.headerChecked = true
				if hasNestedArchiveMagic(z.headerBuf) {
					return n, fmt.Errorf("%w: nested archive payload rejected inside playwright_trace member %q", ErrUnsupportedMediaType, z.memberName)
				}
			}
		}
	}
	if errors.Is(err, io.EOF) && !z.headerChecked {
		z.headerChecked = true
		if hasNestedArchiveMagic(z.headerBuf) {
			return n, fmt.Errorf("%w: nested archive payload rejected inside playwright_trace member %q", ErrUnsupportedMediaType, z.memberName)
		}
	}
	return n, err
}

func (z *zipMemberStreamReader) Close() error {
	return z.src.Close()
}

func validateTraceZipArchive(ctx context.Context, rc io.ReadCloser, head io.Reader, maxBytes int64) error {
	var zr *zip.Reader
	if f, ok := rc.(*os.File); ok {
		info, err := f.Stat()
		if err != nil {
			return fmt.Errorf("stat zip evidence: %w", err)
		}
		if info.Size() > maxBytes {
			return fmt.Errorf("%w: ZIP archive exceeds %d byte limit", ErrFileTooLarge, maxBytes)
		}
		r, err := zip.NewReader(f, info.Size())
		if err != nil {
			return fmt.Errorf("%w: corrupt or invalid playwright_trace ZIP archive", ErrUnsupportedMediaType)
		}
		zr = r
	} else {
		// Spool non-file readers to a private temporary file so RAM stays bounded (~32 KiB).
		tmp, err := os.CreateTemp("", "sentriq-zipval-*")
		if err != nil {
			return fmt.Errorf("create zip validation temp file: %w", err)
		}
		tmpName := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}()
		if err := tmp.Chmod(0o600); err != nil {
			return err
		}
		combined := ctxReader{ctx: ctx, r: io.MultiReader(head, rc)}
		written, err := io.Copy(tmp, io.LimitReader(combined, maxBytes+1))
		if err != nil {
			return err
		}
		if written > maxBytes {
			return fmt.Errorf("%w: ZIP archive exceeds %d byte limit", ErrFileTooLarge, maxBytes)
		}
		r, err := zip.NewReader(tmp, written)
		if err != nil {
			return fmt.Errorf("%w: corrupt or invalid playwright_trace ZIP archive", ErrUnsupportedMediaType)
		}
		zr = r
	}

	if err := validateTraceZipMetadata(zr); err != nil {
		return err
	}

	var totalUncompressed int64
	buf := make([]byte, streamChunkSize)
	for _, entry := range zr.File {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if entry.FileInfo().IsDir() || strings.HasSuffix(entry.Name, "/") {
			continue
		}
		erc, err := entry.Open()
		if err != nil {
			return fmt.Errorf("%w: unreadable member inside playwright_trace ZIP", ErrUnsupportedMediaType)
		}
		guarded := &zipMemberStreamReader{
			ctx:        ctx,
			src:        erc,
			memberName: entry.Name,
			compressed: entry.CompressedSize64,
			memberCap:  DefaultMaxTraceMemberUncompressedBytes,
			totalCap:   DefaultMaxTraceUncompressedBytes,
			totalSoFar: &totalUncompressed,
		}
		_, copyErr := io.CopyBuffer(io.Discard, guarded, buf)
		_ = guarded.Close()
		if copyErr != nil {
			if errors.Is(copyErr, ErrExecutionQuotaExceeded) ||
				errors.Is(copyErr, ErrUnsupportedMediaType) ||
				errors.Is(copyErr, ErrUnsafePath) ||
				errors.Is(copyErr, context.Canceled) ||
				errors.Is(copyErr, context.DeadlineExceeded) {
				return copyErr
			}
			return fmt.Errorf("%w: corrupt compressed stream inside playwright_trace ZIP", ErrUnsupportedMediaType)
		}
	}
	return nil
}

func validateZipMemberPath(raw string, isDir bool) error {
	if raw == "" || len(raw) > DefaultMaxTraceMemberPathLen {
		return fmt.Errorf("%w: unsafe ZIP member path length %q", ErrUnsafePath, raw)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%w: control or format character in ZIP member path %q", ErrUnsafePath, raw)
		}
	}
	if strings.Contains(raw, "\\") || strings.Contains(raw, ":") || strings.HasPrefix(raw, "/") {
		return fmt.Errorf("%w: unsafe ZIP member path %q", ErrUnsafePath, raw)
	}
	trimmed := raw
	if isDir {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	if trimmed == "" && isDir {
		return fmt.Errorf("%w: root directory entry rejected in ZIP", ErrUnsafePath)
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) > DefaultMaxTraceMemberPathDepth {
		return fmt.Errorf("%w: ZIP member path exceeds max depth %d", ErrUnsafePath, DefaultMaxTraceMemberPathDepth)
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: path traversal or empty segment in ZIP member %q", ErrUnsafePath, raw)
		}
		stem := strings.ToUpper(strings.TrimSuffix(seg, path.Ext(seg)))
		if _, reserved := windowsReservedNames[stem]; reserved {
			return fmt.Errorf("%w: reserved device name in ZIP member %q", ErrUnsafePath, raw)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, "..") {
		return fmt.Errorf("%w: ZIP member path escapes archive root (%q)", ErrUnsafePath, raw)
	}
	return nil
}

func validateJSONStream(ctx context.Context, head io.Reader, tail io.Reader, maxBytes int64) error {
	combined := io.MultiReader(head, tail)
	utf8R := newUTF8CheckReader(ctx, combined, maxBytes, true)
	dec := json.NewDecoder(bufio.NewReaderSize(utf8R, streamChunkSize))
	dec.UseNumber()
	if err := validateSingleJSONValue(dec, 0); err != nil {
		if utf8R.stickyErr != nil {
			return utf8R.stickyErr
		}
		if errors.Is(err, ErrFileTooLarge) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("%w: invalid JSON evidence artifact: %v", ErrUnsupportedMediaType, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if utf8R.stickyErr != nil {
			return utf8R.stickyErr
		}
		if errors.Is(err, ErrFileTooLarge) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("%w: trailing content after JSON evidence value", ErrUnsupportedMediaType)
	}
	if utf8R.stickyErr != nil {
		return utf8R.stickyErr
	}
	return nil
}

func validateSingleJSONValue(dec *json.Decoder, depth int) error {
	if depth > DefaultMaxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds %d", DefaultMaxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			if err := validateSingleJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unclosed JSON object")
		}
		return nil
	case '[':
		for dec.More() {
			if err := validateSingleJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unclosed JSON array")
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func validateJSONLStream(ctx context.Context, head io.Reader, tail io.Reader, maxBytes int64) error {
	combined := io.MultiReader(head, tail)
	br := bufio.NewReaderSize(newUTF8CheckReader(ctx, combined, maxBytes, true), streamChunkSize)
	maxLine := DefaultMaxJSONLTokenBytes
	if int(maxBytes) > 0 && int(maxBytes) < maxLine {
		maxLine = int(maxBytes) + 1024
	}
	for {
		line, err := readBoundedLine(br, maxLine)
		if err != nil && !errors.Is(err, io.EOF) {
			if errors.Is(err, ErrFileTooLarge) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			return fmt.Errorf("%w: scan jsonl artifact: %v", ErrUnsupportedMediaType, err)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if !json.Valid(trimmed) {
				return fmt.Errorf("%w: invalid JSON line in nuclei_jsonl artifact", ErrUnsupportedMediaType)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func readBoundedLine(br *bufio.Reader, maxLineBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(out)+len(frag) > maxLineBytes {
			return nil, fmt.Errorf("%w: JSONL line exceeds %d byte token limit", ErrExecutionQuotaExceeded, maxLineBytes)
		}
		out = append(out, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return out, err
	}
}

func validateUTF8TextStream(ctx context.Context, head io.Reader, tail io.Reader, maxBytes int64) error {
	combined := io.MultiReader(head, tail)
	utf8R := newUTF8CheckReader(ctx, combined, maxBytes, true)
	buf := make([]byte, streamChunkSize)
	_, err := io.CopyBuffer(io.Discard, utf8R, buf)
	return err
}
