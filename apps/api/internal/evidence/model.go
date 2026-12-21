// Package evidence implements SENTRIQ evidence artifact validation, content-addressed
// server-controlled storage (BlobStore + LocalFSStore), SHA-256 integrity verification,
// PostgreSQL evidence metadata persistence, and authorized download streaming.
package evidence

import (
	"errors"
	"time"
)

const (
	// TypeScreenshot is a captured PNG/JPEG/WebP screenshot artifact.
	TypeScreenshot = "screenshot"
	// TypeVideo is an execution video recording artifact.
	TypeVideo = "video"
	// TypeConsoleLog is a browser console log stream artifact.
	TypeConsoleLog = "console_log"
	// TypeNetworkHAR is a sanitized network HAR JSON artifact.
	TypeNetworkHAR = "network_har"
	// TypeExecutionLog is a worker execution stdout/stderr log artifact.
	TypeExecutionLog = "execution_log"
	// TypePlaywrightTrace is a Playwright trace ZIP archive artifact.
	TypePlaywrightTrace = "playwright_trace"
	// TypeDOMSnapshot is a captured DOM snapshot HTML/text artifact.
	TypeDOMSnapshot = "dom_snapshot"
	// TypeExplorationLog is a website exploration log artifact.
	TypeExplorationLog = "exploration_log"
	// TypeZAPReport is an OWASP ZAP JSON scan report artifact.
	TypeZAPReport = "zap_report"
	// TypeNucleiJSONL is a Nuclei JSON-lines finding stream artifact.
	TypeNucleiJSONL = "nuclei_jsonl"
	// TypeStaticScanJSON is a Semgrep/Gitleaks static scan JSON report artifact.
	TypeStaticScanJSON = "static_scan_json"
	// TypeAuditLedger is a worker execution audit ledger JSON artifact.
	TypeAuditLedger = "audit_ledger"

	// DefaultMaxFileSizeBytes caps single evidence artifact uploads at 50 MiB.
	DefaultMaxFileSizeBytes int64 = 50 << 20
	// DefaultMaxArtifactsPerExecution bounds total artifact entries per execution job.
	DefaultMaxArtifactsPerExecution = 200
	// DefaultMaxExecutionEvidenceBytes caps total staged/persisted evidence size per execution at 250 MiB.
	DefaultMaxExecutionEvidenceBytes int64 = 250 << 20
	// DefaultMaxTraceZipEntries caps member entries inside a playwright_trace ZIP archive.
	DefaultMaxTraceZipEntries = 2000
	// DefaultMaxTraceUncompressedBytes caps total decompressed size inside a playwright_trace ZIP (anti-ZIP-bomb).
	DefaultMaxTraceUncompressedBytes int64 = 150 << 20
	// DefaultMaxTraceMemberUncompressedBytes caps single member decompressed size inside a playwright_trace ZIP.
	DefaultMaxTraceMemberUncompressedBytes int64 = 32 << 20
	// DefaultMaxTraceCompressionRatio caps inflated-to-compressed ratio per ZIP member (after grace floor).
	DefaultMaxTraceCompressionRatio int64 = 100
	// DefaultMaxTraceRatioGraceBytes avoids false positives on tiny legitimate JSON/text entries (< 64 KiB).
	DefaultMaxTraceRatioGraceBytes int64 = 64 << 10
	// DefaultMaxTraceMemberPathLen caps ZIP member path length.
	DefaultMaxTraceMemberPathLen = 256
	// DefaultMaxTraceMemberPathDepth caps ZIP member directory depth.
	DefaultMaxTraceMemberPathDepth = 12
	// DefaultMaxTraceZipCommentBytes caps central-directory ZIP comment size.
	DefaultMaxTraceZipCommentBytes = 1024
	// DefaultMaxJSONLTokenBytes caps a single JSONL line during streaming validation and scrubbing.
	DefaultMaxJSONLTokenBytes = 4 << 20
	// DefaultMaxJSONDepth caps nesting depth during streaming JSON validation and scrubbing.
	DefaultMaxJSONDepth = 64
	// DefaultMaxConcurrentUploads caps global concurrent evidence Stage operations per LocalFSStore.
	DefaultMaxConcurrentUploads = 8

	// FindingTypeDefect identifies a functional defect in evidence.related_finding_type.
	FindingTypeDefect = "defect"
	// FindingTypeSecurityFinding identifies a dynamic security finding in evidence.related_finding_type.
	FindingTypeSecurityFinding = "security_finding"
	// FindingTypeSourceAuditFinding identifies a source audit finding in evidence.related_finding_type.
	FindingTypeSourceAuditFinding = "source_audit_finding"
)

// IsValidFindingType reports whether ft is a supported related_finding_type enum value.
func IsValidFindingType(ft string) bool {
	switch ft {
	case FindingTypeDefect, FindingTypeSecurityFinding, FindingTypeSourceAuditFinding:
		return true
	default:
		return false
	}
}

var (
	// ErrValidation indicates malformed evidence metadata, type, filename, or relative path.
	ErrValidation = errors.New("evidence: validation failed")
	// ErrNotFound indicates the requested evidence record or blob does not exist.
	ErrNotFound = errors.New("evidence: artifact not found")
	// ErrForbidden indicates the caller is not authorized to access the evidence resource.
	ErrForbidden = errors.New("evidence: access forbidden")
	// ErrHashMismatch indicates SHA-256 verification failed during upload, promotion, or download.
	ErrHashMismatch = errors.New("evidence: sha256 integrity verification failed")
	// ErrFileTooLarge indicates an uploaded artifact exceeded the configured byte ceiling.
	ErrFileTooLarge = errors.New("evidence: artifact exceeds maximum allowed size")
	// ErrExecutionQuotaExceeded indicates an execution exceeded aggregate evidence bytes or artifact count quota.
	ErrExecutionQuotaExceeded = errors.New("evidence: execution evidence quota exceeded")
	// ErrUploadConcurrencyLimit indicates global concurrent evidence uploads exceeded capacity.
	ErrUploadConcurrencyLimit = errors.New("evidence: concurrent upload limit exceeded")
	// ErrUnsupportedMediaType indicates disallowed or mismatched MIME type / magic bytes.
	ErrUnsupportedMediaType = errors.New("evidence: unsupported or unsafe media type")
	// ErrUnsafePath indicates path traversal, symlink, or non-relative path rejection.
	ErrUnsafePath = errors.New("evidence: unsafe path or symlink rejected")
	// ErrStagedArtifactMissing indicates result ingestion referenced an evidence file not staged on server.
	ErrStagedArtifactMissing = errors.New("evidence: declared artifact was not uploaded/staged for this execution")
	// ErrProjectArchived indicates mutations are blocked on an archived project.
	ErrProjectArchived = errors.New("evidence: archived project cannot be modified")
)

// Item mirrors an evidence row in PostgreSQL matching OpenAPI EvidenceItem, plus internal StoragePath.
type Item struct {
	ID                 string    `json:"id"`
	ProjectID          string    `json:"-"`
	ExecutionResultID  string    `json:"execution_result_id"`
	EvidenceType       string    `json:"evidence_type"`
	FileName           string    `json:"file_name"`
	StoragePath        string    `json:"-"`
	MimeType           string    `json:"mime_type"`
	SizeBytes          int64     `json:"size_bytes"`
	SHA256Digest       string    `json:"sha256_digest"`
	RelatedFindingType *string   `json:"related_finding_type"`
	RelatedFindingID   *string   `json:"related_finding_id"`
	CreatedAt          time.Time `json:"created_at"`
}

// StagedBlob describes an uploaded artifact sitting in server-controlled per-execution staging.
type StagedBlob struct {
	ProjectID    string    `json:"project_id"`
	ExecutionID  string    `json:"execution_id"`
	RelativePath string    `json:"relative_path"`
	FileName     string    `json:"file_name"`
	EvidenceType string    `json:"evidence_type"`
	MimeType     string    `json:"mime_type"`
	SizeBytes    int64     `json:"size_bytes"`
	SHA256Digest string    `json:"sha256_digest"`
	StagedAt     time.Time `json:"staged_at"`
}

// StoredBlob describes a content-addressed blob promoted into permanent server storage.
type StoredBlob struct {
	StoragePath  string
	SizeBytes    int64
	SHA256Digest string
}

// OrphanReapReport summarizes cleaned unreferenced blobs, stale staging directories, and stale temp dotfiles.
type OrphanReapReport struct {
	RemovedStagingDirs int
	RemovedBlobs       int
	RemovedTempFiles   int
}
