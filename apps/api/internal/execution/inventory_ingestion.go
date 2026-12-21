package execution

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// WorkerResultSchemaVersionV1_2 is the contract revision for E6-T02b comprehensive discovery.
	WorkerResultSchemaVersionV1_2 = "1.2"

	// MaxInventoryJSONLBytes caps raw and stored inventory JSONL artifacts at 25 MiB.
	MaxInventoryJSONLBytes int64 = 25 << 20
	// MaxInventoryJSONLRecordBytes caps a single JSONL record at 256 KiB.
	MaxInventoryJSONLRecordBytes = 256 << 10
	// DefaultBlobReservationLease bounds how long a RESERVED/PROMOTED lease stays valid before reaper expiry.
	DefaultBlobReservationLease = 2 * time.Minute
	// MaxInventoryWarnings caps warnings[] items in worker-result.v1.2.
	MaxInventoryWarnings = 500
)

var (
	// ErrInventoryIdempotencyConflict signals same generation reused with different exploration_id or payload digest.
	ErrInventoryIdempotencyConflict = errors.New("execution: inventory generation idempotency conflict")
	// ErrInventoryReservationExpired signals the durable blob reservation expired or was revoked before TX-B commit.
	ErrInventoryReservationExpired = errors.New("execution: pending blob reservation expired or invalid")
	// ErrInventoryDigestMismatch signals raw artifact bytes do not match manifest SHA-256 or size_bytes.
	ErrInventoryDigestMismatch = errors.New("execution: inventory artifact digest or size mismatch")
	// ErrInventoryTenantMismatch signals cross-project, cross-target, or cross-exploration binding failure.
	ErrInventoryTenantMismatch = errors.New("execution: inventory project/target/exploration mismatch")
	// ErrInventoryInvalidJSONL signals malformed or contract-violating JSONL inventory content.
	ErrInventoryInvalidJSONL = errors.New("execution: invalid inventory JSONL artifact")

	invHex64Re         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	invRelPathCharsRe  = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)
	invNonWhitespaceRe = regexp.MustCompile(`[^\s]`)

	validExplorationPartialCodes = map[string]struct{}{
		"TOTAL_PAGES_LIMIT":    {},
		"TOTAL_ELEMENTS_LIMIT": {},
		"EXPLORATION_TIMEOUT":  {},
		"INVENTORY_SIZE_LIMIT": {},
		"WORKER_INTERRUPTED":   {},
		"PAGE_LIMIT_REACHED":   {},
	}
	validPagePartialCodes = map[string]struct{}{
		"PAGE_ELEMENTS_LIMIT": {},
		"DOM_SNAPSHOT_LIMIT":  {},
		"AX_TREE_LIMIT":       {},
		"UI_EXPANSION_LIMIT":  {},
	}
	validPageInspectionStatuses = map[string]struct{}{
		"COMPLETED":            {},
		"PARTIAL":              {},
		"INACCESSIBLE":         {},
		"SKIPPED_OUT_OF_SCOPE": {},
	}
	validScopeStatuses = map[string]struct{}{
		"IN_SCOPE":     {},
		"OUT_OF_SCOPE": {},
	}
	validOutOfScopeCodes = map[string]struct{}{
		"HOST_NOT_ALLOWED":      {},
		"PATH_NOT_INCLUDED":     {},
		"PATH_EXCLUDED":         {},
		"NON_HTTP_SCHEME":       {},
		"CROSS_ORIGIN_REDIRECT": {},
		"CROSS_ORIGIN_IFRAME":   {},
	}
	validDiscoveryStatuses = map[string]struct{}{
		"ACTIVE":   {},
		"STALE":    {},
		"ARCHIVED": {},
	}
	validDispositionReasonCodes = map[string]map[string]struct{}{
		"PENDING":       {},
		"HAS_TEST_CASE": {},
		"BLOCKED": {
			"CAPTCHA_BARRIER": {},
			"OTP_BARRIER":     {},
			"AUTH_REQUIRED":   {},
		},
		"INACCESSIBLE": {
			"CROSS_ORIGIN_FRAME": {},
			"NAV_TIMEOUT":        {},
			"ELEMENT_DETACHED":   {},
		},
		"SKIPPED_WITH_REASON": {
			"ELEMENT_DISABLED":   {},
			"ELEMENT_HIDDEN":     {},
			"DESTRUCTIVE_GUARD":  {},
			"GET_MUTATION_GUARD": {},
			"TARGET_POLICY_DENY": {},
			"QA_MANUAL_SKIP":     {},
		},
	}
	validAnchorSources = map[string]struct{}{
		"domain_key":          {},
		"test_id":             {},
		"stable_id":           {},
		"form_name":           {},
		"accessible_name":     {},
		"canonical_href":      {},
		"structural_fallback": {},
	}
	validIdentityConfidences = map[string]struct{}{
		"STABLE":           {},
		"FALLBACK_ORDINAL": {},
		"AMBIGUOUS":        {},
	}
	validDiscoverySources = map[string]struct{}{
		"dom":     {},
		"ax_tree": {},
		"both":    {},
	}
	validInteractionRisks = map[string]struct{}{
		"read_only":              {},
		"safe_ui_expand":         {},
		"form_mutation":          {},
		"destructive":            {},
		"external_nav":           {},
		"auth_barrier":           {},
		"get_mutation_suspected": {},
	}
)

// DiscoveryBudgetStats mirrors $defs/BudgetStats in worker-result.v1_2.schema.json.
type DiscoveryBudgetStats struct {
	PagesVisited          int      `json:"pages_visited"`
	PagesPartial          int      `json:"pages_partial"`
	ElementsDiscovered    int      `json:"elements_discovered"`
	ElementsOutOfScope    int      `json:"elements_out_of_scope"`
	UIExpansionsPerformed int      `json:"ui_expansions_performed"`
	DurationMs            int64    `json:"duration_ms"`
	LimitsHit             []string `json:"limits_hit"`
}

// DiscoveryMetadata mirrors $defs/DiscoveryMetadata in worker-result.v1_2.schema.json.
type DiscoveryMetadata struct {
	ProjectID           string               `json:"project_id"`
	TargetID            string               `json:"target_id"`
	ExplorationID       string               `json:"exploration_id"`
	InventoryGeneration int64                `json:"inventory_generation"`
	DiscoveryMode       string               `json:"discovery_mode"`
	AuthContext         string               `json:"auth_context"`
	BudgetStats         DiscoveryBudgetStats `json:"budget_stats"`
}

// InventoryArtifactManifest mirrors $defs/InventoryArtifactManifest in worker-result.v1_2.schema.json.
type InventoryArtifactManifest struct {
	SchemaVersion string `json:"schema_version"`
	EvidenceType  string `json:"evidence_type"`
	RelativePath  string `json:"relative_path"`
	SHA256Digest  string `json:"sha256_digest"`
	SizeBytes     int64  `json:"size_bytes"`
	MimeType      string `json:"mime_type"`
	PagesCount    int    `json:"pages_count"`
	ElementsCount int    `json:"elements_count"`
}

// WorkerResultV1_2 mirrors packages/contracts/schemas/worker-result.v1_2.schema.json.
type WorkerResultV1_2 struct {
	SchemaVersion         string                    `json:"schema_version"`
	ExecutionID           string                    `json:"execution_id"`
	Outcome               string                    `json:"outcome"`
	BlockedReason         *string                   `json:"blocked_reason,omitempty"`
	DurationMs            int64                     `json:"duration_ms"`
	Metrics               map[string]any            `json:"metrics"`
	Items                 []json.RawMessage         `json:"items"`
	Artifacts             []WorkerArtifactSpec      `json:"artifacts"`
	DiscoveryMetadata     DiscoveryMetadata         `json:"discovery_metadata"`
	InventoryArtifact     InventoryArtifactManifest `json:"inventory_artifact"`
	IsPartial             bool                      `json:"is_partial"`
	PartialReasonCode     *string                   `json:"partial_reason_code"`
	PartialReasonDetail   *string                   `json:"partial_reason_detail"`
	Warnings              []string                  `json:"warnings"`
	FailureClassification *string                   `json:"failure_classification,omitempty"`
	ErrorDetail           *string                   `json:"error_detail,omitempty"`
}

type inventoryManifestHeader struct {
	RecordType          string `json:"record_type"`
	SchemaVersion       string `json:"schema_version"`
	ExecutionID         string `json:"execution_id"`
	ProjectID           string `json:"project_id"`
	TargetID            string `json:"target_id"`
	ExplorationID       string `json:"exploration_id"`
	InventoryGeneration int64  `json:"inventory_generation"`
	PagesCount          int    `json:"pages_count"`
	ElementsCount       int    `json:"elements_count"`
}

type inventoryPageRecord struct {
	RecordType          string  `json:"record_type"`
	CanonicalURL        string  `json:"canonical_url"`
	RawURLRedacted      string  `json:"raw_url_redacted"`
	StateHash           string  `json:"state_hash"`
	AuthContext         string  `json:"auth_context"`
	PageTitle           string  `json:"page_title"`
	HTTPStatus          *int    `json:"http_status"`
	InspectionStatus    string  `json:"inspection_status"`
	ScopeStatus         string  `json:"scope_status"`
	OutOfScopeReasonCod *string `json:"out_of_scope_reason_code"`
	OutOfScopeReason    *string `json:"out_of_scope_reason"`
	DiscoveryStatus     string  `json:"discovery_status"`
	IsPartial           bool    `json:"is_partial"`
	PartialReasonCode   *string `json:"partial_reason_code"`
	PartialReasonDetail *string `json:"partial_reason_detail"`
}

type inventoryElementRecord struct {
	RecordType              string   `json:"record_type"`
	ElementUID              string   `json:"element_uid"`
	PageCanonicalURL        string   `json:"page_canonical_url"`
	PageStateHash           string   `json:"page_state_hash"`
	ElementType             string   `json:"element_type"`
	AccessibleName          string   `json:"accessible_name"`
	LocatorStrategy         string   `json:"locator_strategy"`
	LocatorFallbacks        []string `json:"locator_fallbacks"`
	AnchorSource            string   `json:"anchor_source"`
	IdentityConfidence      string   `json:"identity_confidence"`
	DiscoverySource         string   `json:"discovery_source"`
	ParentComponent         string   `json:"parent_component"`
	FramePath               string   `json:"frame_path"`
	ShadowHostChain         string   `json:"shadow_host_chain"`
	AuthContext             string   `json:"auth_context"`
	AssociatedJourney       string   `json:"associated_journey"`
	IsVisible               bool     `json:"is_visible"`
	IsEnabled               bool     `json:"is_enabled"`
	InteractionRisk         string   `json:"interaction_risk"`
	ScopeStatus             string   `json:"scope_status"`
	OutOfScopeReasonCode    *string  `json:"out_of_scope_reason_code"`
	OutOfScopeReason        *string  `json:"out_of_scope_reason"`
	DiscoveryStatus         string   `json:"discovery_status"`
	DispositionStatus       string   `json:"disposition_status"`
	DispositionReasonCode   *string  `json:"disposition_reason_code"`
	DispositionReasonDetail *string  `json:"disposition_reason_detail"`
}

// InventoryIngestInput binds a worker-result.v1.2 payload and raw JSONL stream to DB ownership context.
type InventoryIngestInput struct {
	ProjectID         string
	TargetID          string
	ExplorationID     string
	ExecutionJobID    string
	ExecutionResultID string
	AttemptNumber     int
	Result            WorkerResultV1_2
	ArtifactReader    io.Reader
	LeaseDuration     time.Duration
}

// InventoryIngestOutput reports the durable outcome of an inventory ingestion attempt.
type InventoryIngestOutput struct {
	Status                     string `json:"status"` // ACCEPTED, IDEMPOTENT_RETRY, HISTORICAL_ONLY
	Idempotent                 bool   `json:"idempotent"`
	HistoricalOnly             bool   `json:"historical_only"`
	ReceiptID                  string `json:"receipt_id"`
	EvidenceID                 string `json:"evidence_id"`
	ReservationID              string `json:"reservation_id"`
	WorkerRawDigest            string `json:"worker_raw_digest"`
	ServerReceivedRawDigest    string `json:"server_received_raw_digest"`
	ServerStoredRedactedDigest string `json:"server_stored_redacted_digest"`
	StoragePath                string `json:"storage_path"`
	PagesUpserted              int    `json:"pages_upserted"`
	ElementsUpserted           int    `json:"elements_upserted"`
	ElementsMarkedStale        int    `json:"elements_marked_stale"`
}

// InventoryIngestor orchestrates E6-T02b-B3 ingestion using E5-T04 BlobStore and A4.4/A4.5 DB locks.
type InventoryIngestor struct {
	db        *sql.DB
	blobStore evidence.BlobStore
	audit     AuditRecorder
	nowFn     func() time.Time

	// Test-only hooks to deterministically inject failures between stages without altering production flow.
	afterPromoteHook   func(ctx context.Context, reservationID, storagePath string) error
	beforeTXCommitHook func(ctx context.Context, tx *sql.Tx) error
}

// NewInventoryIngestor constructs a fail-closed InventoryIngestor.
func NewInventoryIngestor(db *sql.DB, store evidence.BlobStore, audit AuditRecorder) (*InventoryIngestor, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	if store == nil {
		return nil, fmt.Errorf("%w: blob store is required", ErrValidation)
	}
	return &InventoryIngestor{
		db:        db,
		blobStore: store,
		audit:     audit,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}, nil
}

// ParseWorkerResultV1_2 strictly validates ONLY schema_version="1.2" payloads (no fallback to 1.0/1.1).
func ParseWorkerResultV1_2(r io.Reader, maxBytes int64) (WorkerResultV1_2, error) {
	if r == nil {
		return WorkerResultV1_2{}, fmt.Errorf("%w: empty worker-result v1.2 body", ErrInvalidResultPayload)
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResultPayloadBytes
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return WorkerResultV1_2{}, fmt.Errorf("%w: read worker-result v1.2: %v", ErrInvalidResultPayload, err)
	}
	if int64(len(raw)) > maxBytes {
		return WorkerResultV1_2{}, fmt.Errorf("%w: worker-result v1.2 exceeds %d bytes", ErrInvalidResultPayload, maxBytes)
	}
	if !utf8.Valid(raw) {
		return WorkerResultV1_2{}, fmt.Errorf("%w: worker-result v1.2 is not valid UTF-8", ErrInvalidResultPayload)
	}

	var parsed WorkerResultV1_2
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return WorkerResultV1_2{}, fmt.Errorf("%w: decode worker-result v1.2: %v", ErrInvalidResultPayload, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return WorkerResultV1_2{}, fmt.Errorf("%w: trailing data in worker-result v1.2", ErrInvalidResultPayload)
	}

	if parsed.SchemaVersion != WorkerResultSchemaVersionV1_2 {
		return WorkerResultV1_2{}, fmt.Errorf("%w: unsupported schema_version %q (expected %q)", ErrInvalidResultPayload, parsed.SchemaVersion, WorkerResultSchemaVersionV1_2)
	}
	if _, ok := project.NormalizeUUID(parsed.ExecutionID); !ok {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid execution_id", ErrInvalidResultPayload)
	}
	switch parsed.Outcome {
	case "Passed", "Failed", "Skipped", "Error", "Blocked":
	default:
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid outcome %q", ErrInvalidResultPayload, parsed.Outcome)
	}
	if parsed.DurationMs < 0 {
		return WorkerResultV1_2{}, fmt.Errorf("%w: negative duration_ms", ErrInvalidResultPayload)
	}
	if len(parsed.Warnings) > MaxInventoryWarnings {
		return WorkerResultV1_2{}, fmt.Errorf("%w: warnings exceeds %d items", ErrInvalidResultPayload, MaxInventoryWarnings)
	}
	if parsed.Metrics == nil {
		return WorkerResultV1_2{}, fmt.Errorf("%w: metrics object is required", ErrInvalidResultPayload)
	}
	if parsed.Items == nil || parsed.Artifacts == nil {
		return WorkerResultV1_2{}, fmt.Errorf("%w: items and artifacts arrays are required", ErrInvalidResultPayload)
	}

	dm := parsed.DiscoveryMetadata
	if _, ok := project.NormalizeUUID(dm.ProjectID); !ok {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid discovery_metadata.project_id", ErrInvalidResultPayload)
	}
	if _, ok := project.NormalizeUUID(dm.TargetID); !ok {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid discovery_metadata.target_id", ErrInvalidResultPayload)
	}
	if _, ok := project.NormalizeUUID(dm.ExplorationID); !ok {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid discovery_metadata.exploration_id", ErrInvalidResultPayload)
	}
	if dm.InventoryGeneration < 1 {
		return WorkerResultV1_2{}, fmt.Errorf("%w: discovery_metadata.inventory_generation must be >= 1", ErrInvalidResultPayload)
	}
	if dm.DiscoveryMode != "comprehensive_dom_ax" {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid discovery_metadata.discovery_mode %q", ErrInvalidResultPayload, dm.DiscoveryMode)
	}
	if !invNonWhitespaceRe.MatchString(dm.AuthContext) || len(dm.AuthContext) > 64 {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid discovery_metadata.auth_context", ErrInvalidResultPayload)
	}

	ia := parsed.InventoryArtifact
	if ia.SchemaVersion != WorkerResultSchemaVersionV1_2 {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid inventory_artifact.schema_version %q", ErrInvalidResultPayload, ia.SchemaVersion)
	}
	if ia.EvidenceType != evidence.TypeExplorationLog {
		return WorkerResultV1_2{}, fmt.Errorf("%w: inventory_artifact.evidence_type must be %q", ErrInvalidResultPayload, evidence.TypeExplorationLog)
	}
	if !isSafeInventoryRelPath(ia.RelativePath) {
		return WorkerResultV1_2{}, fmt.Errorf("%w: unsafe inventory_artifact.relative_path", ErrInvalidResultPayload)
	}
	if !invHex64Re.MatchString(ia.SHA256Digest) {
		return WorkerResultV1_2{}, fmt.Errorf("%w: invalid inventory_artifact.sha256_digest", ErrInvalidResultPayload)
	}
	if ia.SizeBytes < 1 || ia.SizeBytes > MaxInventoryJSONLBytes {
		return WorkerResultV1_2{}, fmt.Errorf("%w: inventory_artifact.size_bytes out of bounds", ErrInvalidResultPayload)
	}
	if ia.MimeType != "application/x-ndjson" {
		return WorkerResultV1_2{}, fmt.Errorf("%w: inventory_artifact.mime_type must be application/x-ndjson", ErrInvalidResultPayload)
	}
	if ia.PagesCount < 0 || ia.ElementsCount < 0 {
		return WorkerResultV1_2{}, fmt.Errorf("%w: negative inventory_artifact counts", ErrInvalidResultPayload)
	}

	if err := validatePartialTuple(parsed.IsPartial, parsed.PartialReasonCode, parsed.PartialReasonDetail, validExplorationPartialCodes); err != nil {
		return WorkerResultV1_2{}, fmt.Errorf("%w: %v", ErrInvalidResultPayload, err)
	}
	return parsed, nil
}

func isSafeInventoryRelPath(p string) bool {
	return p != "" && !strings.HasPrefix(p, "/") && !strings.Contains(p, "..") && invRelPathCharsRe.MatchString(p)
}

func validatePartialTuple(isPartial bool, code, detail *string, allowed map[string]struct{}) error {
	if !isPartial {
		if code != nil || detail != nil {
			return fmt.Errorf("non-partial state must have null partial_reason_code and partial_reason_detail")
		}
		return nil
	}
	if code == nil || detail == nil {
		return fmt.Errorf("partial state requires non-null partial_reason_code and partial_reason_detail")
	}
	if _, ok := allowed[*code]; !ok {
		return fmt.Errorf("invalid partial_reason_code %q", *code)
	}
	if !invNonWhitespaceRe.MatchString(*detail) {
		return fmt.Errorf("partial_reason_detail must not be empty or whitespace-only")
	}
	return nil
}

func computeInventoryIdempotencyKey(projectID, targetID, explorationID string, generation int64, attempt int, rawDigest string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%d|%d|%s", projectID, targetID, explorationID, generation, attempt, rawDigest)
	return hex.EncodeToString(h.Sum(nil))
}

func (ing *InventoryIngestor) recordRejectionAudit(ctx context.Context, projectID, jobID, reason string, extra map[string]any) {
	if ing.audit == nil {
		return
	}
	projNorm, ok := project.NormalizeUUID(projectID)
	if !ok {
		return
	}
	jobNorm, ok := project.NormalizeUUID(jobID)
	if !ok {
		return
	}
	meta := map[string]any{"reason": reason}
	for k, v := range extra {
		meta[k] = v
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultTxTimeout)
	defer cancel()
	tx, err := ing.db.BeginTx(auditCtx, nil)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := ing.audit.RecordTx(auditCtx, tx, auditlog.EntryInput{
		EventType:  "execution.evidence_rejected",
		EntityType: "execution_jobs",
		EntityID:   jobNorm,
		ProjectID:  &projNorm,
		Metadata:   meta,
	}); err == nil {
		_ = tx.Commit()
	}
}

func (ing *InventoryIngestor) lookupExistingReceipt(
	ctx context.Context,
	projID, targetID, expID string,
	generation int64,
	workerRawDigest, serverReceivedRawDigest string,
) (InventoryIngestOutput, bool, error) {
	var existReceiptID, existExpID, existRawDigest, existRedactedDigest, existEvidenceID, existStoragePath string
	err := ing.db.QueryRowContext(ctx, `
		SELECT r.id::text, r.exploration_id::text, r.worker_raw_digest, r.server_stored_redacted_digest,
		       r.evidence_id::text, e.storage_path
		  FROM exploration_inventory_receipts r
		  JOIN evidence e ON e.id = r.evidence_id AND e.project_id = r.project_id
		 WHERE r.project_id = $1::uuid AND r.target_id = $2::uuid AND r.inventory_generation = $3`,
		projID, targetID, generation,
	).Scan(&existReceiptID, &existExpID, &existRawDigest, &existRedactedDigest, &existEvidenceID, &existStoragePath)
	if errors.Is(err, sql.ErrNoRows) {
		return InventoryIngestOutput{}, false, nil
	}
	if err != nil {
		return InventoryIngestOutput{}, false, err
	}
	if strings.EqualFold(existExpID, expID) && strings.EqualFold(existRawDigest, serverReceivedRawDigest) {
		return InventoryIngestOutput{
			Status:                     "IDEMPOTENT_RETRY",
			Idempotent:                 true,
			ReceiptID:                  existReceiptID,
			EvidenceID:                 existEvidenceID,
			WorkerRawDigest:            workerRawDigest,
			ServerReceivedRawDigest:    serverReceivedRawDigest,
			ServerStoredRedactedDigest: existRedactedDigest,
			StoragePath:                existStoragePath,
		}, true, nil
	}
	return InventoryIngestOutput{}, true, fmt.Errorf("%w: generation %d already committed with different exploration or digest", ErrInventoryIdempotencyConflict, generation)
}

func (ing *InventoryIngestor) releaseReservationBestEffort(ctx context.Context, reservationID string) {
	if reservationID == "" {
		return
	}
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultTxTimeout)
	defer cancel()
	_, _ = ing.db.ExecContext(relCtx, `
		UPDATE pending_blob_reservations
		   SET status = 'RELEASED', updated_at = NOW()
		 WHERE id = $1::uuid AND status IN ('RESERVED', 'PROMOTED')`, reservationID)
}

// Ingest executes the full A4.4/A4.5 comprehensive discovery ingestion lifecycle:
//  1. Verify tenant/target/exploration/execution bindings & contract 1.2 invariants.
//  2. Compute server_received_raw_digest + size_bytes and verify against manifest BEFORE staging.
//  3. Stage via evidence.BlobStore (validates & scrubs JSONL, computes server_stored_redacted_digest).
//  4. Insert durable pending_blob_reservations row (RESERVED, leased).
//  5. Promote + OpenVerified (verifies actual stored SHA-256 and size from disk).
//  6. Transition reservation to PROMOTED (verifying lease not expired).
//  7. Parse and strictly validate JSONL records from the verified redacted stream.
//  8. Single atomic TX-B locking reservation -> target -> exploration, enforcing receipt uniqueness,
//     idempotency vs conflict, target generation authority, page-local STALE reconciliation,
//     evidence insert, receipt insert, and reservation COMMITTED.
func (ing *InventoryIngestor) Ingest(ctx context.Context, in InventoryIngestInput) (InventoryIngestOutput, error) {
	projID, okP := project.NormalizeUUID(in.ProjectID)
	targetID, okT := project.NormalizeUUID(in.TargetID)
	expID, okE := project.NormalizeUUID(in.ExplorationID)
	jobID, okJ := project.NormalizeUUID(in.ExecutionJobID)
	resID, okR := project.NormalizeUUID(in.ExecutionResultID)
	if !okP || !okT || !okE || !okJ || !okR {
		return InventoryIngestOutput{}, fmt.Errorf("%w: invalid UUID binding", ErrInventoryTenantMismatch)
	}
	if in.AttemptNumber < 1 || in.AttemptNumber > 2 {
		return InventoryIngestOutput{}, fmt.Errorf("%w: attempt_number must be 1 or 2", ErrValidation)
	}
	if in.ArtifactReader == nil {
		return InventoryIngestOutput{}, fmt.Errorf("%w: missing inventory artifact stream", ErrInventoryInvalidJSONL)
	}

	dm := in.Result.DiscoveryMetadata
	ia := in.Result.InventoryArtifact
	if in.Result.SchemaVersion != WorkerResultSchemaVersionV1_2 {
		return InventoryIngestOutput{}, fmt.Errorf("%w: expected schema_version 1.2", ErrInvalidResultPayload)
	}
	if !strings.EqualFold(dm.ProjectID, projID) ||
		!strings.EqualFold(dm.TargetID, targetID) ||
		!strings.EqualFold(dm.ExplorationID, expID) ||
		!strings.EqualFold(in.Result.ExecutionID, jobID) {
		ing.recordRejectionAudit(ctx, projID, jobID, "tenant_or_target_mismatch", map[string]any{
			"exploration_id": expID,
		})
		return InventoryIngestOutput{}, fmt.Errorf("%w: manifest binding does not match request context", ErrInventoryTenantMismatch)
	}
	if ia.SizeBytes < 1 || ia.SizeBytes > MaxInventoryJSONLBytes {
		return InventoryIngestOutput{}, fmt.Errorf("%w: size_bytes out of bounds", ErrInventoryDigestMismatch)
	}

	// Step 2: Buffer bounded raw bytes (<= 25 MiB) to verify exact raw digest and size before staging.
	rawBytes, err := io.ReadAll(io.LimitReader(in.ArtifactReader, MaxInventoryJSONLBytes+1))
	if err != nil {
		ing.recordRejectionAudit(ctx, projID, jobID, "artifact_read_error", nil)
		return InventoryIngestOutput{}, fmt.Errorf("%w: read raw artifact: %v", ErrInventoryInvalidJSONL, err)
	}
	if int64(len(rawBytes)) > MaxInventoryJSONLBytes || int64(len(rawBytes)) != ia.SizeBytes {
		ing.recordRejectionAudit(ctx, projID, jobID, "artifact_size_mismatch", map[string]any{
			"expected_bytes": ia.SizeBytes,
			"actual_bytes":   len(rawBytes),
		})
		return InventoryIngestOutput{}, fmt.Errorf("%w: expected %d bytes, received %d", ErrInventoryDigestMismatch, ia.SizeBytes, len(rawBytes))
	}
	rawSum := sha256.Sum256(rawBytes)
	serverReceivedRawDigest := hex.EncodeToString(rawSum[:])
	if !strings.EqualFold(serverReceivedRawDigest, ia.SHA256Digest) {
		ing.recordRejectionAudit(ctx, projID, jobID, "artifact_digest_mismatch", map[string]any{
			"expected_sha256": ia.SHA256Digest,
			"actual_sha256":   serverReceivedRawDigest,
		})
		return InventoryIngestOutput{}, fmt.Errorf("%w: expected sha256 %s, got %s", ErrInventoryDigestMismatch, ia.SHA256Digest, serverReceivedRawDigest)
	}

	// Fast idempotency / conflict check before staging (handles retries after concurrent winner moved staged file).
	if out, found, lErr := ing.lookupExistingReceipt(ctx, projID, targetID, expID, dm.InventoryGeneration, ia.SHA256Digest, serverReceivedRawDigest); lErr != nil {
		ing.recordRejectionAudit(ctx, projID, jobID, "idempotency_conflict", map[string]any{"generation": dm.InventoryGeneration})
		return InventoryIngestOutput{}, lErr
	} else if found {
		return out, nil
	}

	// Step 3: Stage artifact through E5-T04 BlobStore (scrubs JSONL & produces server_stored_redacted_digest).
	staged, err := ing.blobStore.Stage(
		ctx,
		projID,
		jobID,
		ia.RelativePath,
		evidence.TypeExplorationLog,
		"application/x-ndjson",
		serverReceivedRawDigest,
		MaxInventoryJSONLBytes,
		bytes.NewReader(rawBytes),
	)
	if err != nil {
		if out, found, lErr := ing.lookupExistingReceipt(ctx, projID, targetID, expID, dm.InventoryGeneration, ia.SHA256Digest, serverReceivedRawDigest); lErr == nil && found {
			return out, nil
		}
		ing.recordRejectionAudit(ctx, projID, jobID, "artifact_stage_failed", map[string]any{
			"error": classifyEvidenceError(err),
		})
		return InventoryIngestOutput{}, err
	}

	storagePath := fmt.Sprintf("blobs/%s/%s/%s", projID, staged.SHA256Digest[:2], staged.SHA256Digest)
	idempKey := computeInventoryIdempotencyKey(projID, targetID, expID, dm.InventoryGeneration, in.AttemptNumber, serverReceivedRawDigest)
	leaseDur := in.LeaseDuration
	if leaseDur <= 0 {
		leaseDur = DefaultBlobReservationLease
	}

	// Step 4: Create durable RESERVED lease in PostgreSQL before promoting blob to permanent storage.
	var reservationID string
	err = ing.db.QueryRowContext(ctx, `
		INSERT INTO pending_blob_reservations (
			project_id, execution_job_id, attempt_number, storage_path,
			sha256_digest, idempotency_key, status, lease_expires_at
		) VALUES (
			$1::uuid, $2::uuid, $3, $4,
			$5, $6, 'RESERVED', NOW() + ($7::bigint * INTERVAL '1 millisecond')
		)
		ON CONFLICT (project_id, storage_path, idempotency_key) DO UPDATE
		   SET updated_at = NOW()
		RETURNING id::text`,
		projID, jobID, in.AttemptNumber, storagePath,
		staged.SHA256Digest, idempKey, leaseDur.Milliseconds(),
	).Scan(&reservationID)
	if err != nil {
		ing.recordRejectionAudit(ctx, projID, jobID, "reservation_failed", nil)
		return InventoryIngestOutput{}, fmt.Errorf("create pending blob reservation: %w", err)
	}

	// Check if an earlier attempt with this exact reservation already committed.
	var curResStatus string
	if err := ing.db.QueryRowContext(ctx,
		`SELECT status FROM pending_blob_reservations WHERE id = $1::uuid`, reservationID,
	).Scan(&curResStatus); err != nil {
		return InventoryIngestOutput{}, err
	}
	if curResStatus == "EXPIRED" {
		ing.recordRejectionAudit(ctx, projID, jobID, "reservation_expired", map[string]any{"reservation_id": reservationID})
		return InventoryIngestOutput{}, fmt.Errorf("%w: reservation %s is EXPIRED", ErrInventoryReservationExpired, reservationID)
	}

	// Step 5: Promote staged blob to permanent content-addressed storage and verify via OpenVerified.
	promoted, err := ing.blobStore.Promote(ctx, projID, jobID, ia.RelativePath, staged.SHA256Digest)
	if err != nil {
		// If a concurrent attempt already promoted this exact content-addressed digest, verify it via OpenVerified
		// and continue into TX-B so PostgreSQL FOR UPDATE serializes receipt issuance deterministically.
		if rcCheck, sizeCheck, openErr := ing.blobStore.OpenVerified(ctx, storagePath, staged.SHA256Digest); openErr == nil {
			_ = rcCheck.Close()
			promoted = evidence.StoredBlob{
				StoragePath:  storagePath,
				SizeBytes:    sizeCheck,
				SHA256Digest: staged.SHA256Digest,
			}
			err = nil
		}
	}
	if err != nil {
		ing.releaseReservationBestEffort(ctx, reservationID)
		if out, found, lErr := ing.lookupExistingReceipt(ctx, projID, targetID, expID, dm.InventoryGeneration, ia.SHA256Digest, serverReceivedRawDigest); lErr == nil && found {
			out.ReservationID = reservationID
			return out, nil
		} else if lErr != nil {
			return InventoryIngestOutput{}, lErr
		}
		ing.recordRejectionAudit(ctx, projID, jobID, "artifact_promote_failed", map[string]any{
			"error": classifyEvidenceError(err),
		})
		return InventoryIngestOutput{}, err
	}

	verifiedRC, verifiedSize, err := ing.blobStore.OpenVerified(ctx, promoted.StoragePath, staged.SHA256Digest)
	if err != nil {
		ing.releaseReservationBestEffort(ctx, reservationID)
		ing.recordRejectionAudit(ctx, projID, jobID, "artifact_open_verified_failed", map[string]any{
			"error": classifyEvidenceError(err),
		})
		return InventoryIngestOutput{}, err
	}
	verifiedBytes, readErr := io.ReadAll(io.LimitReader(verifiedRC, MaxInventoryJSONLBytes+1))
	_ = verifiedRC.Close()
	if readErr != nil || int64(len(verifiedBytes)) != verifiedSize || int64(len(verifiedBytes)) > MaxInventoryJSONLBytes {
		ing.releaseReservationBestEffort(ctx, reservationID)
		return InventoryIngestOutput{}, fmt.Errorf("%w: failed reading verified blob", ErrInventoryDigestMismatch)
	}

	if ing.afterPromoteHook != nil {
		if err := ing.afterPromoteHook(ctx, reservationID, promoted.StoragePath); err != nil {
			ing.recordRejectionAudit(ctx, projID, jobID, "after_promote_hook_failed", nil)
			return InventoryIngestOutput{}, err
		}
	}

	// Step 6: Advance reservation from RESERVED -> PROMOTED only while lease is still active (never revive EXPIRED).
	if curResStatus != "COMMITTED" {
		tag, err := ing.db.ExecContext(ctx, `
			UPDATE pending_blob_reservations
			   SET status = 'PROMOTED', updated_at = NOW()
			 WHERE id = $1::uuid
			   AND status IN ('RESERVED', 'PROMOTED')
			   AND lease_expires_at > NOW()`, reservationID)
		if err != nil {
			return InventoryIngestOutput{}, err
		}
		if rows, _ := tag.RowsAffected(); rows == 0 {
			if out, found, lErr := ing.lookupExistingReceipt(ctx, projID, targetID, expID, dm.InventoryGeneration, ia.SHA256Digest, serverReceivedRawDigest); lErr == nil && found {
				out.ReservationID = reservationID
				return out, nil
			} else if lErr != nil {
				return InventoryIngestOutput{}, lErr
			}
			ing.recordRejectionAudit(ctx, projID, jobID, "reservation_expired_before_promote_ack", map[string]any{"reservation_id": reservationID})
			return InventoryIngestOutput{}, fmt.Errorf("%w: reservation %s expired or transitioned concurrently", ErrInventoryReservationExpired, reservationID)
		}
	}

	// Step 7: Parse and strictly validate JSONL records from verified redacted stream.
	header, pages, elements, err := parseAndValidateInventoryJSONL(
		bytes.NewReader(verifiedBytes),
		jobID, projID, targetID, expID, dm.InventoryGeneration,
		ia.PagesCount, ia.ElementsCount,
	)
	if err != nil {
		ing.releaseReservationBestEffort(ctx, reservationID)
		ing.recordRejectionAudit(ctx, projID, jobID, "invalid_jsonl_inventory", map[string]any{
			"error": err.Error(),
		})
		return InventoryIngestOutput{}, err
	}
	_ = header

	// Step 8: Single atomic TX-B commit enforcing A4.4/A4.5 lock order and invariants.
	tx, err := ing.db.BeginTx(ctx, nil)
	if err != nil {
		return InventoryIngestOutput{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Lock 1: pending_blob_reservations FOR UPDATE.
	var txResStatus string
	var txResLeaseValid bool
	if err := tx.QueryRowContext(ctx, `
		SELECT status, (lease_expires_at > NOW())
		  FROM pending_blob_reservations
		 WHERE id = $1::uuid
		 FOR UPDATE`, reservationID,
	).Scan(&txResStatus, &txResLeaseValid); err != nil {
		return InventoryIngestOutput{}, fmt.Errorf("%w: lock reservation: %v", ErrInventoryReservationExpired, err)
	}

	// Lock 2: project_targets FOR UPDATE (authoritative generation fence).
	var lastAcceptedGen int64
	if err := tx.QueryRowContext(ctx, `
		SELECT last_accepted_inventory_generation
		  FROM project_targets
		 WHERE id = $1::uuid AND project_id = $2::uuid
		 FOR UPDATE`, targetID, projID,
	).Scan(&lastAcceptedGen); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return InventoryIngestOutput{}, fmt.Errorf("%w: target %s not in project %s", ErrInventoryTenantMismatch, targetID, projID)
		}
		return InventoryIngestOutput{}, err
	}

	// Lock 3: explorations FOR UPDATE.
	var dbExpGen int64
	if err := tx.QueryRowContext(ctx, `
		SELECT inventory_generation
		  FROM explorations
		 WHERE id = $1::uuid AND project_id = $2::uuid AND target_id = $3::uuid
		 FOR UPDATE`, expID, projID, targetID,
	).Scan(&dbExpGen); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return InventoryIngestOutput{}, fmt.Errorf("%w: exploration %s not bound to target %s in project %s", ErrInventoryTenantMismatch, expID, targetID, projID)
		}
		return InventoryIngestOutput{}, err
	}
	if dbExpGen != dm.InventoryGeneration {
		return InventoryIngestOutput{}, fmt.Errorf("%w: exploration generation mismatch (db=%d, manifest=%d)", ErrInventoryTenantMismatch, dbExpGen, dm.InventoryGeneration)
	}

	// Check existing final receipt for (project_id, target_id, inventory_generation).
	var existReceiptID, existExpID, existRawDigest, existRedactedDigest, existEvidenceID string
	err = tx.QueryRowContext(ctx, `
		SELECT id::text, exploration_id::text, worker_raw_digest, server_stored_redacted_digest, evidence_id::text
		  FROM exploration_inventory_receipts
		 WHERE project_id = $1::uuid AND target_id = $2::uuid AND inventory_generation = $3`,
		projID, targetID, dm.InventoryGeneration,
	).Scan(&existReceiptID, &existExpID, &existRawDigest, &existRedactedDigest, &existEvidenceID)
	if err == nil {
		if strings.EqualFold(existExpID, expID) && strings.EqualFold(existRawDigest, serverReceivedRawDigest) {
			if txResStatus != "COMMITTED" {
				_, _ = tx.ExecContext(ctx, `
					UPDATE pending_blob_reservations
					   SET status = 'RELEASED', updated_at = NOW()
					 WHERE id = $1::uuid AND status IN ('RESERVED', 'PROMOTED')`, reservationID)
			}
			if err := tx.Commit(); err != nil {
				return InventoryIngestOutput{}, err
			}
			return InventoryIngestOutput{
				Status:                     "IDEMPOTENT_RETRY",
				Idempotent:                 true,
				ReceiptID:                  existReceiptID,
				EvidenceID:                 existEvidenceID,
				ReservationID:              reservationID,
				WorkerRawDigest:            ia.SHA256Digest,
				ServerReceivedRawDigest:    serverReceivedRawDigest,
				ServerStoredRedactedDigest: existRedactedDigest,
				StoragePath:                promoted.StoragePath,
			}, nil
		}
		ing.recordRejectionAudit(ctx, projID, jobID, "idempotency_conflict", map[string]any{
			"generation":              dm.InventoryGeneration,
			"existing_exploration_id": existExpID,
		})
		return InventoryIngestOutput{}, fmt.Errorf("%w: generation %d already committed with different exploration or digest", ErrInventoryIdempotencyConflict, dm.InventoryGeneration)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return InventoryIngestOutput{}, err
	}

	// No existing receipt: reservation MUST be PROMOTED and unexpired before committing evidence + receipt.
	if txResStatus != "PROMOTED" || !txResLeaseValid {
		ing.recordRejectionAudit(ctx, projID, jobID, "reservation_expired_in_tx", map[string]any{
			"reservation_id": reservationID,
			"status":         txResStatus,
		})
		return InventoryIngestOutput{}, fmt.Errorf("%w: status=%s lease_valid=%t", ErrInventoryReservationExpired, txResStatus, txResLeaseValid)
	}

	// Ensure execution_result_id belongs to this exact project and execution_job.
	var chkResultJobID string
	if err := tx.QueryRowContext(ctx, `
		SELECT execution_job_id::text
		  FROM execution_results
		 WHERE id = $1::uuid AND project_id = $2::uuid`, resID, projID,
	).Scan(&chkResultJobID); err != nil {
		return InventoryIngestOutput{}, fmt.Errorf("%w: execution_result %s not found in project %s", ErrInventoryTenantMismatch, resID, projID)
	}
	if !strings.EqualFold(chkResultJobID, jobID) {
		return InventoryIngestOutput{}, fmt.Errorf("%w: execution_result %s belongs to job %s, expected %s", ErrInventoryTenantMismatch, resID, chkResultJobID, jobID)
	}

	// Insert evidence row bound to promoted storage_path + server_stored_redacted_digest.
	var evidenceID string
	fileName := path.Base(ia.RelativePath)
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO evidence (
			project_id, execution_result_id, evidence_type, file_name,
			storage_path, mime_type, size_bytes, sha256_digest
		) VALUES (
			$1::uuid, $2::uuid, $3, $4,
			$5, 'application/x-ndjson', $6, $7
		)
		RETURNING id::text`,
		projID, resID, evidence.TypeExplorationLog, fileName,
		promoted.StoragePath, verifiedSize, staged.SHA256Digest,
	).Scan(&evidenceID); err != nil {
		return InventoryIngestOutput{}, fmt.Errorf("insert inventory evidence: %w", err)
	}

	historicalOnly := dm.InventoryGeneration < lastAcceptedGen
	pagesUpserted := 0
	elementsUpserted := 0
	elementsStale := 0

	if !historicalOnly {
		// Upsert discovered_pages and collect page IDs + completed in-scope pages eligible for local STALE reconciliation.
		pageIDByKey := make(map[string]string, len(pages))
		completedInScopePageIDs := make([]string, 0, len(pages))
		for _, p := range pages {
			var pageID string
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO discovered_pages (
					project_id, target_id, first_exploration_id, last_exploration_id,
					canonical_url, raw_url_redacted, state_hash, auth_context,
					page_title, http_status, inspection_status, scope_status,
					out_of_scope_reason_code, out_of_scope_reason, discovery_status,
					is_partial, partial_reason_code, partial_reason_detail,
					last_accepted_generation, last_seen_at, updated_at
				) VALUES (
					$1::uuid, $2::uuid, $3::uuid, $3::uuid,
					$4, $5, $6, $7,
					$8, $9, $10, $11,
					$12, $13, 'ACTIVE',
					$14, $15, $16,
					$17, NOW(), NOW()
				)
				ON CONFLICT (project_id, target_id, canonical_url, state_hash, auth_context) DO UPDATE SET
					last_exploration_id = EXCLUDED.last_exploration_id,
					raw_url_redacted = EXCLUDED.raw_url_redacted,
					page_title = EXCLUDED.page_title,
					http_status = EXCLUDED.http_status,
					inspection_status = EXCLUDED.inspection_status,
					scope_status = EXCLUDED.scope_status,
					out_of_scope_reason_code = EXCLUDED.out_of_scope_reason_code,
					out_of_scope_reason = EXCLUDED.out_of_scope_reason,
					discovery_status = 'ACTIVE',
					is_partial = EXCLUDED.is_partial,
					partial_reason_code = EXCLUDED.partial_reason_code,
					partial_reason_detail = EXCLUDED.partial_reason_detail,
					last_accepted_generation = EXCLUDED.last_accepted_generation,
					last_seen_at = NOW(),
					updated_at = NOW()
				RETURNING id::text`,
				projID, targetID, expID,
				p.CanonicalURL, p.RawURLRedacted, p.StateHash, p.AuthContext,
				truncateRunes(p.PageTitle, 250), p.HTTPStatus, p.InspectionStatus, p.ScopeStatus,
				p.OutOfScopeReasonCod, p.OutOfScopeReason,
				p.IsPartial, p.PartialReasonCode, p.PartialReasonDetail,
				dm.InventoryGeneration,
			).Scan(&pageID); err != nil {
				return InventoryIngestOutput{}, fmt.Errorf("upsert discovered_page %s: %w", p.CanonicalURL, err)
			}
			key := p.CanonicalURL + "|" + p.StateHash
			pageIDByKey[key] = pageID
			pagesUpserted++
			if p.ScopeStatus == "IN_SCOPE" && p.InspectionStatus == "COMPLETED" {
				completedInScopePageIDs = append(completedInScopePageIDs, pageID)
			}
		}

		// Upsert interactive_elements while preserving existing HAS_TEST_CASE / QA_MANUAL_SKIP dispositions and test_case_element_links.
		for _, el := range elements {
			pageID, ok := pageIDByKey[el.PageCanonicalURL+"|"+el.PageStateHash]
			if !ok {
				return InventoryIngestOutput{}, fmt.Errorf("%w: element references missing page %s|%s", ErrInventoryInvalidJSONL, el.PageCanonicalURL, el.PageStateHash)
			}
			fallbacks := el.LocatorFallbacks
			if fallbacks == nil {
				fallbacks = []string{}
			}
			fbJSON, err := json.Marshal(fallbacks)
			if err != nil {
				return InventoryIngestOutput{}, err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO interactive_elements (
					project_id, target_id, page_id, first_exploration_id, last_exploration_id,
					element_uid, element_type, accessible_name, locator_strategy, locator_fallbacks,
					anchor_source, identity_confidence, discovery_source, parent_component,
					frame_path, shadow_host_chain, auth_context, associated_journey,
					is_visible, is_enabled, interaction_risk, scope_status,
					out_of_scope_reason_code, out_of_scope_reason, discovery_status,
					disposition_status, disposition_reason_code, disposition_reason_detail,
					evidence_id, last_seen_at, updated_at
				) VALUES (
					$1::uuid, $2::uuid, $3::uuid, $4::uuid, $4::uuid,
					$5, $6, $7, $8, $9::jsonb,
					$10, $11, $12, $13,
					$14, $15, $16, $17,
					$18, $19, $20, $21,
					$22, $23, 'ACTIVE',
					$24, $25, $26,
					$27::uuid, NOW(), NOW()
				)
				ON CONFLICT (project_id, target_id, page_id, element_uid) DO UPDATE SET
					last_exploration_id = EXCLUDED.last_exploration_id,
					element_type = EXCLUDED.element_type,
					accessible_name = EXCLUDED.accessible_name,
					locator_strategy = EXCLUDED.locator_strategy,
					locator_fallbacks = EXCLUDED.locator_fallbacks,
					anchor_source = EXCLUDED.anchor_source,
					identity_confidence = EXCLUDED.identity_confidence,
					discovery_source = EXCLUDED.discovery_source,
					parent_component = EXCLUDED.parent_component,
					frame_path = EXCLUDED.frame_path,
					shadow_host_chain = EXCLUDED.shadow_host_chain,
					is_visible = EXCLUDED.is_visible,
					is_enabled = EXCLUDED.is_enabled,
					interaction_risk = EXCLUDED.interaction_risk,
					scope_status = EXCLUDED.scope_status,
					out_of_scope_reason_code = EXCLUDED.out_of_scope_reason_code,
					out_of_scope_reason = EXCLUDED.out_of_scope_reason,
					discovery_status = 'ACTIVE',
					disposition_status = CASE
						WHEN interactive_elements.disposition_status = 'HAS_TEST_CASE' THEN 'HAS_TEST_CASE'
						WHEN interactive_elements.disposition_reason_code = 'QA_MANUAL_SKIP' THEN 'SKIPPED_WITH_REASON'
						ELSE EXCLUDED.disposition_status
					END,
					disposition_reason_code = CASE
						WHEN interactive_elements.disposition_status = 'HAS_TEST_CASE' THEN NULL
						WHEN interactive_elements.disposition_reason_code = 'QA_MANUAL_SKIP' THEN 'QA_MANUAL_SKIP'
						ELSE EXCLUDED.disposition_reason_code
					END,
					disposition_reason_detail = CASE
						WHEN interactive_elements.disposition_status = 'HAS_TEST_CASE' THEN NULL
						WHEN interactive_elements.disposition_reason_code = 'QA_MANUAL_SKIP' THEN interactive_elements.disposition_reason_detail
						ELSE EXCLUDED.disposition_reason_detail
					END,
					evidence_id = EXCLUDED.evidence_id,
					last_seen_at = NOW(),
					updated_at = NOW()`,
				projID, targetID, pageID, expID,
				el.ElementUID, el.ElementType, truncateRunes(el.AccessibleName, 250), el.LocatorStrategy, string(fbJSON),
				el.AnchorSource, el.IdentityConfidence, el.DiscoverySource, truncateRunes(el.ParentComponent, 160),
				truncateRunes(el.FramePath, 200), truncateRunes(el.ShadowHostChain, 200), el.AuthContext, truncateRunes(el.AssociatedJourney, 120),
				el.IsVisible, el.IsEnabled, el.InteractionRisk, el.ScopeStatus,
				el.OutOfScopeReasonCode, el.OutOfScopeReason,
				el.DispositionStatus, el.DispositionReasonCode, el.DispositionReasonDetail,
				evidenceID,
			); err != nil {
				return InventoryIngestOutput{}, fmt.Errorf("upsert interactive_element %s: %w", el.ElementUID, err)
			}
			elementsUpserted++
		}

		// Per-page local STALE reconciliation ONLY for IN_SCOPE + COMPLETED pages (never PARTIAL/unvisited/OOS!).
		for _, completedPageID := range completedInScopePageIDs {
			tag, err := tx.ExecContext(ctx, `
				UPDATE interactive_elements
				   SET discovery_status = 'STALE', updated_at = NOW()
				 WHERE project_id = $1::uuid
				   AND target_id = $2::uuid
				   AND page_id = $3::uuid
				   AND discovery_status = 'ACTIVE'
				   AND last_exploration_id IS DISTINCT FROM $4::uuid`,
				projID, targetID, completedPageID, expID,
			)
			if err != nil {
				return InventoryIngestOutput{}, fmt.Errorf("reconcile stale elements on page %s: %w", completedPageID, err)
			}
			if n, _ := tag.RowsAffected(); n > 0 {
				elementsStale += int(n)
			}
		}

		// Advance target-level generation authority monotonically.
		if _, err := tx.ExecContext(ctx, `
			UPDATE project_targets
			   SET last_accepted_inventory_generation = GREATEST(last_accepted_inventory_generation, $3)
			 WHERE id = $1::uuid AND project_id = $2::uuid`,
			targetID, projID, dm.InventoryGeneration,
		); err != nil {
			return InventoryIngestOutput{}, err
		}

		budgetMap := map[string]any{
			"pages_visited":           dm.BudgetStats.PagesVisited,
			"pages_partial":           dm.BudgetStats.PagesPartial,
			"elements_discovered":     dm.BudgetStats.ElementsDiscovered,
			"elements_out_of_scope":   dm.BudgetStats.ElementsOutOfScope,
			"ui_expansions_performed": dm.BudgetStats.UIExpansionsPerformed,
			"duration_ms":             dm.BudgetStats.DurationMs,
			"limits_hit":              dm.BudgetStats.LimitsHit,
		}
		if len(in.Result.Warnings) > 0 {
			capped := in.Result.Warnings
			if len(capped) > MaxInventoryWarnings {
				capped = capped[:MaxInventoryWarnings]
			}
			budgetMap["warnings"] = capped
		}
		if dm.BudgetStats.LimitsHit == nil {
			budgetMap["limits_hit"] = []string{}
		}
		budgetJSON, err := json.Marshal(budgetMap)
		if err != nil {
			return InventoryIngestOutput{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE explorations
			   SET is_partial = $2,
			       partial_reason_code = $3,
			       partial_reason_detail = $4,
			       budget_stats = $5::jsonb
			 WHERE id = $1::uuid`,
			expID, in.Result.IsPartial, in.Result.PartialReasonCode, in.Result.PartialReasonDetail, string(budgetJSON),
		); err != nil {
			return InventoryIngestOutput{}, err
		}
	}

	// Insert the single final receipt for (project_id, target_id, inventory_generation).
	var receiptID string
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO exploration_inventory_receipts (
			project_id, target_id, exploration_id, inventory_generation,
			worker_raw_digest, server_stored_redacted_digest, evidence_id
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4,
			$5, $6, $7::uuid
		)
		RETURNING id::text`,
		projID, targetID, expID, dm.InventoryGeneration,
		ia.SHA256Digest, staged.SHA256Digest, evidenceID,
	).Scan(&receiptID); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return InventoryIngestOutput{}, fmt.Errorf("%w: concurrent receipt insert for generation %d", ErrInventoryIdempotencyConflict, dm.InventoryGeneration)
		}
		return InventoryIngestOutput{}, fmt.Errorf("insert exploration_inventory_receipt: %w", err)
	}

	// Mark pending blob reservation COMMITTED inside the exact same transaction.
	if _, err := tx.ExecContext(ctx, `
		UPDATE pending_blob_reservations
		   SET status = 'COMMITTED', committed_at = NOW(), updated_at = NOW()
		 WHERE id = $1::uuid AND status = 'PROMOTED'`, reservationID,
	); err != nil {
		return InventoryIngestOutput{}, fmt.Errorf("commit pending_blob_reservation: %w", err)
	}

	if ing.beforeTXCommitHook != nil {
		if err := ing.beforeTXCommitHook(ctx, tx); err != nil {
			return InventoryIngestOutput{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return InventoryIngestOutput{}, fmt.Errorf("commit inventory TX-B: %w", err)
	}

	status := "ACCEPTED"
	if historicalOnly {
		status = "HISTORICAL_ONLY"
	}
	return InventoryIngestOutput{
		Status:                     status,
		Idempotent:                 false,
		HistoricalOnly:             historicalOnly,
		ReceiptID:                  receiptID,
		EvidenceID:                 evidenceID,
		ReservationID:              reservationID,
		WorkerRawDigest:            ia.SHA256Digest,
		ServerReceivedRawDigest:    serverReceivedRawDigest,
		ServerStoredRedactedDigest: staged.SHA256Digest,
		StoragePath:                promoted.StoragePath,
		PagesUpserted:              pagesUpserted,
		ElementsUpserted:           elementsUpserted,
		ElementsMarkedStale:        elementsStale,
	}, nil
}

// ReapExpiredBlobReservations transitions expired RESERVED/PROMOTED rows to EXPIRED using
// FOR UPDATE SKIP LOCKED (never blocking active TX-B holders) and safely reaps only blobs
// that are referenced by neither evidence nor any active reservation.
func (ing *InventoryIngestor) ReapExpiredBlobReservations(ctx context.Context, olderThan time.Duration) (int, evidence.OrphanReapReport, error) {
	tx, err := ing.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, evidence.OrphanReapReport{}, err
	}
	defer func() { _ = tx.Rollback() }()

	tag, err := tx.ExecContext(ctx, `
		WITH expired AS (
			SELECT id
			  FROM pending_blob_reservations
			 WHERE status IN ('RESERVED', 'PROMOTED')
			   AND lease_expires_at <= NOW()
			 ORDER BY lease_expires_at ASC
			 LIMIT 200
			 FOR UPDATE SKIP LOCKED
		)
		UPDATE pending_blob_reservations r
		   SET status = 'EXPIRED', updated_at = NOW()
		  FROM expired e
		 WHERE r.id = e.id`)
	if err != nil {
		return 0, evidence.OrphanReapReport{}, err
	}
	expiredCount, _ := tag.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, evidence.OrphanReapReport{}, err
	}

	report, err := ing.blobStore.ReapOrphans(
		ctx,
		olderThan,
		func(ctx context.Context, execID string) (bool, error) {
			var status string
			qErr := ing.db.QueryRowContext(ctx, `SELECT status FROM execution_jobs WHERE id = $1::uuid`, execID).Scan(&status)
			if errors.Is(qErr, sql.ErrNoRows) {
				return true, nil
			}
			if qErr != nil {
				return false, qErr
			}
			return status == "Completed" || status == "Failed" || status == "Cancelled" || status == "TimedOut", nil
		},
		func(ctx context.Context, storagePath string) (bool, error) {
			var referenced bool
			qErr := ing.db.QueryRowContext(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM evidence WHERE storage_path = $1
				) OR EXISTS (
					SELECT 1 FROM pending_blob_reservations
					 WHERE storage_path = $1 AND status IN ('RESERVED', 'PROMOTED')
				)`, storagePath).Scan(&referenced)
			return referenced, qErr
		},
	)
	return int(expiredCount), report, err
}

func parseAndValidateInventoryJSONL(
	r io.Reader,
	execID, projID, targetID, expID string,
	generation int64,
	expectedPages, expectedElements int,
) (inventoryManifestHeader, []inventoryPageRecord, []inventoryElementRecord, error) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, MaxInventoryJSONLRecordBytes)

	var header inventoryManifestHeader
	pages := make([]inventoryPageRecord, 0)
	elements := make([]inventoryElementRecord, 0)
	lineNo := 0

	for scanner.Scan() {
		lineNo++
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
			return header, nil, nil, fmt.Errorf("%w: line %d contains NUL or invalid UTF-8", ErrInventoryInvalidJSONL, lineNo)
		}

		var probe struct {
			RecordType string `json:"record_type"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			return header, nil, nil, fmt.Errorf("%w: line %d invalid JSON: %v", ErrInventoryInvalidJSONL, lineNo, err)
		}

		if lineNo == 1 {
			if probe.RecordType != "manifest_header" {
				return header, nil, nil, fmt.Errorf("%w: line 1 must be manifest_header, got %q", ErrInventoryInvalidJSONL, probe.RecordType)
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&header); err != nil {
				return header, nil, nil, fmt.Errorf("%w: invalid manifest_header: %v", ErrInventoryInvalidJSONL, err)
			}
			if header.SchemaVersion != WorkerResultSchemaVersionV1_2 {
				return header, nil, nil, fmt.Errorf("%w: manifest_header schema_version %q != 1.2", ErrInventoryInvalidJSONL, header.SchemaVersion)
			}
			if !strings.EqualFold(header.ExecutionID, execID) ||
				!strings.EqualFold(header.ProjectID, projID) ||
				!strings.EqualFold(header.TargetID, targetID) ||
				!strings.EqualFold(header.ExplorationID, expID) ||
				header.InventoryGeneration != generation {
				return header, nil, nil, fmt.Errorf("%w: manifest_header binding mismatch", ErrInventoryTenantMismatch)
			}
			continue
		}

		switch probe.RecordType {
		case "discovered_page":
			var p inventoryPageRecord
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				return header, nil, nil, fmt.Errorf("%w: line %d invalid discovered_page: %v", ErrInventoryInvalidJSONL, lineNo, err)
			}
			if err := validatePageRecord(p); err != nil {
				return header, nil, nil, fmt.Errorf("%w: line %d: %v", ErrInventoryInvalidJSONL, lineNo, err)
			}
			pages = append(pages, p)
		case "interactive_element":
			var el inventoryElementRecord
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&el); err != nil {
				return header, nil, nil, fmt.Errorf("%w: line %d invalid interactive_element: %v", ErrInventoryInvalidJSONL, lineNo, err)
			}
			if err := validateElementRecord(el); err != nil {
				return header, nil, nil, fmt.Errorf("%w: line %d: %v", ErrInventoryInvalidJSONL, lineNo, err)
			}
			elements = append(elements, el)
		default:
			return header, nil, nil, fmt.Errorf("%w: line %d unknown record_type %q", ErrInventoryInvalidJSONL, lineNo, probe.RecordType)
		}
	}
	if err := scanner.Err(); err != nil {
		return header, nil, nil, fmt.Errorf("%w: scan JSONL: %v", ErrInventoryInvalidJSONL, err)
	}
	if lineNo == 0 {
		return header, nil, nil, fmt.Errorf("%w: empty JSONL inventory artifact", ErrInventoryInvalidJSONL)
	}
	if header.PagesCount != len(pages) || len(pages) != expectedPages {
		return header, nil, nil, fmt.Errorf("%w: pages_count mismatch (header=%d parsed=%d manifest=%d)", ErrInventoryInvalidJSONL, header.PagesCount, len(pages), expectedPages)
	}
	if header.ElementsCount != len(elements) || len(elements) != expectedElements {
		return header, nil, nil, fmt.Errorf("%w: elements_count mismatch (header=%d parsed=%d manifest=%d)", ErrInventoryInvalidJSONL, header.ElementsCount, len(elements), expectedElements)
	}
	return header, pages, elements, nil
}

func validatePageRecord(p inventoryPageRecord) error {
	if !invNonWhitespaceRe.MatchString(p.CanonicalURL) {
		return fmt.Errorf("canonical_url is empty")
	}
	if !invHex64Re.MatchString(p.StateHash) {
		return fmt.Errorf("invalid state_hash")
	}
	if !invNonWhitespaceRe.MatchString(p.AuthContext) {
		return fmt.Errorf("auth_context is empty")
	}
	if _, ok := validPageInspectionStatuses[p.InspectionStatus]; !ok {
		return fmt.Errorf("invalid inspection_status %q", p.InspectionStatus)
	}
	if _, ok := validScopeStatuses[p.ScopeStatus]; !ok {
		return fmt.Errorf("invalid scope_status %q", p.ScopeStatus)
	}
	if _, ok := validDiscoveryStatuses[p.DiscoveryStatus]; !ok {
		return fmt.Errorf("invalid discovery_status %q", p.DiscoveryStatus)
	}
	if p.ScopeStatus == "IN_SCOPE" {
		if p.OutOfScopeReasonCod != nil || p.OutOfScopeReason != nil {
			return fmt.Errorf("IN_SCOPE page must not carry out_of_scope_reason")
		}
	} else {
		if p.OutOfScopeReasonCod == nil || p.OutOfScopeReason == nil {
			return fmt.Errorf("OUT_OF_SCOPE page requires out_of_scope_reason_code and detail")
		}
		if _, ok := validOutOfScopeCodes[*p.OutOfScopeReasonCod]; !ok {
			return fmt.Errorf("invalid out_of_scope_reason_code %q", *p.OutOfScopeReasonCod)
		}
		if !invNonWhitespaceRe.MatchString(*p.OutOfScopeReason) {
			return fmt.Errorf("out_of_scope_reason must not be whitespace-only")
		}
	}
	if p.InspectionStatus == "PARTIAL" {
		if !p.IsPartial {
			return fmt.Errorf("PARTIAL inspection_status requires is_partial=true")
		}
		return validatePartialTuple(true, p.PartialReasonCode, p.PartialReasonDetail, validPagePartialCodes)
	}
	return validatePartialTuple(p.IsPartial, p.PartialReasonCode, p.PartialReasonDetail, validPagePartialCodes)
}

func validateElementRecord(el inventoryElementRecord) error {
	if !invHex64Re.MatchString(el.ElementUID) {
		return fmt.Errorf("invalid element_uid")
	}
	if !invNonWhitespaceRe.MatchString(el.PageCanonicalURL) || !invHex64Re.MatchString(el.PageStateHash) {
		return fmt.Errorf("invalid page reference")
	}
	if !invNonWhitespaceRe.MatchString(el.ElementType) || !invNonWhitespaceRe.MatchString(el.LocatorStrategy) {
		return fmt.Errorf("element_type and locator_strategy are required")
	}
	if _, ok := validAnchorSources[el.AnchorSource]; !ok {
		return fmt.Errorf("invalid anchor_source %q", el.AnchorSource)
	}
	if _, ok := validIdentityConfidences[el.IdentityConfidence]; !ok {
		return fmt.Errorf("invalid identity_confidence %q", el.IdentityConfidence)
	}
	if _, ok := validDiscoverySources[el.DiscoverySource]; !ok {
		return fmt.Errorf("invalid discovery_source %q", el.DiscoverySource)
	}
	if _, ok := validInteractionRisks[el.InteractionRisk]; !ok {
		return fmt.Errorf("invalid interaction_risk %q", el.InteractionRisk)
	}
	if _, ok := validScopeStatuses[el.ScopeStatus]; !ok {
		return fmt.Errorf("invalid scope_status %q", el.ScopeStatus)
	}
	if _, ok := validDiscoveryStatuses[el.DiscoveryStatus]; !ok {
		return fmt.Errorf("invalid discovery_status %q", el.DiscoveryStatus)
	}
	if el.ScopeStatus == "IN_SCOPE" {
		if el.OutOfScopeReasonCode != nil || el.OutOfScopeReason != nil {
			return fmt.Errorf("IN_SCOPE element must not carry out_of_scope_reason")
		}
	} else {
		if el.OutOfScopeReasonCode == nil || el.OutOfScopeReason == nil {
			return fmt.Errorf("OUT_OF_SCOPE element requires out_of_scope_reason_code and detail")
		}
		if _, ok := validOutOfScopeCodes[*el.OutOfScopeReasonCode]; !ok {
			return fmt.Errorf("invalid out_of_scope_reason_code %q", *el.OutOfScopeReasonCode)
		}
		if !invNonWhitespaceRe.MatchString(*el.OutOfScopeReason) {
			return fmt.Errorf("out_of_scope_reason must not be whitespace-only")
		}
	}
	allowedReasons, ok := validDispositionReasonCodes[el.DispositionStatus]
	if !ok {
		return fmt.Errorf("invalid disposition_status %q", el.DispositionStatus)
	}
	if len(allowedReasons) == 0 {
		if el.DispositionReasonCode != nil || el.DispositionReasonDetail != nil {
			return fmt.Errorf("disposition_status %q forbids reason code/detail", el.DispositionStatus)
		}
	} else {
		if el.DispositionReasonCode == nil || el.DispositionReasonDetail == nil {
			return fmt.Errorf("disposition_status %q requires reason code and detail", el.DispositionStatus)
		}
		if _, ok := allowedReasons[*el.DispositionReasonCode]; !ok {
			return fmt.Errorf("disposition_reason_code %q invalid for %q", *el.DispositionReasonCode, el.DispositionStatus)
		}
		if !invNonWhitespaceRe.MatchString(*el.DispositionReasonDetail) {
			return fmt.Errorf("disposition_reason_detail must not be whitespace-only")
		}
	}
	return nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
