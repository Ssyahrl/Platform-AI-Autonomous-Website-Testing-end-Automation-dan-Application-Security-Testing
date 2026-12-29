package execution

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// WorkerResultSchemaVersion is the immutable WC-01 v1.0 result contract revision.
	WorkerResultSchemaVersion = "1.0"
	// WorkerResultSchemaVersionV1_1 is the WC-01 v1.1 result contract revision supporting Blocked outcome & structured inventory.
	WorkerResultSchemaVersionV1_1 = "1.1"

	// DefaultMaxResultPayloadBytes caps worker-result JSON payload size at 10 MiB.
	DefaultMaxResultPayloadBytes int64 = 10 << 20
	// DefaultMaxArtifactBytes caps single uploaded evidence artifacts at 50 MiB.
	DefaultMaxArtifactBytes int64 = evidence.DefaultMaxFileSizeBytes
	// DefaultMaxArtifactsPerResult caps artifact declarations per worker result at 200.
	DefaultMaxArtifactsPerResult = evidence.DefaultMaxArtifactsPerExecution
	// DefaultMaxExecutionEvidenceBytes caps total staged/persisted evidence per execution at 250 MiB.
	DefaultMaxExecutionEvidenceBytes int64 = evidence.DefaultMaxExecutionEvidenceBytes
	// MaxItemsPerResult caps total result items per ingestion request.
	MaxItemsPerResult = 500
	// MaxStepsPerTestCase caps execution_step_results per test case execution.
	MaxStepsPerTestCase = 500
)

// WorkerArtifactSpec mirrors artifacts[] items in worker-result.v1.schema.json.
type WorkerArtifactSpec struct {
	EvidenceType string `json:"evidence_type"`
	RelativePath string `json:"relative_path"`
	MimeType     string `json:"mime_type"`
}

// AutomationStepResult mirrors $defs/AutomationStepResult in worker-result.v1.schema.json.
type AutomationStepResult struct {
	StepIndex              int     `json:"step_index"`
	Action                 string  `json:"action"`
	TargetLocator          string  `json:"target_locator"`
	Status                 string  `json:"status"`
	ActualOutput           string  `json:"actual_output"`
	ErrorMessage           *string `json:"error_message,omitempty"`
	ScreenshotRelativePath *string `json:"screenshot_relative_path,omitempty"`
	DurationMs             int64   `json:"duration_ms"`
}

// AutomationTestCaseResult mirrors $defs/AutomationTestCaseResult in worker-result.v1.schema.json.
type AutomationTestCaseResult struct {
	TestCaseID       string                 `json:"test_case_id"`
	ScenarioCode     string                 `json:"scenario_code"`
	Status           string                 `json:"status"`
	ActualResult     string                 `json:"actual_result"`
	ExpectedResult   string                 `json:"expected_result"`
	AssertionSummary map[string]any         `json:"assertion_summary"`
	BrowserVersion   string                 `json:"browser_version,omitempty"`
	OSEnvironment    string                 `json:"os_environment,omitempty"`
	DurationMs       int64                  `json:"duration_ms,omitempty"`
	Steps            []AutomationStepResult `json:"steps"`
}

// ExplorationObservationResult mirrors $defs/ExplorationObservation in worker-result.v1.schema.json.
type ExplorationObservationResult struct {
	ObservationType         string  `json:"observation_type"`
	ObservedURL             string  `json:"observed_url"`
	PageTitle               string  `json:"page_title"`
	DOMSelectorCandidates   []any   `json:"dom_selector_candidates"`
	FormFields              []any   `json:"form_fields"`
	ObservationNotes        string  `json:"observation_notes"`
	ObservedAt              string  `json:"observed_at"`
	ScreenshotRelativePath  *string `json:"screenshot_relative_path,omitempty"`
	DOMSnapshotRelativePath *string `json:"dom_snapshot_relative_path,omitempty"`
}

// ExplorationResultItem mirrors $defs/ExplorationResultItem in worker-result schemas (1.0 & 1.1).
type ExplorationResultItem struct {
	Status              string                         `json:"status"`
	PagesVisited        int                            `json:"pages_visited"`
	FormsDetected       int                            `json:"forms_detected"`
	Summary             string                         `json:"summary"`
	BlockedReason       *string                        `json:"blocked_reason"`
	Observations        []ExplorationObservationResult `json:"observations"`
	DiscoveredPages     []json.RawMessage              `json:"discovered_pages,omitempty"`
	InteractiveElements []json.RawMessage              `json:"interactive_elements,omitempty"`
}

// ParsedWorkerResultBundle holds the parsed root payload, typed module items, and canonical SHA-256.
type ParsedWorkerResultBundle struct {
	Payload               WorkerResultPayload
	AutomationItems       []AutomationTestCaseResult
	ExplorationItems      []ExplorationResultItem
	AutoRegistrationItems []AutoRegistrationResultItem
	PayloadSHA256         string
}

// WorkerResultPayload mirrors packages/contracts/schemas/worker-result.v1.schema.json (1.0) & v1_1 (1.1).
type WorkerResultPayload struct {
	SchemaVersion         string               `json:"schema_version"`
	ExecutionID           string               `json:"execution_id"`
	Outcome               string               `json:"outcome"`
	BlockedReason         *string              `json:"blocked_reason,omitempty"`
	DurationMs            int64                `json:"duration_ms"`
	Metrics               map[string]any       `json:"metrics"`
	Items                 []json.RawMessage    `json:"items"`
	Artifacts             []WorkerArtifactSpec `json:"artifacts"`
	FailureClassification *string              `json:"failure_classification,omitempty"`
	ErrorDetail           *string              `json:"error_detail,omitempty"`
}

// IngestResultOutput summarizes the committed execution result and evidence counts.
type IngestResultOutput struct {
	Idempotent                   bool          `json:"idempotent"`
	Job                          Job           `json:"job"`
	Result                       ResultSummary `json:"result"`
	EvidenceCount                int           `json:"evidence_count"`
	TestCaseExecutionsCount      int           `json:"test_case_executions_count"`
	AutoDefectsCreated           int           `json:"auto_defects_created,omitempty"`
	ExplorationID                *string       `json:"exploration_id,omitempty"`
	ExplorationObservationsCount int           `json:"exploration_observations_count,omitempty"`
	TargetAccountID              *string       `json:"target_account_id,omitempty"`
	RegistrationStatus           *string       `json:"registration_status,omitempty"`
	PayloadSHA256                string        `json:"payload_sha256"`
}

// WithEvidenceDeps configures server-controlled BlobStore, evidence repository, and ingestion limits.
func WithEvidenceDeps(
	store evidence.BlobStore,
	repo *evidence.Repository,
	maxPayloadBytes int64,
	maxArtifactBytes int64,
	maxArtifacts int,
) ServiceOption {
	return func(s *Service) {
		s.blobStore = store
		s.evidenceRepo = repo
		if maxPayloadBytes > 0 {
			s.maxResultBytes = maxPayloadBytes
		}
		if maxArtifactBytes > 0 {
			s.maxArtifactBytes = maxArtifactBytes
		}
		if maxArtifacts > 0 {
			s.maxArtifacts = maxArtifacts
		}
	}
}

// StageWorkerEvidence validates worker lease against PostgreSQL, enforces size/MIME/magic/path/SHA-256
// checks, stores the artifact in server-controlled staging, and records append-only audit events.
func (s *Service) StageWorkerEvidence(
	ctx context.Context,
	claims WorkerTokenClaims,
	relPath string,
	evidenceType string,
	declaredMIME string,
	expectedSHA256 string,
	r io.Reader,
) (evidence.StagedBlob, error) {
	if s.blobStore == nil {
		return evidence.StagedBlob{}, fmt.Errorf("%w: evidence storage not configured", ErrValidation)
	}

	job, err := s.repo.GetByID(ctx, claims.ExecutionID)
	if err != nil {
		return evidence.StagedBlob{}, err
	}
	if err := validateWorkerLeaseBinding(job, claims.WorkerID, claims.AttemptNumber, claims.VerifiedPlanHash); err != nil {
		s.recordAuditBestEffort(ctx, job.ProjectID, "execution.evidence_rejected", "execution_jobs", job.ID, map[string]any{
			"worker_id":     claims.WorkerID,
			"evidence_type": evidenceType,
			"reason":        "unauthorized_worker_or_inactive_job",
		})
		return evidence.StagedBlob{}, err
	}

	maxArtifact := s.maxArtifactBytes
	if maxArtifact <= 0 {
		maxArtifact = DefaultMaxArtifactBytes
	}

	staged, err := s.blobStore.Stage(ctx, job.ProjectID, job.ID, relPath, evidenceType, declaredMIME, expectedSHA256, maxArtifact, r)
	if err != nil {
		s.recordAuditBestEffort(ctx, job.ProjectID, "execution.evidence_rejected", "execution_jobs", job.ID, map[string]any{
			"worker_id":     claims.WorkerID,
			"evidence_type": evidenceType,
			"reason":        classifyEvidenceError(err),
		})
		return evidence.StagedBlob{}, err
	}

	s.recordAuditBestEffort(ctx, job.ProjectID, "execution.evidence_staged", "execution_jobs", job.ID, map[string]any{
		"worker_id":     claims.WorkerID,
		"evidence_type": staged.EvidenceType,
		"file_name":     staged.FileName,
		"mime_type":     staged.MimeType,
		"size_bytes":    staged.SizeBytes,
		"sha256_digest": staged.SHA256Digest,
	})

	return staged, nil
}

// ParseStrictWorkerResult dispatches explicitly across WC-01 result contract versions (1.0 and 1.1).
func ParseStrictWorkerResult(r io.Reader, maxBytes int64, maxArtifacts int) (WorkerResultPayload, []AutomationTestCaseResult, string, error) {
	bundle, err := ParseWorkerResultBundle(r, maxBytes, maxArtifacts)
	if err != nil {
		return WorkerResultPayload{}, nil, "", err
	}
	return bundle.Payload, bundle.AutomationItems, bundle.PayloadSHA256, nil
}

// ParseStrictWorkerResultV1 strictly decodes and validates ONLY an immutable schema_version="1.0" payload.
func ParseStrictWorkerResultV1(r io.Reader, maxBytes int64, maxArtifacts int) (WorkerResultPayload, []AutomationTestCaseResult, string, error) {
	bundle, err := ParseWorkerResultBundleV1(r, maxBytes, maxArtifacts)
	if err != nil {
		return WorkerResultPayload{}, nil, "", err
	}
	return bundle.Payload, bundle.AutomationItems, bundle.PayloadSHA256, nil
}

// ParseWorkerResultBundleV1 strictly enforces immutable schema_version="1.0" (legacy baseline).
func ParseWorkerResultBundleV1(r io.Reader, maxBytes int64, maxArtifacts int) (ParsedWorkerResultBundle, error) {
	return parseWorkerResultBundleWithPolicy(r, maxBytes, maxArtifacts, false)
}

// ParseWorkerResultBundle explicitly dispatches both schema_version="1.0" and schema_version="1.1" (WC-01).
func ParseWorkerResultBundle(r io.Reader, maxBytes int64, maxArtifacts int) (ParsedWorkerResultBundle, error) {
	return parseWorkerResultBundleWithPolicy(r, maxBytes, maxArtifacts, true)
}

func parseWorkerResultBundleWithPolicy(r io.Reader, maxBytes int64, maxArtifacts int, allowV11 bool) (ParsedWorkerResultBundle, error) {
	if r == nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: empty request body", ErrInvalidResultPayload)
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResultPayloadBytes
	}
	if maxArtifacts <= 0 {
		maxArtifacts = DefaultMaxArtifactsPerResult
	}

	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: read body: %v", ErrInvalidResultPayload, err)
	}
	if int64(len(raw)) > maxBytes {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: payload exceeds %d bytes", evidence.ErrFileTooLarge, maxBytes)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: JSON object required", ErrInvalidResultPayload)
	}

	var payload WorkerResultPayload
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: invalid schema JSON: %v", ErrInvalidResultPayload, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: trailing content after JSON object", ErrInvalidResultPayload)
	}

	// Verify required keys explicitly (Distinguishing omitted vs zero values).
	var rawKeys map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawKeys); err != nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: root must be a JSON object", ErrInvalidResultPayload)
	}
	for _, reqKey := range []string{"schema_version", "execution_id", "outcome", "duration_ms", "metrics", "items", "artifacts"} {
		if _, ok := rawKeys[reqKey]; !ok {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: missing required field %q", ErrInvalidResultPayload, reqKey)
		}
	}

	switch payload.SchemaVersion {
	case WorkerResultSchemaVersion:
		if _, hasBlockedReasonKey := rawKeys["blocked_reason"]; hasBlockedReasonKey {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: schema_version \"1.0\" forbids v1.1 field \"blocked_reason\"", ErrInvalidResultPayload)
		}
		if !isValidOutcome(payload.Outcome) {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: unsupported outcome %q for schema_version \"1.0\"", ErrInvalidResultPayload, payload.Outcome)
		}
	case WorkerResultSchemaVersionV1_1:
		if !allowV11 {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: schema_version must equal \"1.0\"", ErrInvalidResultPayload)
		}
		if !isValidOutcomeV11(payload.Outcome) {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: unsupported outcome %q for schema_version \"1.1\"", ErrInvalidResultPayload, payload.Outcome)
		}
		if payload.Outcome == "Blocked" {
			if payload.BlockedReason == nil || strings.TrimSpace(*payload.BlockedReason) == "" || !utf8.ValidString(*payload.BlockedReason) {
				return ParsedWorkerResultBundle{}, fmt.Errorf("%w: Blocked outcome requires non-empty blocked_reason", ErrInvalidResultPayload)
			}
		} else if (payload.Outcome == "Passed" || payload.Outcome == "Skipped") && payload.BlockedReason != nil && strings.TrimSpace(*payload.BlockedReason) != "" {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: %s outcome must not carry blocked_reason", ErrInvalidResultPayload, payload.Outcome)
		}
	default:
		if !allowV11 {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: schema_version must equal \"1.0\"", ErrInvalidResultPayload)
		}
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: unsupported worker-result schema_version %q (supported: 1.0, 1.1)", ErrInvalidResultPayload, payload.SchemaVersion)
	}
	normExec, ok := project.NormalizeUUID(payload.ExecutionID)
	if !ok {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: invalid execution_id UUID", ErrInvalidResultPayload)
	}
	payload.ExecutionID = normExec

	if payload.DurationMs < 0 {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: duration_ms must be >= 0", ErrInvalidResultPayload)
	}
	if payload.Metrics == nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: metrics must be a JSON object", ErrInvalidResultPayload)
	}
	if payload.Items == nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: items must be an array", ErrInvalidResultPayload)
	}
	if payload.Artifacts == nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: artifacts must be an array", ErrInvalidResultPayload)
	}
	if len(payload.Items) > MaxItemsPerResult {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: items exceeds limit of %d", ErrInvalidResultPayload, MaxItemsPerResult)
	}
	if len(payload.Artifacts) > maxArtifacts {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: artifacts exceeds limit of %d", ErrInvalidResultPayload, maxArtifacts)
	}
	if payload.FailureClassification != nil {
		fc := strings.TrimSpace(*payload.FailureClassification)
		if !IsValidFailureClassification(fc) {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: invalid failure_classification %q", ErrInvalidResultPayload, fc)
		}
		payload.FailureClassification = &fc
	}

	// Validate semantic consistency of outcome <-> failure_classification.
	switch payload.Outcome {
	case "Passed", "Skipped":
		if payload.FailureClassification != nil {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: %s outcome must not carry failure_classification", ErrInvalidResultPayload, payload.Outcome)
		}
	case "Failed":
		if payload.FailureClassification != nil && *payload.FailureClassification != FailureAssertion {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: Failed outcome only allows null or assertion_failure failure_classification", ErrInvalidResultPayload)
		}
	case "Blocked":
		if payload.FailureClassification != nil && *payload.FailureClassification != FailureScopeViolation {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: Blocked outcome only allows null or scope_violation failure_classification", ErrInvalidResultPayload)
		}
	case "Error":
		if payload.FailureClassification != nil {
			fc := *payload.FailureClassification
			if fc == FailureCancelled || fc == FailureAssertion {
				return ParsedWorkerResultBundle{}, fmt.Errorf("%w: Error outcome cannot use failure_classification %q", ErrInvalidResultPayload, fc)
			}
		}
	}

	// Validate artifacts[] entries cleanly.
	seenPaths := make(map[string]struct{}, len(payload.Artifacts))
	artifactTypesByPath := make(map[string]string, len(payload.Artifacts))
	for idx, art := range payload.Artifacts {
		if !evidence.IsValidEvidenceType(art.EvidenceType) {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: artifacts[%d].evidence_type %q invalid", ErrInvalidResultPayload, idx, art.EvidenceType)
		}
		normRel, _, err := evidence.ValidateRelativePath(art.RelativePath)
		if err != nil {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: artifacts[%d].relative_path: %v", err, idx, err)
		}
		normMIME, err := evidence.NormalizeMIMEType(art.MimeType)
		if err != nil {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: artifacts[%d].mime_type: %v", err, idx, err)
		}
		if _, dup := seenPaths[normRel]; dup {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: duplicate artifact relative_path %q", ErrInvalidResultPayload, normRel)
		}
		seenPaths[normRel] = struct{}{}
		artifactTypesByPath[normRel] = art.EvidenceType
		payload.Artifacts[idx].RelativePath = normRel
		payload.Artifacts[idx].MimeType = normMIME
	}

	automationItems := make([]AutomationTestCaseResult, 0)
	explorationItems := make([]ExplorationResultItem, 0)
	autoRegItems := make([]AutoRegistrationResultItem, 0)
	seenTCIDs := make(map[string]struct{})
	for idx, itemRaw := range payload.Items {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(itemRaw, &obj); err != nil || obj == nil {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: items[%d] must be a JSON object", ErrInvalidResultPayload, idx)
		}
		_, hasTC := obj["test_case_id"]
		_, hasObs := obj["observations"]
		_, hasPages := obj["pages_visited"]
		_, hasForms := obj["forms_detected"]
		_, hasBlockedReason := obj["blocked_reason"]
		_, hasTargetAcct := obj["target_account_id"]
		_, hasRegStatus := obj["registration_status"]
		_, hasPassword := obj["password"]

		if hasPassword {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: items[%d] must never contain password field", ErrInvalidResultPayload, idx)
		}
		if hasTC && (hasObs || hasPages || hasForms || hasBlockedReason || hasTargetAcct || hasRegStatus) {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: items[%d] mixes test_case_id with exploration or auto_registration fields", ErrInvalidResultPayload, idx)
		}
		if hasTargetAcct && (hasObs || hasPages || hasForms) {
			return ParsedWorkerResultBundle{}, fmt.Errorf("%w: items[%d] mixes target_account_id and exploration fields", ErrInvalidResultPayload, idx)
		}

		if hasTC {
			tcItem, err := parseAutomationTestCaseItem(idx, itemRaw, payload.Outcome, seenTCIDs, artifactTypesByPath)
			if err != nil {
				return ParsedWorkerResultBundle{}, err
			}
			automationItems = append(automationItems, tcItem)
			continue
		}

		if hasTargetAcct || hasRegStatus {
			regItem, err := parseAutoRegistrationResultItem(idx, itemRaw, obj, payload.Outcome, artifactTypesByPath)
			if err != nil {
				return ParsedWorkerResultBundle{}, err
			}
			autoRegItems = append(autoRegItems, regItem)
			continue
		}

		if hasObs || hasPages || hasForms || hasBlockedReason {
			expItem, err := parseExplorationResultItem(idx, itemRaw, obj, payload.SchemaVersion, payload.Outcome, artifactTypesByPath)
			if err != nil {
				return ParsedWorkerResultBundle{}, err
			}
			explorationItems = append(explorationItems, expItem)
			continue
		}
	}

	payloadSHA, err := planhash.HashJSON(trimmed)
	if err != nil {
		return ParsedWorkerResultBundle{}, fmt.Errorf("%w: canonicalize result payload: %v", ErrInvalidResultPayload, err)
	}

	return ParsedWorkerResultBundle{
		Payload:               payload,
		AutomationItems:       automationItems,
		ExplorationItems:      explorationItems,
		AutoRegistrationItems: autoRegItems,
		PayloadSHA256:         payloadSHA,
	}, nil
}

func parseAutomationTestCaseItem(
	idx int,
	itemRaw json.RawMessage,
	outcome string,
	seenTCIDs map[string]struct{},
	artifactTypesByPath map[string]string,
) (AutomationTestCaseResult, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(itemRaw, &obj); err != nil || obj == nil {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d] must be a JSON object", ErrInvalidResultPayload, idx)
	}
	for _, tcReq := range []string{"test_case_id", "scenario_code", "status", "actual_result", "expected_result", "assertion_summary", "steps"} {
		if _, ok := obj[tcReq]; !ok {
			return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d] missing required field %q", ErrInvalidResultPayload, idx, tcReq)
		}
	}

	var tcItem AutomationTestCaseResult
	itemDec := json.NewDecoder(bytes.NewReader(itemRaw))
	itemDec.DisallowUnknownFields()
	if err := itemDec.Decode(&tcItem); err != nil {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d] invalid automation item: %v", ErrInvalidResultPayload, idx, err)
	}
	normTC, ok := project.NormalizeUUID(tcItem.TestCaseID)
	if !ok {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].test_case_id invalid UUID", ErrInvalidResultPayload, idx)
	}
	if _, dup := seenTCIDs[normTC]; dup {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: duplicate test_case_id %s in items", ErrInvalidResultPayload, normTC)
	}
	seenTCIDs[normTC] = struct{}{}
	tcItem.TestCaseID = normTC

	if strings.TrimSpace(tcItem.ScenarioCode) == "" || strings.TrimSpace(tcItem.ExpectedResult) == "" {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d] scenario_code and expected_result must be non-empty", ErrInvalidResultPayload, idx)
	}
	if !isValidStepOrCaseStatus(tcItem.Status) {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].status %q invalid", ErrInvalidResultPayload, idx, tcItem.Status)
	}
	if tcItem.AssertionSummary == nil {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].assertion_summary must be object", ErrInvalidResultPayload, idx)
	}
	if tcItem.DurationMs < 0 {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].duration_ms must be >= 0", ErrInvalidResultPayload, idx)
	}
	// Anti-fake-PASS check: outcome=Passed cannot hide FAIL/ERROR/BLOCKED cases.
	if outcome == "Passed" && (tcItem.Status == "FAIL" || tcItem.Status == "ERROR" || tcItem.Status == "BLOCKED") {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: outcome Passed conflicts with test case %s status %s", ErrInvalidResultPayload, normTC, tcItem.Status)
	}
	if tcItem.Steps == nil || len(tcItem.Steps) > MaxStepsPerTestCase {
		return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].steps must be an array (<= %d items)", ErrInvalidResultPayload, idx, MaxStepsPerTestCase)
	}

	seenSteps := make(map[int]struct{}, len(tcItem.Steps))
	for sIdx, st := range tcItem.Steps {
		if st.StepIndex < 1 {
			return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].steps[%d].step_index must be >= 1", ErrInvalidResultPayload, idx, sIdx)
		}
		if _, dupStep := seenSteps[st.StepIndex]; dupStep {
			return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d] duplicate step_index %d", ErrInvalidResultPayload, idx, st.StepIndex)
		}
		seenSteps[st.StepIndex] = struct{}{}
		act := strings.TrimSpace(st.Action)
		if act == "" || len(act) > 40 {
			return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].steps[%d].action must be 1..40 chars", ErrInvalidResultPayload, idx, sIdx)
		}
		tcItem.Steps[sIdx].Action = act
		if !isValidStepOrCaseStatus(st.Status) {
			return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].steps[%d].status invalid", ErrInvalidResultPayload, idx, sIdx)
		}
		if st.DurationMs < 0 {
			return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].steps[%d].duration_ms must be >= 0", ErrInvalidResultPayload, idx, sIdx)
		}
		if st.ScreenshotRelativePath != nil {
			shotRel, _, err := evidence.ValidateRelativePath(*st.ScreenshotRelativePath)
			if err != nil {
				return AutomationTestCaseResult{}, fmt.Errorf("%w: items[%d].steps[%d].screenshot_relative_path: %v", err, idx, sIdx, err)
			}
			evType, declared := artifactTypesByPath[shotRel]
			if !declared || evType != evidence.TypeScreenshot {
				return AutomationTestCaseResult{}, fmt.Errorf("%w: screenshot_relative_path %q must reference a declared screenshot artifact", ErrInvalidResultPayload, shotRel)
			}
			tcItem.Steps[sIdx].ScreenshotRelativePath = &shotRel
		}
	}
	return tcItem, nil
}

func parseExplorationResultItem(
	idx int,
	itemRaw json.RawMessage,
	obj map[string]json.RawMessage,
	schemaVersion string,
	outcome string,
	artifactTypesByPath map[string]string,
) (ExplorationResultItem, error) {
	for _, reqKey := range []string{"status", "pages_visited", "forms_detected", "summary", "blocked_reason", "observations"} {
		if _, ok := obj[reqKey]; !ok {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d] missing required exploration field %q", ErrInvalidResultPayload, idx, reqKey)
		}
	}
	if schemaVersion == WorkerResultSchemaVersion {
		if _, hasDP := obj["discovered_pages"]; hasDP {
			return ExplorationResultItem{}, fmt.Errorf("%w: schema_version \"1.0\" forbids v1.1 field \"discovered_pages\"", ErrInvalidResultPayload)
		}
		if _, hasIE := obj["interactive_elements"]; hasIE {
			return ExplorationResultItem{}, fmt.Errorf("%w: schema_version \"1.0\" forbids v1.1 field \"interactive_elements\"", ErrInvalidResultPayload)
		}
	}

	var item ExplorationResultItem
	dec := json.NewDecoder(bytes.NewReader(itemRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&item); err != nil {
		return ExplorationResultItem{}, fmt.Errorf("%w: items[%d] invalid exploration item: %v", ErrInvalidResultPayload, idx, err)
	}

	if item.Status != exploration.StatusCompleted && item.Status != exploration.StatusBlocked && item.Status != exploration.StatusFailed {
		return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].status %q invalid for exploration", ErrInvalidResultPayload, idx, item.Status)
	}
	if item.PagesVisited < 0 || item.FormsDetected < 0 {
		return ExplorationResultItem{}, fmt.Errorf("%w: items[%d] pages_visited and forms_detected must be >= 0", ErrInvalidResultPayload, idx)
	}
	if !utf8.ValidString(item.Summary) {
		return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].summary must be valid UTF-8", ErrInvalidResultPayload, idx)
	}

	switch item.Status {
	case exploration.StatusCompleted:
		if outcome != "Passed" {
			return ExplorationResultItem{}, fmt.Errorf("%w: COMPLETED exploration conflicts with outcome %q", ErrInvalidResultPayload, outcome)
		}
		if item.BlockedReason != nil && strings.TrimSpace(*item.BlockedReason) != "" {
			return ExplorationResultItem{}, fmt.Errorf("%w: COMPLETED exploration must not carry blocked_reason", ErrInvalidResultPayload)
		}
	case exploration.StatusBlocked:
		if outcome == "Error" {
			return ExplorationResultItem{}, fmt.Errorf("%w: Error outcome cannot report BLOCKED exploration status", ErrInvalidResultPayload)
		}
		if item.BlockedReason == nil || strings.TrimSpace(*item.BlockedReason) == "" || !utf8.ValidString(*item.BlockedReason) {
			return ExplorationResultItem{}, fmt.Errorf("%w: BLOCKED exploration requires non-empty blocked_reason", ErrInvalidResultPayload)
		}
	case exploration.StatusFailed:
		if outcome == "Passed" {
			return ExplorationResultItem{}, fmt.Errorf("%w: outcome Passed conflicts with FAILED exploration status", ErrInvalidResultPayload)
		}
	}
	if outcome == "Error" && item.Status != exploration.StatusFailed {
		return ExplorationResultItem{}, fmt.Errorf("%w: Error outcome requires FAILED exploration status", ErrInvalidResultPayload)
	}

	if item.Observations == nil {
		return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations must be an array", ErrInvalidResultPayload, idx)
	}
	if len(item.Observations) > exploration.MaxObservationsPerResult {
		return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations exceeds limit of %d", ErrInvalidResultPayload, idx, exploration.MaxObservationsPerResult)
	}

	var rawItem struct {
		Observations []json.RawMessage `json:"observations"`
	}
	if err := json.Unmarshal(itemRaw, &rawItem); err != nil {
		return ExplorationResultItem{}, fmt.Errorf("%w: parse exploration observations array: %v", ErrInvalidResultPayload, err)
	}

	for oIdx, obs := range item.Observations {
		var obsObj map[string]json.RawMessage
		if err := json.Unmarshal(rawItem.Observations[oIdx], &obsObj); err != nil || obsObj == nil {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d] must be a JSON object", ErrInvalidResultPayload, idx, oIdx)
		}
		for _, obsReq := range []string{"observation_type", "observed_url", "page_title", "dom_selector_candidates", "form_fields", "observation_notes", "observed_at"} {
			if _, ok := obsObj[obsReq]; !ok {
				return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d] missing required field %q", ErrInvalidResultPayload, idx, oIdx, obsReq)
			}
		}

		if !exploration.IsValidObservationType(obs.ObservationType) {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].observation_type %q invalid", ErrInvalidResultPayload, idx, oIdx, obs.ObservationType)
		}
		obsURL := strings.TrimSpace(obs.ObservedURL)
		if obsURL == "" || !utf8.ValidString(obsURL) || len(obsURL) > exploration.MaxObservedURLLength || strings.ContainsAny(obsURL, "\r\n\x00") {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].observed_url invalid", ErrInvalidResultPayload, idx, oIdx)
		}
		item.Observations[oIdx].ObservedURL = obsURL

		if !utf8.ValidString(obs.PageTitle) || utf8.RuneCountInString(obs.PageTitle) > exploration.MaxPageTitleRunes {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].page_title invalid or exceeds %d chars", ErrInvalidResultPayload, idx, oIdx, exploration.MaxPageTitleRunes)
		}
		if obs.DOMSelectorCandidates == nil {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].dom_selector_candidates must be an array", ErrInvalidResultPayload, idx, oIdx)
		}
		if obs.FormFields == nil {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].form_fields must be an array", ErrInvalidResultPayload, idx, oIdx)
		}
		if !utf8.ValidString(obs.ObservationNotes) {
			return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].observation_notes must be valid UTF-8", ErrInvalidResultPayload, idx, oIdx)
		}
		tsStr := strings.TrimSpace(obs.ObservedAt)
		if _, err := time.Parse(time.RFC3339Nano, tsStr); err != nil {
			if _, err2 := time.Parse(time.RFC3339, tsStr); err2 != nil {
				return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].observed_at must be RFC3339", ErrInvalidResultPayload, idx, oIdx)
			}
		}

		if obs.ScreenshotRelativePath != nil {
			shotRel, _, err := evidence.ValidateRelativePath(*obs.ScreenshotRelativePath)
			if err != nil {
				return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].screenshot_relative_path: %v", err, idx, oIdx, err)
			}
			evType, declared := artifactTypesByPath[shotRel]
			if !declared || evType != evidence.TypeScreenshot {
				return ExplorationResultItem{}, fmt.Errorf("%w: screenshot_relative_path %q must reference a declared screenshot artifact", ErrInvalidResultPayload, shotRel)
			}
			item.Observations[oIdx].ScreenshotRelativePath = &shotRel
		}

		if obs.DOMSnapshotRelativePath != nil {
			domRel, _, err := evidence.ValidateRelativePath(*obs.DOMSnapshotRelativePath)
			if err != nil {
				return ExplorationResultItem{}, fmt.Errorf("%w: items[%d].observations[%d].dom_snapshot_relative_path: %v", err, idx, oIdx, err)
			}
			evType, declared := artifactTypesByPath[domRel]
			if !declared || evType != evidence.TypeDOMSnapshot {
				return ExplorationResultItem{}, fmt.Errorf("%w: dom_snapshot_relative_path %q must reference a declared dom_snapshot artifact", ErrInvalidResultPayload, domRel)
			}
			item.Observations[oIdx].DOMSnapshotRelativePath = &domRel
		}
	}

	if err := validateV11InventoryElements(idx, item.InteractiveElements); err != nil {
		return ExplorationResultItem{}, err
	}

	return item, nil
}

func validateV11InventoryElements(itemIdx int, rawElems []json.RawMessage) error {
	for eIdx, raw := range rawElems {
		var el struct {
			ElementUID        string `json:"element_uid"`
			PageURL           string `json:"page_url"`
			ElementType       string `json:"element_type"`
			LocatorStrategy   string `json:"locator_strategy"`
			ScopeStatus       string `json:"scope_status"`
			DispositionStatus string `json:"disposition_status"`
		}
		if err := json.Unmarshal(raw, &el); err != nil {
			return fmt.Errorf("%w: items[%d].interactive_elements[%d] invalid JSON object: %v", ErrInvalidResultPayload, itemIdx, eIdx, err)
		}
		if strings.TrimSpace(el.ElementUID) == "" || strings.TrimSpace(el.PageURL) == "" || strings.TrimSpace(el.ElementType) == "" || strings.TrimSpace(el.LocatorStrategy) == "" {
			return fmt.Errorf("%w: items[%d].interactive_elements[%d] missing required identity fields", ErrInvalidResultPayload, itemIdx, eIdx)
		}
		if el.ScopeStatus != "IN_SCOPE" && el.ScopeStatus != "OUT_OF_SCOPE" {
			return fmt.Errorf("%w: items[%d].interactive_elements[%d].scope_status %q invalid", ErrInvalidResultPayload, itemIdx, eIdx, el.ScopeStatus)
		}
		switch el.DispositionStatus {
		case "PENDING", "HAS_TEST_CASE", "BLOCKED", "INACCESSIBLE", "SKIPPED_WITH_REASON":
		default:
			return fmt.Errorf("%w: items[%d].interactive_elements[%d].disposition_status %q violates ADR-015 enum", ErrInvalidResultPayload, itemIdx, eIdx, el.DispositionStatus)
		}
	}
	return nil
}

func parseAutoRegistrationResultItem(
	idx int,
	itemRaw json.RawMessage,
	obj map[string]json.RawMessage,
	outcome string,
	artifactTypesByPath map[string]string,
) (AutoRegistrationResultItem, error) {
	for _, reqKey := range []string{
		"status", "target_account_id", "registration_status",
		"registered_url", "login_verified", "blocked_reason",
		"consent_checked", "summary", "steps",
	} {
		if _, ok := obj[reqKey]; !ok {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d] missing required auto_registration field %q", ErrInvalidResultPayload, idx, reqKey)
		}
	}

	var item AutoRegistrationResultItem
	dec := json.NewDecoder(bytes.NewReader(itemRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&item); err != nil {
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d] invalid auto_registration item: %v", ErrInvalidResultPayload, idx, err)
	}

	normAcct, ok := project.NormalizeUUID(item.TargetAccountID)
	if !ok {
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].target_account_id invalid UUID", ErrInvalidResultPayload, idx)
	}
	item.TargetAccountID = normAcct

	if item.Status != AutoRegItemCompleted && item.Status != AutoRegItemBlocked && item.Status != AutoRegItemFailed {
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].status %q invalid for auto_registration", ErrInvalidResultPayload, idx, item.Status)
	}
	switch item.RegistrationStatus {
	case RegStatusPending, RegStatusVerified, RegStatusLoginVerified, RegStatusBlocked, RegStatusRevoked:
	default:
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].registration_status %q invalid", ErrInvalidResultPayload, idx, item.RegistrationStatus)
	}
	if strings.TrimSpace(item.RegisteredURL) == "" || !utf8.ValidString(item.RegisteredURL) {
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].registered_url must be non-empty", ErrInvalidResultPayload, idx)
	}
	if !utf8.ValidString(item.Summary) {
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].summary must be valid UTF-8", ErrInvalidResultPayload, idx)
	}

	switch item.Status {
	case AutoRegItemCompleted:
		if outcome != "Passed" {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: COMPLETED auto_registration conflicts with outcome %q", ErrInvalidResultPayload, outcome)
		}
		if !item.LoginVerified || item.RegistrationStatus != RegStatusLoginVerified {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: COMPLETED auto_registration requires login_verified=true and registration_status=login_verified", ErrInvalidResultPayload)
		}
		if item.BlockedReason != nil && strings.TrimSpace(*item.BlockedReason) != "" {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: COMPLETED auto_registration must not carry blocked_reason", ErrInvalidResultPayload)
		}
	case AutoRegItemBlocked:
		if outcome == "Passed" || outcome == "Error" {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: BLOCKED auto_registration conflicts with outcome %q", ErrInvalidResultPayload, outcome)
		}
		if item.LoginVerified {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: BLOCKED auto_registration cannot report login_verified=true", ErrInvalidResultPayload)
		}
		if item.BlockedReason == nil || strings.TrimSpace(*item.BlockedReason) == "" || !utf8.ValidString(*item.BlockedReason) {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: BLOCKED auto_registration requires non-empty blocked_reason", ErrInvalidResultPayload)
		}
	case AutoRegItemFailed:
		if outcome == "Passed" {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: outcome Passed conflicts with FAILED auto_registration status", ErrInvalidResultPayload)
		}
		if item.LoginVerified {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: FAILED auto_registration cannot report login_verified=true", ErrInvalidResultPayload)
		}
	}
	if outcome == "Error" && item.Status != AutoRegItemFailed {
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: Error outcome requires FAILED auto_registration status", ErrInvalidResultPayload)
	}

	if item.ScreenshotRelativePath != nil {
		shotRel, _, err := evidence.ValidateRelativePath(*item.ScreenshotRelativePath)
		if err != nil {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].screenshot_relative_path: %v", err, idx, err)
		}
		evType, declared := artifactTypesByPath[shotRel]
		if !declared || evType != evidence.TypeScreenshot {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: screenshot_relative_path %q must reference a declared screenshot artifact", ErrInvalidResultPayload, shotRel)
		}
		item.ScreenshotRelativePath = &shotRel
	}

	if item.Steps == nil || len(item.Steps) > MaxStepsPerTestCase {
		return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].steps must be an array (<= %d items)", ErrInvalidResultPayload, idx, MaxStepsPerTestCase)
	}
	seenSteps := make(map[int]struct{}, len(item.Steps))
	for sIdx, st := range item.Steps {
		if st.StepIndex < 1 {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].steps[%d].step_index must be >= 1", ErrInvalidResultPayload, idx, sIdx)
		}
		if _, dupStep := seenSteps[st.StepIndex]; dupStep {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d] duplicate step_index %d", ErrInvalidResultPayload, idx, st.StepIndex)
		}
		seenSteps[st.StepIndex] = struct{}{}
		act := strings.TrimSpace(st.Action)
		if act == "" || len(act) > 40 {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].steps[%d].action must be 1..40 chars", ErrInvalidResultPayload, idx, sIdx)
		}
		item.Steps[sIdx].Action = act
		if !isValidStepOrCaseStatus(st.Status) {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].steps[%d].status invalid", ErrInvalidResultPayload, idx, sIdx)
		}
		if st.DurationMs < 0 {
			return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].steps[%d].duration_ms must be >= 0", ErrInvalidResultPayload, idx, sIdx)
		}
		if st.ScreenshotRelativePath != nil {
			shotRel, _, err := evidence.ValidateRelativePath(*st.ScreenshotRelativePath)
			if err != nil {
				return AutoRegistrationResultItem{}, fmt.Errorf("%w: items[%d].steps[%d].screenshot_relative_path: %v", err, idx, sIdx, err)
			}
			evType, declared := artifactTypesByPath[shotRel]
			if !declared || evType != evidence.TypeScreenshot {
				return AutoRegistrationResultItem{}, fmt.Errorf("%w: screenshot_relative_path %q must reference a declared screenshot artifact", ErrInvalidResultPayload, shotRel)
			}
			item.Steps[sIdx].ScreenshotRelativePath = &shotRel
		}
	}

	return item, nil
}

// ErrFindingsPersistenceFailed indicates security or source audit findings failed to persist atomically
// inside the result ingestion transaction; the transaction is rolled back so the job is NOT marked Completed.
var ErrFindingsPersistenceFailed = errors.New("execution: findings persistence failed")

// IngestWorkerResult validates worker-result.v1 payload & authorization, enforces idempotency vs
// conflicting terminal submissions, promotes verified staged artifacts to content-addressed storage BEFORE
// DB commit, and atomically persists execution_results, evidence, test_case_executions,
// execution_step_results, and execution_jobs terminal state without touching master test_cases rows.
func (s *Service) IngestWorkerResult(ctx context.Context, claims WorkerTokenClaims, body io.Reader) (IngestResultOutput, error) {
	if s.blobStore == nil || s.evidenceRepo == nil {
		return IngestResultOutput{}, fmt.Errorf("%w: result ingestion evidence dependencies not configured", ErrValidation)
	}

	maxPayload := s.maxResultBytes
	if maxPayload <= 0 {
		maxPayload = DefaultMaxResultPayloadBytes
	}
	maxArts := s.maxArtifacts
	if maxArts <= 0 {
		maxArts = DefaultMaxArtifactsPerResult
	}

	bundle, err := ParseWorkerResultBundle(body, maxPayload, maxArts)
	if err != nil {
		if job, gErr := s.repo.GetByID(ctx, claims.ExecutionID); gErr == nil {
			s.recordAuditBestEffort(ctx, job.ProjectID, "execution.result_rejected", "execution_jobs", job.ID, map[string]any{
				"worker_id": claims.WorkerID,
				"reason":    "invalid_payload_schema",
			})
		}
		return IngestResultOutput{}, err
	}
	payload := bundle.Payload
	tcItems := bundle.AutomationItems
	expItems := bundle.ExplorationItems
	regItems := bundle.AutoRegistrationItems
	payloadSHA := bundle.PayloadSHA256

	if payload.ExecutionID != claims.ExecutionID {
		if job, gErr := s.repo.GetByID(ctx, claims.ExecutionID); gErr == nil {
			s.recordAuditBestEffort(ctx, job.ProjectID, "execution.result_rejected", "execution_jobs", job.ID, map[string]any{
				"worker_id": claims.WorkerID,
				"reason":    "execution_id_mismatch",
			})
		}
		return IngestResultOutput{}, fmt.Errorf("%w: payload execution_id does not match authorized job", ErrWorkerUnauthorized)
	}

	jobSnapshot, err := s.repo.GetByID(ctx, claims.ExecutionID)
	if err != nil {
		return IngestResultOutput{}, err
	}

	// Fast pre-promotion authorization/idempotency check before touching storage.
	if IsTerminal(jobSnapshot.Status) {
		return s.handleTerminalSubmission(ctx, jobSnapshot, claims, payload, payloadSHA)
	}
	if err := validateIngestionPreconditions(jobSnapshot, claims, payload, tcItems, expItems, regItems); err != nil {
		s.recordAuditBestEffort(ctx, jobSnapshot.ProjectID, "execution.result_rejected", "execution_jobs", jobSnapshot.ID, map[string]any{
			"worker_id":      claims.WorkerID,
			"attempt_number": claims.AttemptNumber,
			"reason":         classifyIngestionRejection(err),
		})
		return IngestResultOutput{}, err
	}

	// Stage & promote all declared artifacts into idempotent content-addressed storage BEFORE DB transaction.
	// This avoids wrapping disk I/O inside a PostgreSQL row lock or assuming cross-system atomicity.
	type promotedEntry struct {
		spec   WorkerArtifactSpec
		staged evidence.StagedBlob
		stored evidence.StoredBlob
	}
	promoted := make([]promotedEntry, 0, len(payload.Artifacts))
	for _, art := range payload.Artifacts {
		staged, found, stErr := s.blobStore.HasStaged(ctx, jobSnapshot.ProjectID, jobSnapshot.ID, art.RelativePath)
		if stErr != nil {
			s.recordAuditBestEffort(ctx, jobSnapshot.ProjectID, "execution.result_rejected", "execution_jobs", jobSnapshot.ID, map[string]any{
				"worker_id":     claims.WorkerID,
				"relative_path": art.RelativePath,
				"reason":        "staged_artifact_inspection_error",
			})
			return IngestResultOutput{}, stErr
		}
		if !found {
			if cur, cErr := s.repo.GetByID(ctx, claims.ExecutionID); cErr == nil && IsTerminal(cur.Status) {
				return s.handleTerminalSubmission(ctx, cur, claims, payload, payloadSHA)
			}
			s.recordAuditBestEffort(ctx, jobSnapshot.ProjectID, "execution.result_rejected", "execution_jobs", jobSnapshot.ID, map[string]any{
				"worker_id":     claims.WorkerID,
				"relative_path": art.RelativePath,
				"reason":        "staged_artifact_missing",
			})
			return IngestResultOutput{}, fmt.Errorf("%w: %s", evidence.ErrStagedArtifactMissing, art.RelativePath)
		}
		if staged.EvidenceType != art.EvidenceType || staged.MimeType != art.MimeType {
			s.recordAuditBestEffort(ctx, jobSnapshot.ProjectID, "execution.result_rejected", "execution_jobs", jobSnapshot.ID, map[string]any{
				"worker_id":     claims.WorkerID,
				"relative_path": art.RelativePath,
				"reason":        "staged_artifact_metadata_mismatch",
			})
			return IngestResultOutput{}, fmt.Errorf("%w: staged artifact %q type/mime mismatch", ErrInvalidResultPayload, art.RelativePath)
		}

		stored, promErr := s.blobStore.Promote(ctx, jobSnapshot.ProjectID, jobSnapshot.ID, art.RelativePath, staged.SHA256Digest)
		if promErr != nil {
			if errors.Is(promErr, evidence.ErrStagedArtifactMissing) {
				if cur, cErr := s.repo.GetByID(ctx, claims.ExecutionID); cErr == nil && IsTerminal(cur.Status) {
					return s.handleTerminalSubmission(ctx, cur, claims, payload, payloadSHA)
				}
			}
			s.recordAuditBestEffort(ctx, jobSnapshot.ProjectID, "execution.result_rejected", "execution_jobs", jobSnapshot.ID, map[string]any{
				"worker_id":     claims.WorkerID,
				"relative_path": art.RelativePath,
				"reason":        classifyEvidenceError(promErr),
			})
			return IngestResultOutput{}, promErr
		}
		promoted = append(promoted, promotedEntry{
			spec:   art,
			staged: staged,
			stored: stored,
		})
	}

	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return IngestResultOutput{}, fmt.Errorf("begin result ingestion tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	lockedJob, err := s.repo.LockForUpdateTx(txCtx, tx, claims.ExecutionID)
	if err != nil {
		return IngestResultOutput{}, err
	}

	if IsTerminal(lockedJob.Status) {
		_ = tx.Rollback()
		return s.handleTerminalSubmission(ctx, lockedJob, claims, payload, payloadSHA)
	}
	if err := validateIngestionPreconditions(lockedJob, claims, payload, tcItems, expItems, regItems); err != nil {
		_ = tx.Rollback()
		s.recordAuditBestEffort(ctx, lockedJob.ProjectID, "execution.result_rejected", "execution_jobs", lockedJob.ID, map[string]any{
			"worker_id":      claims.WorkerID,
			"attempt_number": claims.AttemptNumber,
			"reason":         classifyIngestionRejection(err),
		})
		return IngestResultOutput{}, err
	}

	now := s.Now()
	projID := lockedJob.ProjectID

	// Record receipt inside atomic persistence transaction.
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  "execution.result_received",
		EntityType: "execution_jobs",
		EntityID:   lockedJob.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"worker_id":      claims.WorkerID,
			"attempt_number": lockedJob.AttemptNumber,
			"outcome":        payload.Outcome,
			"payload_sha256": payloadSHA,
			"artifact_count": len(promoted),
			"items_count":    len(payload.Items),
		},
	}); err != nil {
		return IngestResultOutput{}, fmt.Errorf("record execution.result_received audit: %w", err)
	}

	// Step job cleanly through state machine -> terminal status.
	finalJob, err := s.advanceJobForResultTx(txCtx, tx, lockedJob, payload, now)
	if err != nil {
		return IngestResultOutput{}, err
	}

	metricsBytes, err := json.Marshal(payload.Metrics)
	if err != nil {
		return IngestResultOutput{}, err
	}

	var res ResultSummary
	if err := tx.QueryRowContext(txCtx, `
INSERT INTO execution_results (
    project_id, execution_job_id, outcome, summary_metrics, ai_summary, duration_ms
)
VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, '', $5)
RETURNING id::text, execution_job_id::text, outcome, summary_metrics, ai_analysis_session_id::text, ai_summary, duration_ms, created_at`,
		lockedJob.ProjectID, lockedJob.ID, payload.Outcome, string(metricsBytes), payload.DurationMs,
	).Scan(
		&res.ID, &res.ExecutionJobID, &res.Outcome, &res.SummaryMetrics,
		&res.AIAnalysisSessionID, &res.AISummary, &res.DurationMs, &res.CreatedAt,
	); err != nil {
		return IngestResultOutput{}, fmt.Errorf("insert execution_results: %w", err)
	}

	// Persist verified evidence metadata bound strictly to (project_id, execution_result_id).
	evidenceIDByRelPath := make(map[string]string, len(promoted))
	for _, entry := range promoted {
		evItem, evErr := s.evidenceRepo.InsertTx(txCtx, tx, evidence.InsertInput{
			ProjectID:         lockedJob.ProjectID,
			ExecutionResultID: res.ID,
			EvidenceType:      entry.spec.EvidenceType,
			FileName:          entry.staged.FileName,
			StoragePath:       entry.stored.StoragePath,
			MimeType:          entry.staged.MimeType,
			SizeBytes:         entry.stored.SizeBytes,
			SHA256Digest:      entry.stored.SHA256Digest,
		})
		if evErr != nil {
			return IngestResultOutput{}, evErr
		}
		evidenceIDByRelPath[entry.spec.RelativePath] = evItem.ID
	}

	// Persist historical test_case_executions & execution_step_results without mutating master test_cases.
	isAutoReg := finalJob.Module == ModuleAutomation && (len(regItems) > 0 || isAutoRegistrationJobTx(txCtx, tx, lockedJob.ApprovalID))
	autoDefectsCreated := 0

	for _, tcItem := range tcItems {
		assertBytes, err := json.Marshal(tcItem.AssertionSummary)
		if err != nil {
			return IngestResultOutput{}, err
		}
		startedAt := now.Add(-time.Duration(tcItem.DurationMs) * time.Millisecond)
		var tcExecID string
		if err := tx.QueryRowContext(txCtx, `
INSERT INTO test_case_executions (
    project_id, execution_job_id, test_case_id, status,
    actual_result, expected_result, assertion_summary,
    browser_version, os_environment, duration_ms, triggered_by,
    started_at, finished_at
)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7::jsonb, $8, $9, $10, $11::uuid, $12, $13)
RETURNING id::text`,
			lockedJob.ProjectID, lockedJob.ID, tcItem.TestCaseID, tcItem.Status,
			tcItem.ActualResult, tcItem.ExpectedResult, string(assertBytes),
			tcItem.BrowserVersion, tcItem.OSEnvironment, tcItem.DurationMs, lockedJob.TriggeredBy,
			startedAt, now,
		).Scan(&tcExecID); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "42501" {
				_ = tx.Rollback()
				s.finalizeScopeViolation(ctx, lockedJob.ProjectID, claims.ExecutionID, claims.WorkerID, claims.AttemptNumber, tcItem.TestCaseID, payloadSHA)
				return IngestResultOutput{}, fmt.Errorf("%w: test_case %s is not approved and enabled", ErrScopeViolation, tcItem.TestCaseID)
			}
			return IngestResultOutput{}, fmt.Errorf("insert test_case_executions: %w", err)
		}

		var firstFailStep *AutomationStepResult
		var firstFailShotEvidenceID *string
		var lastShotEvidenceID *string
		for _, st := range tcItem.Steps {
			var shotEvidenceID *string
			if st.ScreenshotRelativePath != nil {
				id, ok := evidenceIDByRelPath[*st.ScreenshotRelativePath]
				if !ok {
					return IngestResultOutput{}, fmt.Errorf("%w: screenshot %q missing promoted evidence id", evidence.ErrStagedArtifactMissing, *st.ScreenshotRelativePath)
				}
				shotEvidenceID = &id
				idCopy := id
				lastShotEvidenceID = &idCopy
			}
			if st.Status == "FAIL" && firstFailStep == nil {
				stCopy := st
				firstFailStep = &stCopy
				if shotEvidenceID != nil {
					idCopy := *shotEvidenceID
					firstFailShotEvidenceID = &idCopy
				}
			}
			if _, err := tx.ExecContext(txCtx, `
INSERT INTO execution_step_results (
    project_id, test_case_execution_id, step_index, action,
    target_locator, status, actual_output, error_message,
    screenshot_evidence_id, duration_ms, executed_at
)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::uuid, $10, $11)`,
				lockedJob.ProjectID, tcExecID, st.StepIndex, st.Action,
				st.TargetLocator, st.Status, st.ActualOutput, st.ErrorMessage,
				shotEvidenceID, st.DurationMs, now,
			); err != nil {
				return IngestResultOutput{}, fmt.Errorf("insert execution_step_results: %w", err)
			}
		}

		// Automatically and idempotently create a functional defect ONLY when:
		//   1. Job is functional automation (not exploration, auto_registration, security, or source_audit)
		//   2. Job completed without infra/worker/timeout/scope failure classification (null or assertion_failure)
		//   3. test_case_execution.status == "FAIL" (never for "ERROR", "BLOCKED", "SKIPPED", "PASS")
		isFunctionalFailureClass := payload.FailureClassification == nil || *payload.FailureClassification == FailureAssertion
		if s.defectSvc != nil &&
			finalJob.Module == ModuleAutomation &&
			!isAutoReg &&
			finalJob.Status == StatusCompleted &&
			isFunctionalFailureClass &&
			tcItem.Status == "FAIL" {
			autoIn, buildErr := buildAutomatedDefectInputTx(txCtx, tx, lockedJob, res.ID, tcExecID, tcItem, firstFailStep)
			if buildErr != nil {
				return IngestResultOutput{}, buildErr
			}
			createdDef, created, defErr := s.defectSvc.CreateAutomatedTx(txCtx, tx, nil, autoIn)
			if defErr != nil {
				return IngestResultOutput{}, defErr
			}
			if created {
				autoDefectsCreated++
			}
			linkedShotEvidenceID := firstFailShotEvidenceID
			if linkedShotEvidenceID == nil {
				linkedShotEvidenceID = lastShotEvidenceID
			}
			if created && linkedShotEvidenceID != nil {
				if _, err := tx.ExecContext(txCtx, `
UPDATE evidence
SET related_finding_type = 'defect',
    related_finding_id = $1::uuid
WHERE id = $2::uuid AND project_id = $3::uuid AND related_finding_id IS NULL`,
					createdDef.ID, *linkedShotEvidenceID, lockedJob.ProjectID,
				); err != nil {
					return IngestResultOutput{}, fmt.Errorf("link screenshot evidence to automated defect: %w", err)
				}
			}
		}
	}

	var explorationIDPtr *string
	var explorationObsCount int
	if finalJob.Module == ModuleExploration {
		expCompleteIn, expErr := buildExplorationCompleteInput(lockedJob, finalJob, payload, expItems, evidenceIDByRelPath, now)
		if expErr != nil {
			return IngestResultOutput{}, expErr
		}
		persistedExp, obsCnt, expErr := exploration.CompleteFromIngestionTx(txCtx, tx, expCompleteIn)
		if expErr != nil {
			return IngestResultOutput{}, expErr
		}
		explorationIDPtr = &persistedExp.ID
		explorationObsCount = obsCnt
	}

	var targetAccountIDPtr *string
	var regStatusPtr *string
	if isAutoReg {
		if len(tcItems) > 0 {
			return IngestResultOutput{}, fmt.Errorf("%w: auto_registration job cannot submit functional test_case_id items", ErrInvalidResultPayload)
		}
		acctID, regErr := CompleteAutoRegistrationTx(txCtx, tx, s.audit, lockedJob, finalJob, payload, regItems, evidenceIDByRelPath)
		if regErr != nil {
			return IngestResultOutput{}, regErr
		}
		if acctID != "" {
			targetAccountIDPtr = &acctID
			var persistedRegStatus string
			if err := tx.QueryRowContext(txCtx, `SELECT registration_status FROM target_accounts WHERE id = $1::uuid`, acctID).Scan(&persistedRegStatus); err == nil {
				regStatusPtr = &persistedRegStatus
			}
		}
	}

	// Atomically persist security/source-audit findings inside the SAME transaction as
	// execution_results, evidence, and job finalization. Any persistence error rolls back
	// the entire transaction so a job can NEVER be marked Completed with missing findings.
	var findingsInserted, findingsDuplicates, findingsSkipped int
	if finalJob.Status == StatusCompleted {
		needsFindings := (finalJob.WorkerType == WorkerZAP && finalJob.Module == ModuleSecurity) ||
			(finalJob.WorkerType == WorkerNuclei && finalJob.Module == ModuleSecurity) ||
			(finalJob.WorkerType == WorkerSourceAudit && finalJob.Module == ModuleSourceAudit)
		if needsFindings || s.findingsPersistTx != nil {
			rawItemsJSON, mErr := json.Marshal(struct {
				Items []json.RawMessage `json:"items"`
			}{Items: payload.Items})
			if mErr != nil {
				return IngestResultOutput{}, fmt.Errorf("%w: marshal items: %v", ErrFindingsPersistenceFailed, mErr)
			}
			var pErr error
			if s.findingsPersistTx != nil {
				pErr = s.findingsPersistTx(txCtx, tx, finalJob, res.ID, rawItemsJSON)
			}
			if pErr == nil && needsFindings {
				switch {
				case finalJob.WorkerType == WorkerZAP && finalJob.Module == ModuleSecurity:
					zSum, zErr := PersistZAPFindingsFromResultTx(txCtx, tx, s.db, s.audit, finalJob, res.ID, rawItemsJSON)
					if zErr != nil {
						pErr = zErr
					} else {
						findingsInserted, findingsDuplicates, findingsSkipped = zSum.Inserted, zSum.Duplicates, zSum.Skipped
					}
				case finalJob.WorkerType == WorkerNuclei && finalJob.Module == ModuleSecurity:
					nSum, nErr := PersistNucleiFindingsFromResultTx(txCtx, tx, s.db, s.audit, finalJob, res.ID, rawItemsJSON)
					if nErr != nil {
						pErr = nErr
					} else {
						findingsInserted, findingsDuplicates, findingsSkipped = nSum.Inserted, nSum.Duplicates, nSum.Skipped
					}
				case finalJob.WorkerType == WorkerSourceAudit && finalJob.Module == ModuleSourceAudit:
					var tgtPtr *string
					var tid string
					if qErr := tx.QueryRowContext(txCtx,
						`SELECT target_id::text FROM test_plans WHERE id = $1::uuid AND project_id = $2::uuid`,
						finalJob.TestPlanID, finalJob.ProjectID,
					).Scan(&tid); qErr == nil && tid != "" {
						tgtPtr = &tid
					}
					sSum, sErr := PersistSourceAuditFindingsFromResultTx(txCtx, tx, s.db, s.audit, finalJob, res.ID, tgtPtr, rawItemsJSON)
					if sErr != nil {
						pErr = sErr
					} else {
						findingsInserted, findingsDuplicates, findingsSkipped = sSum.Inserted, sSum.Duplicates, sSum.Skipped
					}
				}
			}
			if pErr != nil {
				_ = tx.Rollback()
				s.recordAuditBestEffort(ctx, finalJob.ProjectID, "execution.findings_persistence_failed", "execution_jobs", finalJob.ID, map[string]any{
					"worker_type": finalJob.WorkerType,
					"module":      finalJob.Module,
					"reason":      "atomic_findings_persist_error",
				})
				return IngestResultOutput{}, fmt.Errorf("%w: %v", ErrFindingsPersistenceFailed, pErr)
			}
		}
	}

	persistedMeta := map[string]any{
		"result_id":                 res.ID,
		"worker_id":                 claims.WorkerID,
		"attempt_number":            finalJob.AttemptNumber,
		"outcome":                   res.Outcome,
		"job_status":                finalJob.Status,
		"payload_sha256":            payloadSHA,
		"evidence_count":            len(promoted),
		"test_case_execution_count": len(tcItems),
		"auto_defects_created":      autoDefectsCreated,
		"findings_inserted":         findingsInserted,
		"findings_duplicates":       findingsDuplicates,
		"findings_skipped":          findingsSkipped,
	}
	if explorationIDPtr != nil {
		persistedMeta["exploration_id"] = *explorationIDPtr
		persistedMeta["exploration_observations_count"] = explorationObsCount
	}
	if targetAccountIDPtr != nil {
		persistedMeta["target_account_id"] = *targetAccountIDPtr
		if regStatusPtr != nil {
			persistedMeta["registration_status"] = *regStatusPtr
		}
	}
	if payload.FailureClassification != nil {
		persistedMeta["worker_failure_classification"] = *payload.FailureClassification
	}
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  "execution.result_persisted",
		EntityType: "execution_jobs",
		EntityID:   finalJob.ID,
		ProjectID:  &projID,
		Metadata:   persistedMeta,
	}); err != nil {
		return IngestResultOutput{}, fmt.Errorf("record execution.result_persisted audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return IngestResultOutput{}, fmt.Errorf("commit result ingestion tx: %w", err)
	}

	sanitizedJob := finalJob.SanitizedForAPI()
	s.broker.PublishMetric(extractMetricPayloadFromResult(sanitizedJob.ID, res, s.Now()))
	s.broker.PublishStatus(sanitizedJob, &res, "completed")

	// Best-effort cleanup of per-execution staging directory now that blobs & metadata are committed.
	_ = s.blobStore.DeleteStagedExecution(ctx, finalJob.ProjectID, finalJob.ID)

	return IngestResultOutput{
		Idempotent:                   false,
		Job:                          sanitizedJob,
		Result:                       res,
		EvidenceCount:                len(promoted),
		TestCaseExecutionsCount:      len(tcItems),
		AutoDefectsCreated:           autoDefectsCreated,
		ExplorationID:                explorationIDPtr,
		ExplorationObservationsCount: explorationObsCount,
		TargetAccountID:              targetAccountIDPtr,
		RegistrationStatus:           regStatusPtr,
		PayloadSHA256:                payloadSHA,
	}, nil
}

func (s *Service) handleTerminalSubmission(
	ctx context.Context,
	job Job,
	claims WorkerTokenClaims,
	payload WorkerResultPayload,
	payloadSHA string,
) (IngestResultOutput, error) {
	// Cancelled or jobs belonging to another worker NEVER accept result submissions.
	if job.WorkerID == nil || *job.WorkerID != claims.WorkerID || job.AttemptNumber != claims.AttemptNumber {
		s.recordAuditBestEffort(ctx, job.ProjectID, "execution.result_rejected", "execution_jobs", job.ID, map[string]any{
			"worker_id": claims.WorkerID,
			"reason":    "worker_mismatch_on_terminal_job",
		})
		return IngestResultOutput{}, fmt.Errorf("%w: worker does not own terminal execution", ErrWorkerUnauthorized)
	}
	if job.Status == StatusCancelled {
		s.recordAuditBestEffort(ctx, job.ProjectID, "execution.result_rejected", "execution_jobs", job.ID, map[string]any{
			"worker_id": claims.WorkerID,
			"reason":    "cancelled_job_immutable",
		})
		return IngestResultOutput{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, job.Status)
	}

	var storedSHA string
	err := s.db.QueryRowContext(ctx, `
SELECT COALESCE(metadata->>'payload_sha256', '')
FROM audit_logs
WHERE entity_type = 'execution_jobs'
  AND entity_id = $1
  AND event_type = 'execution.result_persisted'
ORDER BY id DESC
LIMIT 1`, job.ID).Scan(&storedSHA)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.recordAuditBestEffort(ctx, job.ProjectID, "execution.result_rejected", "execution_jobs", job.ID, map[string]any{
				"worker_id": claims.WorkerID,
				"reason":    "terminal_job_without_result",
			})
			return IngestResultOutput{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, job.Status)
		}
		return IngestResultOutput{}, fmt.Errorf("lookup persisted payload digest: %w", err)
	}

	if storedSHA == "" || !strings.EqualFold(storedSHA, payloadSHA) {
		s.recordAuditBestEffort(ctx, job.ProjectID, "execution.result_rejected", "execution_jobs", job.ID, map[string]any{
			"worker_id":         claims.WorkerID,
			"reason":            "conflicting_terminal_result",
			"submitted_sha256":  payloadSHA,
			"persisted_sha256":  storedSHA,
			"submitted_outcome": payload.Outcome,
		})
		return IngestResultOutput{}, ErrConflictingResult
	}

	var res ResultSummary
	var evCount, tcExecCount int
	if err := s.db.QueryRowContext(ctx, `
SELECT id::text, execution_job_id::text, outcome, summary_metrics, ai_analysis_session_id::text, ai_summary, duration_ms, created_at
FROM execution_results
WHERE execution_job_id = $1::uuid`, job.ID).Scan(
		&res.ID, &res.ExecutionJobID, &res.Outcome, &res.SummaryMetrics,
		&res.AIAnalysisSessionID, &res.AISummary, &res.DurationMs, &res.CreatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return IngestResultOutput{}, fmt.Errorf("%w: %w (status=%s)", ErrInvalidTransition, ErrJobTerminal, job.Status)
		}
		return IngestResultOutput{}, fmt.Errorf("load existing execution_results for replay: %w", err)
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE execution_result_id = $1::uuid`, res.ID).Scan(&evCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM test_case_executions WHERE execution_job_id = $1::uuid`, job.ID).Scan(&tcExecCount)
	var autoDefectsCount int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM defects WHERE execution_result_id = $1::uuid AND project_id = $2::uuid AND source_type = 'automated'`, res.ID, job.ProjectID).Scan(&autoDefectsCount)

	var expIDPtr *string
	var expObsCount int
	if job.Module == ModuleExploration {
		var expID string
		if err := s.db.QueryRowContext(ctx, `SELECT id::text FROM explorations WHERE execution_job_id = $1::uuid AND project_id = $2::uuid`, job.ID, job.ProjectID).Scan(&expID); err == nil {
			expIDPtr = &expID
			_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_observations WHERE exploration_id = $1::uuid AND project_id = $2::uuid`, expID, job.ProjectID).Scan(&expObsCount)
		}
	}

	var targetAccountIDPtr *string
	var regStatusPtr *string
	if job.Module == ModuleAutomation {
		var acctID, regStat string
		if err := s.db.QueryRowContext(ctx, `SELECT id::text, registration_status FROM target_accounts WHERE created_by_execution_id = $1::uuid AND project_id = $2::uuid LIMIT 1`, job.ID, job.ProjectID).Scan(&acctID, &regStat); err == nil {
			targetAccountIDPtr = &acctID
			regStatusPtr = &regStat
		}
	}

	return IngestResultOutput{
		Idempotent:                   true,
		Job:                          job.SanitizedForAPI(),
		Result:                       res,
		EvidenceCount:                evCount,
		TestCaseExecutionsCount:      tcExecCount,
		AutoDefectsCreated:           autoDefectsCount,
		ExplorationID:                expIDPtr,
		ExplorationObservationsCount: expObsCount,
		TargetAccountID:              targetAccountIDPtr,
		RegistrationStatus:           regStatusPtr,
		PayloadSHA256:                payloadSHA,
	}, nil
}

func (s *Service) advanceJobForResultTx(
	ctx context.Context,
	tx *sql.Tx,
	cur Job,
	payload WorkerResultPayload,
	now time.Time,
) (Job, error) {
	projID := cur.ProjectID
	stepThrough := func(from Job, to string, opts TransitionOptions) (Job, error) {
		tr, err := Transition(from, to, opts, now)
		if err != nil {
			return Job{}, err
		}
		persisted, err := s.repo.PersistTransitionTx(ctx, tx, from.Status, tr.Job)
		if err != nil {
			return Job{}, err
		}
		if _, err := s.audit.RecordTx(ctx, tx, auditlog.EntryInput{
			EventType:  tr.AuditEvent.EventType,
			EntityType: tr.AuditEvent.EntityType,
			EntityID:   tr.AuditEvent.EntityID,
			ProjectID:  &projID,
			Metadata:   tr.AuditEvent.Metadata,
		}); err != nil {
			return Job{}, fmt.Errorf("record transition audit %s: %w", tr.AuditEvent.EventType, err)
		}
		return persisted, nil
	}

	if payload.Outcome == "Error" {
		targetStatus := StatusFailed
		if payload.FailureClassification != nil && *payload.FailureClassification == FailureTimeout {
			targetStatus = StatusTimedOut
		}
		opts := TransitionOptions{
			FailureClassification: payload.FailureClassification,
			ErrorMessage:          payload.ErrorDetail,
		}
		return stepThrough(cur, targetStatus, opts)
	}

	// Non-Error results (Passed, Failed, Skipped) require advancing cleanly through Collecting -> Completed.
	var err error
	if cur.Status == StatusRunning {
		cur, err = stepThrough(cur, StatusCollecting, TransitionOptions{})
		if err != nil {
			return Job{}, err
		}
	}
	return stepThrough(cur, StatusCompleted, TransitionOptions{})
}

func validateIngestionPreconditions(job Job, claims WorkerTokenClaims, payload WorkerResultPayload, tcItems []AutomationTestCaseResult, expItems []ExplorationResultItem, regItems []AutoRegistrationResultItem) error {
	if err := validateWorkerLeaseBinding(job, claims.WorkerID, claims.AttemptNumber, claims.VerifiedPlanHash); err != nil {
		return err
	}
	if payload.Outcome != "Error" && job.Status == StatusValidating {
		return fmt.Errorf("%w: non-Error outcome cannot complete directly from Validating status", ErrInvalidTransition)
	}

	if job.Module == ModuleExploration {
		if len(tcItems) > 0 || len(regItems) > 0 {
			return fmt.Errorf("%w: exploration job must not submit test_case_id or auto_registration items", ErrInvalidResultPayload)
		}
		if payload.Outcome != "Error" {
			if len(expItems) != 1 {
				return fmt.Errorf("%w: exploration job requires exactly 1 exploration result item", ErrInvalidResultPayload)
			}
		} else if len(expItems) > 1 {
			return fmt.Errorf("%w: exploration job allows at most 1 exploration result item on Error outcome", ErrInvalidResultPayload)
		}
		return nil
	}

	if len(expItems) > 0 {
		return fmt.Errorf("%w: non-exploration job must not submit exploration result items", ErrInvalidResultPayload)
	}

	frozenCases, err := ValidateFrozenTestCases(job.FrozenTestCases)
	if err != nil {
		return err
	}
	if len(regItems) > 0 {
		if job.Module != ModuleAutomation {
			return fmt.Errorf("%w: auto_registration items require automation module", ErrInvalidResultPayload)
		}
		if len(tcItems) > 0 || len(frozenCases) > 0 {
			return fmt.Errorf("%w: auto_registration items cannot coexist with functional frozen test cases", ErrInvalidResultPayload)
		}
		if len(regItems) > 1 {
			return fmt.Errorf("%w: auto_registration job allows at most 1 registration result item", ErrInvalidResultPayload)
		}
		return nil
	}

	allowedTC := make(map[string]struct{}, len(frozenCases))
	for _, tc := range frozenCases {
		allowedTC[tc.ID] = struct{}{}
	}
	for _, item := range tcItems {
		if _, ok := allowedTC[item.TestCaseID]; !ok {
			return fmt.Errorf("%w: test_case_id %s is not part of frozen_test_cases", ErrInvalidResultPayload, item.TestCaseID)
		}
	}
	return nil
}

func isAutoRegistrationJobTx(ctx context.Context, tx *sql.Tx, approvalID string) bool {
	var snapRaw []byte
	if err := tx.QueryRowContext(ctx, `SELECT plan_snapshot FROM approvals WHERE id = $1::uuid`, approvalID).Scan(&snapRaw); err != nil {
		return false
	}
	var snap planhash.PlanSnapshot
	if err := json.Unmarshal(snapRaw, &snap); err != nil {
		return false
	}
	return snap.Plan.Module == ModuleAutomation && snap.Plan.ScanMode == "auto_registration"
}

func buildExplorationCompleteInput(
	lockedJob Job,
	finalJob Job,
	payload WorkerResultPayload,
	expItems []ExplorationResultItem,
	evidenceIDByRelPath map[string]string,
	now time.Time,
) (exploration.CompleteInput, error) {
	isFailureJob := finalJob.Status == StatusFailed || finalJob.Status == StatusTimedOut || finalJob.Status == StatusCancelled
	if len(expItems) == 0 {
		summary := ""
		if payload.ErrorDetail != nil {
			summary = RedactExecutionText(*payload.ErrorDetail, 2000)
		}
		return exploration.CompleteInput{
			ProjectID:           lockedJob.ProjectID,
			ExecutionJobID:      lockedJob.ID,
			Status:              exploration.StatusFailed,
			Summary:             summary,
			ReplaceObservations: false,
			StartedAt:           lockedJob.StartedAt,
			FinishedAt:          now,
		}, nil
	}

	item := expItems[0]
	status := item.Status
	var blockedReason *string
	if isFailureJob || payload.Outcome == "Error" {
		// Timeout, cancel, or errored jobs must NEVER be marked COMPLETED.
		status = exploration.StatusFailed
	} else if status == exploration.StatusBlocked && item.BlockedReason != nil {
		cleanBlocked := RedactExecutionText(*item.BlockedReason, 1000)
		if cleanBlocked == "" {
			return exploration.CompleteInput{}, fmt.Errorf("%w: blocked_reason redacted to empty", ErrInvalidResultPayload)
		}
		blockedReason = &cleanBlocked
	}

	obsInputs := make([]exploration.ObservationInput, 0, len(item.Observations))
	for _, obs := range item.Observations {
		ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(obs.ObservedAt))
		if err != nil {
			ts, err = time.Parse(time.RFC3339, strings.TrimSpace(obs.ObservedAt))
			if err != nil {
				return exploration.CompleteInput{}, fmt.Errorf("%w: invalid observation observed_at: %v", ErrInvalidResultPayload, err)
			}
		}

		var shotID, domID *string
		if obs.ScreenshotRelativePath != nil {
			id, ok := evidenceIDByRelPath[*obs.ScreenshotRelativePath]
			if !ok {
				return exploration.CompleteInput{}, fmt.Errorf("%w: screenshot %q missing promoted evidence id", evidence.ErrStagedArtifactMissing, *obs.ScreenshotRelativePath)
			}
			shotID = &id
		}
		if obs.DOMSnapshotRelativePath != nil {
			id, ok := evidenceIDByRelPath[*obs.DOMSnapshotRelativePath]
			if !ok {
				return exploration.CompleteInput{}, fmt.Errorf("%w: dom_snapshot %q missing promoted evidence id", evidence.ErrStagedArtifactMissing, *obs.DOMSnapshotRelativePath)
			}
			domID = &id
		}

		obsInputs = append(obsInputs, exploration.ObservationInput{
			ObservationType:       obs.ObservationType,
			ObservedURL:           RedactExecutionText(obs.ObservedURL, exploration.MaxObservedURLLength),
			PageTitle:             RedactExecutionText(obs.PageTitle, exploration.MaxPageTitleRunes),
			DOMSelectorCandidates: obs.DOMSelectorCandidates,
			FormFields:            obs.FormFields,
			ObservationNotes:      RedactExecutionText(obs.ObservationNotes, 4000),
			ScreenshotEvidenceID:  shotID,
			DOMSnapshotEvidenceID: domID,
			ObservedAt:            ts.UTC(),
		})
	}

	return exploration.CompleteInput{
		ProjectID:           lockedJob.ProjectID,
		ExecutionJobID:      lockedJob.ID,
		Status:              status,
		PagesVisited:        item.PagesVisited,
		FormsDetected:       item.FormsDetected,
		Summary:             RedactExecutionText(item.Summary, 4000),
		BlockedReason:       blockedReason,
		Observations:        obsInputs,
		ReplaceObservations: true,
		StartedAt:           lockedJob.StartedAt,
		FinishedAt:          now,
	}, nil
}

func (s *Service) finalizeScopeViolation(
	ctx context.Context,
	projectID string,
	executionID string,
	workerID string,
	attemptNumber int,
	testCaseID string,
	payloadSHA string,
) {
	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		s.recordAuditBestEffort(ctx, projectID, "execution.result_rejected", "execution_jobs", executionID, map[string]any{
			"worker_id":      workerID,
			"attempt_number": attemptNumber,
			"test_case_id":   testCaseID,
			"payload_sha256": payloadSHA,
			"reason":         "test_case_not_approved_or_disabled",
		})
		return
	}
	defer func() {
		_ = tx.Rollback()
	}()

	curJob, err := s.repo.LockForUpdateTx(txCtx, tx, executionID)
	if err != nil {
		return
	}

	projID := curJob.ProjectID
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  "execution.result_rejected",
		EntityType: "execution_jobs",
		EntityID:   curJob.ID,
		ProjectID:  &projID,
		Metadata: map[string]any{
			"worker_id":      workerID,
			"attempt_number": attemptNumber,
			"test_case_id":   testCaseID,
			"payload_sha256": payloadSHA,
			"reason":         "test_case_not_approved_or_disabled",
		},
	}); err != nil {
		return
	}

	if !IsTerminal(curJob.Status) {
		failClass := FailureScopeViolation
		errMsg := fmt.Sprintf("test_case %s is not approved and enabled", testCaseID)
		tr, tErr := Transition(curJob, StatusFailed, TransitionOptions{
			FailureClassification: &failClass,
			ErrorMessage:          &errMsg,
			Reason:                "test_case_not_approved_or_disabled",
		}, s.Now())
		if tErr != nil {
			return
		}
		persisted, pErr := s.repo.PersistTransitionTx(txCtx, tx, curJob.Status, tr.Job)
		if pErr != nil {
			return
		}
		if _, aErr := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
			EventType:  tr.AuditEvent.EventType,
			EntityType: tr.AuditEvent.EntityType,
			EntityID:   tr.AuditEvent.EntityID,
			ProjectID:  &projID,
			Metadata:   tr.AuditEvent.Metadata,
		}); aErr != nil {
			return
		}
		curJob = persisted
		if curJob.Module == ModuleExploration {
			_ = exploration.MarkFailedTx(txCtx, tx, curJob.ProjectID, curJob.ID, errMsg, s.Now())
		}
	}

	if err := tx.Commit(); err != nil {
		return
	}
	if IsTerminal(curJob.Status) {
		s.broker.PublishStatus(curJob, nil, "")
		_ = s.blobStore.DeleteStagedExecution(ctx, curJob.ProjectID, curJob.ID)
	}
}

func (s *Service) recordAuditBestEffort(ctx context.Context, projectID, eventType, entityType, entityID string, meta map[string]any) {
	txCtx, cancel := s.withTxTimeout(ctx)
	defer cancel()

	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return
	}
	defer func() {
		_ = tx.Rollback()
	}()
	pID := projectID
	if _, err := s.audit.RecordTx(txCtx, tx, auditlog.EntryInput{
		EventType:  eventType,
		EntityType: entityType,
		EntityID:   entityID,
		ProjectID:  &pID,
		Metadata:   meta,
	}); err != nil {
		return
	}
	_ = tx.Commit()
}

func isValidOutcome(s string) bool {
	switch s {
	case "Passed", "Failed", "Skipped", "Error":
		return true
	default:
		return false
	}
}

func isValidOutcomeV11(s string) bool {
	return isValidOutcome(s) || s == "Blocked"
}

func isValidStepOrCaseStatus(s string) bool {
	switch s {
	case "PASS", "FAIL", "BLOCKED", "SKIPPED", "ERROR":
		return true
	default:
		return false
	}
}

func classifyEvidenceError(err error) string {
	switch {
	case errors.Is(err, evidence.ErrFileTooLarge):
		return "file_too_large"
	case errors.Is(err, evidence.ErrHashMismatch):
		return "sha256_mismatch"
	case errors.Is(err, evidence.ErrUnsupportedMediaType):
		return "unsupported_media_type"
	case errors.Is(err, evidence.ErrUnsafePath):
		return "unsafe_path_or_symlink"
	case errors.Is(err, evidence.ErrStagedArtifactMissing):
		return "staged_artifact_missing"
	default:
		return "validation_error"
	}
}

func classifyIngestionRejection(err error) string {
	switch {
	case errors.Is(err, ErrWorkerUnauthorized):
		return "worker_unauthorized"
	case errors.Is(err, ErrJobTerminal), errors.Is(err, ErrInvalidTransition):
		return "invalid_job_state"
	case errors.Is(err, ErrInvalidResultPayload):
		return "invalid_payload"
	default:
		return "ingestion_rejected"
	}
}

func buildAutomatedDefectInputTx(
	ctx context.Context,
	tx *sql.Tx,
	job Job,
	execResultID string,
	tcExecID string,
	tcItem AutomationTestCaseResult,
	failStep *AutomationStepResult,
) (defect.CreateAutomatedInput, error) {
	var tcCode, tcTitle, tcPriority string
	err := tx.QueryRowContext(ctx, `
SELECT test_case_code, title, priority
FROM test_cases
WHERE id = $1::uuid AND project_id = $2::uuid`,
		tcItem.TestCaseID, job.ProjectID,
	).Scan(&tcCode, &tcTitle, &tcPriority)
	if err != nil {
		return defect.CreateAutomatedInput{}, fmt.Errorf("load test case metadata for auto defect: %w", err)
	}

	title := fmt.Sprintf("[%s] %s — Functional verification failed", strings.TrimSpace(tcCode), strings.TrimSpace(tcTitle))
	if r := []rune(title); len(r) > defect.MaxTitleLength {
		title = string(r[:defect.MaxTitleLength])
	}

	defectType := defect.DefectTypeAssertion
	var stepIndex *int
	var stepDesc string
	if failStep != nil {
		idxCopy := failStep.StepIndex
		stepIndex = &idxCopy
		defectType = inferDefectTypeFromStep(*failStep)
		errText := ""
		if failStep.ErrorMessage != nil {
			errText = strings.TrimSpace(*failStep.ErrorMessage)
		}
		stepDesc = fmt.Sprintf("Failed at step %d (%s on %s): %s %s",
			failStep.StepIndex, failStep.Action, failStep.TargetLocator, failStep.ActualOutput, errText)
	}
	desc := strings.TrimSpace(stepDesc)
	if desc == "" {
		desc = strings.TrimSpace(tcItem.ActualResult)
	}
	if r := []rune(desc); len(r) > defect.MaxTextLength {
		desc = string(r[:defect.MaxTextLength])
	}

	createdBy := job.TriggeredBy
	return defect.CreateAutomatedInput{
		ProjectID:           job.ProjectID,
		ExecutionResultID:   execResultID,
		TestCaseID:          tcItem.TestCaseID,
		TestCaseExecutionID: tcExecID,
		Title:               title,
		Description:         desc,
		DefectType:          defectType,
		Priority:            mapTestCasePriorityToDefectPriority(tcPriority),
		ExpectedBehavior:    tcItem.ExpectedResult,
		ActualBehavior:      tcItem.ActualResult,
		StepIndex:           stepIndex,
		CreatedBy:           &createdBy,
	}, nil
}

func mapTestCasePriorityToDefectPriority(tcPriority string) string {
	switch strings.TrimSpace(tcPriority) {
	case "Critical":
		return defect.PriorityBlocker
	case "High":
		return defect.PriorityHigh
	case "Medium":
		return defect.PriorityMedium
	case "Low":
		return defect.PriorityLow
	default:
		return defect.PriorityHigh
	}
}

func inferDefectTypeFromStep(st AutomationStepResult) string {
	act := strings.ToLower(strings.TrimSpace(st.Action))
	switch {
	case strings.Contains(act, "goto"), strings.Contains(act, "navigate"), strings.Contains(act, "url"):
		return defect.DefectTypeNavigation
	case strings.Contains(act, "fill"), strings.Contains(act, "select"), strings.Contains(act, "check"):
		return defect.DefectTypeForm
	case strings.Contains(act, "assert"), strings.Contains(act, "expect"):
		return defect.DefectTypeAssertion
	case strings.Contains(act, "click"), strings.Contains(act, "hover"):
		return defect.DefectTypeUI
	default:
		return defect.DefectTypeAssertion
	}
}
