package handlers

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
)

const multipartFormOverheadBytes int64 = 256 << 10

// WorkerIngestHandler serves worker-authenticated ingestion & token renewal routes under
// /api/v1/internal/executions/{executionId}/*.
type WorkerIngestHandler struct {
	execSvc          *execution.Service
	logger           *slog.Logger
	maxResultBytes   int64
	maxArtifactBytes int64
}

// NewWorkerIngestHandler constructs a WorkerIngestHandler with explicit payload bounds.
func NewWorkerIngestHandler(
	execSvc *execution.Service,
	logger *slog.Logger,
	maxResultBytes int64,
	maxArtifactBytes int64,
) *WorkerIngestHandler {
	if logger == nil {
		logger = slog.Default()
	}
	if maxResultBytes <= 0 {
		maxResultBytes = execution.DefaultMaxResultPayloadBytes
	}
	if maxArtifactBytes <= 0 {
		maxArtifactBytes = execution.DefaultMaxArtifactBytes
	}
	return &WorkerIngestHandler{
		execSvc:          execSvc,
		logger:           logger,
		maxResultBytes:   maxResultBytes,
		maxArtifactBytes: maxArtifactBytes,
	}
}

// WorkerTokenRenewResponseDTO matches OpenAPI WorkerTokenRenewResponse.
type WorkerTokenRenewResponseDTO struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
	ExpiresIn int64  `json:"expires_in"`
}

// StagedEvidenceResponseDTO matches OpenAPI StagedEvidenceResponse without internal staging paths.
type StagedEvidenceResponseDTO struct {
	ExecutionID  string `json:"execution_id"`
	EvidenceType string `json:"evidence_type"`
	RelativePath string `json:"relative_path"`
	FileName     string `json:"file_name"`
	MimeType     string `json:"mime_type"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256Digest string `json:"sha256_digest"`
	StagedAt     string `json:"staged_at"`
}

// WorkerResultIngestResponseDTO matches OpenAPI WorkerResultIngestResponse.
type WorkerResultIngestResponseDTO struct {
	Idempotent              bool               `json:"idempotent"`
	Job                     ExecutionJobDTO    `json:"job"`
	Result                  ExecutionResultDTO `json:"result"`
	EvidenceCount           int                `json:"evidence_count"`
	TestCaseExecutionsCount int                `json:"test_case_executions_count"`
	PayloadSHA256           string             `json:"payload_sha256"`
}

// HandleRenewToken handles POST /api/v1/internal/executions/{executionId}/token/renew.
func (h *WorkerIngestHandler) HandleRenewToken(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.AuthenticatedWorkerFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	minted, err := h.execSvc.RenewWorkerToken(r.Context(), claims)
	if err != nil {
		h.writeError(w, r, "worker_token_renew_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, WorkerTokenRenewResponseDTO{
		Token:     minted.Token,
		ExpiresAt: minted.ExpiresAt.UTC().Format(time.RFC3339),
		ExpiresIn: minted.ExpiresIn,
	})
}

// HandleStageEvidence handles POST /api/v1/internal/executions/{executionId}/evidence.
func (h *WorkerIngestHandler) HandleStageEvidence(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.AuthenticatedWorkerFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, h.maxArtifactBytes+multipartFormOverheadBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Expected multipart/form-data upload", nil)
		return
	}

	var evidenceType, relPath, mimeType, shaDigest string
	var staged *evidence.StagedBlob

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				httpx.WriteError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Uploaded evidence exceeds size ceiling", nil)
				return
			}
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Malformed multipart evidence stream", nil)
			return
		}

		name := part.FormName()
		if name == "file" {
			if staged != nil {
				_ = part.Close()
				httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Only one file part is permitted per request", nil)
				return
			}
			if evidenceType == "" || relPath == "" || mimeType == "" {
				_ = part.Close()
				httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields evidence_type, relative_path, and mime_type must precede file part", nil)
				return
			}
			res, stageErr := h.execSvc.StageWorkerEvidence(r.Context(), claims, relPath, evidenceType, mimeType, shaDigest, part)
			_ = part.Close()
			if stageErr != nil {
				h.writeError(w, r, "worker_evidence_stage_failed_internal", stageErr)
				return
			}
			staged = &res
			continue
		}

		rawField, readErr := io.ReadAll(io.LimitReader(part, 4096))
		_ = part.Close()
		if readErr != nil {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Failed reading multipart metadata field", nil)
			return
		}
		val := strings.TrimSpace(string(rawField))
		switch name {
		case "evidence_type":
			evidenceType = val
		case "relative_path":
			relPath = val
		case "mime_type":
			mimeType = val
		case "sha256_digest":
			shaDigest = val
		default:
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Unsupported multipart form field", nil)
			return
		}
	}

	if staged == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Missing required file part", nil)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, StagedEvidenceResponseDTO{
		ExecutionID:  staged.ExecutionID,
		EvidenceType: staged.EvidenceType,
		RelativePath: staged.RelativePath,
		FileName:     staged.FileName,
		MimeType:     staged.MimeType,
		SizeBytes:    staged.SizeBytes,
		SHA256Digest: staged.SHA256Digest,
		StagedAt:     staged.StagedAt.UTC().Format(time.RFC3339Nano),
	})
}

// HandleIngestResult handles POST /api/v1/internal/executions/{executionId}/result.
func (h *WorkerIngestHandler) HandleIngestResult(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.AuthenticatedWorkerFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Worker authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, h.maxResultBytes+4096)
	out, err := h.execSvc.IngestWorkerResult(r.Context(), claims, r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			httpx.WriteError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Worker result payload exceeds allowed limit", nil)
			return
		}
		h.writeError(w, r, "worker_result_ingest_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, WorkerResultIngestResponseDTO{
		Idempotent:              out.Idempotent,
		Job:                     toExecutionJobDTO(out.Job),
		Result:                  toExecutionResultDTO(out.Result),
		EvidenceCount:           out.EvidenceCount,
		TestCaseExecutionsCount: out.TestCaseExecutionsCount,
		PayloadSHA256:           out.PayloadSHA256,
	})
}

func (h *WorkerIngestHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, execution.ErrNotFound), errors.Is(err, evidence.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution resource not found", nil)
	case errors.Is(err, execution.ErrWorkerUnauthorized):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Worker is not authorized for this execution lease", nil)
	case errors.Is(err, evidence.ErrUploadConcurrencyLimit):
		httpx.WriteError(w, r, http.StatusTooManyRequests, "TOO_MANY_REQUESTS", "Evidence upload capacity reached; retry shortly", nil)
	case errors.Is(err, evidence.ErrFileTooLarge), errors.Is(err, evidence.ErrExecutionQuotaExceeded):
		httpx.WriteError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Payload or artifact exceeds maximum allowed size or execution quota", nil)
	case errors.Is(err, evidence.ErrUnsupportedMediaType):
		httpx.WriteError(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Unsupported or unsafe evidence media type", nil)
	case errors.Is(err, execution.ErrScopeViolation):
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "SCOPE_VIOLATION", "Execution violates authorized target or approved test case policy", nil)
	case errors.Is(err, evidence.ErrUnsafePath),
		errors.Is(err, evidence.ErrHashMismatch),
		errors.Is(err, evidence.ErrStagedArtifactMissing),
		errors.Is(err, evidence.ErrScrubFailed):
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "EVIDENCE_VALIDATION_FAILED", "Evidence validation, hash check, redaction, or staging check failed", nil)
	case errors.Is(err, execution.ErrInvalidResultPayload),
		errors.Is(err, execution.ErrValidation),
		errors.Is(err, evidence.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid worker result or evidence payload", nil)
	case errors.Is(err, execution.ErrConflictingResult):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICTING_EXECUTION_RESULT", "Conflicting result rejected for already finalized execution", nil)
	case errors.Is(err, execution.ErrJobTerminal),
		errors.Is(err, execution.ErrInvalidTransition),
		errors.Is(err, execution.ErrWorkerRenewalWindowClosed):
		httpx.WriteError(w, r, http.StatusConflict, "INVALID_STATE_TRANSITION", "Execution state does not allow this worker operation", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.Any("error", err),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal worker ingestion failure", nil)
	}
}
