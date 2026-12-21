package handlers

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// EvidenceHandler serves QA Engineer-authenticated /executions/{id}/evidence and /evidence/{id}/download endpoints.
type EvidenceHandler struct {
	evSvc  *evidence.Service
	logger *slog.Logger
}

// NewEvidenceHandler constructs an EvidenceHandler.
func NewEvidenceHandler(evSvc *evidence.Service, logger *slog.Logger) *EvidenceHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &EvidenceHandler{
		evSvc:  evSvc,
		logger: logger,
	}
}

// EvidenceItemDTO matches OpenAPI EvidenceItem without exposing internal StoragePath.
type EvidenceItemDTO struct {
	ID                 string  `json:"id"`
	ExecutionResultID  string  `json:"execution_result_id"`
	EvidenceType       string  `json:"evidence_type"`
	FileName           string  `json:"file_name"`
	MimeType           string  `json:"mime_type"`
	SizeBytes          int64   `json:"size_bytes"`
	SHA256Digest       string  `json:"sha256_digest"`
	RelatedFindingType *string `json:"related_finding_type"`
	RelatedFindingID   *string `json:"related_finding_id"`
	CreatedAt          string  `json:"created_at"`
}

// EvidenceListResponseDTO matches OpenAPI GET /executions/{executionId}/evidence response.
type EvidenceListResponseDTO struct {
	Items []EvidenceItemDTO `json:"items"`
}

// LinkEvidenceRequestDTO matches OpenAPI POST /evidence/{evidenceId}/link request.
type LinkEvidenceRequestDTO struct {
	RelatedFindingType *string `json:"related_finding_type"`
	RelatedFindingID   *string `json:"related_finding_id"`
}

// RequireValidEvidenceID validates {evidenceId} path parameter as a canonical UUID.
func (h *EvidenceHandler) RequireValidEvidenceID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := project.NormalizeUUID(chi.URLParam(r, "evidenceId")); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid evidence identifier", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner resolves project ownership for middleware.RequireResourceOwner on /evidence/{evidenceId}/*.
func (h *EvidenceHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.evSvc == nil {
		return "", errors.New("evidence service unavailable")
	}
	ownerID, err := h.evSvc.LookupEvidenceOwnerID(ctx, chi.URLParam(r, "evidenceId"))
	if errors.Is(err, evidence.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	if err != nil {
		return "", err
	}
	return ownerID, nil
}

// HandleListForExecution handles GET /api/v1/executions/{executionId}/evidence.
func (h *EvidenceHandler) HandleListForExecution(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.evSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Evidence service unavailable", nil)
		return
	}

	execID := chi.URLParam(r, "executionId")
	items, err := h.evSvc.ListByExecution(r.Context(), u.ID, execID)
	if err != nil {
		h.writeError(w, r, "evidence_list_failed_internal", err)
		return
	}

	dtos := make([]EvidenceItemDTO, 0, len(items))
	for _, it := range items {
		dtos = append(dtos, toEvidenceItemDTO(it))
	}
	httpx.WriteJSON(w, http.StatusOK, EvidenceListResponseDTO{Items: dtos})
}

// HandleDownload handles GET /api/v1/evidence/{evidenceId}/download after SHA-256 integrity verification.
func (h *EvidenceHandler) HandleDownload(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.evSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Evidence service unavailable", nil)
		return
	}

	evidenceID := chi.URLParam(r, "evidenceId")
	stream, err := h.evSvc.OpenDownload(r.Context(), u.ID, httpx.ExtractClientIP(r), evidenceID)
	if err != nil {
		h.writeError(w, r, "evidence_download_failed_internal", err)
		return
	}
	defer func() { _ = stream.Reader.Close() }()

	safeName := strings.ReplaceAll(evidence.SanitizeFileName(stream.Item.FileName), `"`, "")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeName+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(stream.SizeBytes, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Evidence-SHA256", stream.Item.SHA256Digest)
	w.WriteHeader(http.StatusOK)

	if _, err := io.Copy(w, stream.Reader); err != nil {
		h.logger.Warn("evidence_download_stream_interrupted",
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.String("evidence_id", evidenceID),
			slog.Any("error", err),
		)
	}
}

// HandleLinkFinding handles POST /api/v1/evidence/{evidenceId}/link.
func (h *EvidenceHandler) HandleLinkFinding(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.evSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Evidence service unavailable", nil)
		return
	}
	var req LinkEvidenceRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.RelatedFindingType == nil || req.RelatedFindingID == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'related_finding_type' and 'related_finding_id' are required", nil)
		return
	}

	updated, err := h.evSvc.LinkToFinding(
		r.Context(),
		u.ID,
		httpx.ExtractClientIP(r),
		chi.URLParam(r, "evidenceId"),
		*req.RelatedFindingType,
		*req.RelatedFindingID,
	)
	if err != nil {
		h.writeError(w, r, "evidence_link_finding_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toEvidenceItemDTO(updated))
}

func (h *EvidenceHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, evidence.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Evidence, finding, or execution resource not found", nil)
	case errors.Is(err, evidence.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this evidence resource", nil)
	case errors.Is(err, evidence.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid evidence request parameters", nil)
	case errors.Is(err, evidence.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Evidence links cannot be modified on an archived project", nil)
	case errors.Is(err, evidence.ErrHashMismatch), errors.Is(err, evidence.ErrUnsafePath):
		httpx.WriteError(w, r, http.StatusConflict, "EVIDENCE_INTEGRITY_MISMATCH", "Evidence artifact failed SHA-256 integrity or safety verification", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.Any("error", err),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal evidence retrieval failure", nil)
	}
}

func toEvidenceItemDTO(it evidence.Item) EvidenceItemDTO {
	return EvidenceItemDTO{
		ID:                 it.ID,
		ExecutionResultID:  it.ExecutionResultID,
		EvidenceType:       it.EvidenceType,
		FileName:           it.FileName,
		MimeType:           it.MimeType,
		SizeBytes:          it.SizeBytes,
		SHA256Digest:       it.SHA256Digest,
		RelatedFindingType: it.RelatedFindingType,
		RelatedFindingID:   it.RelatedFindingID,
		CreatedAt:          it.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}
