package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/export"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
)

// SourceAuditHandler serves /projects/{projectId}/source-audit-findings* and /source-audit-findings/{findingId} endpoints.
type SourceAuditHandler struct {
	svc    *sourceaudit.Service
	logger *slog.Logger
}

func NewSourceAuditHandler(svc *sourceaudit.Service, logger *slog.Logger) *SourceAuditHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &SourceAuditHandler{svc: svc, logger: logger}
}

type UpdateTriageStatusRequestDTO struct {
	Status     *string `json:"status"`
	TriageNote *string `json:"triage_note"`
}

type SourceAuditFindingDTO struct {
	ID                  string  `json:"id"`
	ProjectID           string  `json:"project_id"`
	ExecutionResultID   string  `json:"execution_result_id"`
	TargetID            *string `json:"target_id"`
	CommitSHA           string  `json:"commit_sha"`
	AnalyzerSource      string  `json:"analyzer_source"`
	FindingCategory     string  `json:"finding_category"`
	Verdict             string  `json:"verdict"`
	Severity            *string `json:"severity"`
	Title               string  `json:"title"`
	Rationale           string  `json:"rationale"`
	FilePath            string  `json:"file_path"`
	LineStart           *int    `json:"line_start"`
	LineEnd             *int    `json:"line_end"`
	CodeSnippetRedacted string  `json:"code_snippet_redacted"`
	Remediation         string  `json:"remediation"`
	Status              string  `json:"status"`
	TriageNote          string  `json:"triage_note"`
	Fingerprint         *string `json:"fingerprint"`
	CreatedAt           string  `json:"created_at"`
	UpdatedAt           string  `json:"updated_at"`
}

type SourceAuditFindingDetailDTO struct {
	SourceAuditFindingDTO
	TargetName *string           `json:"target_name"`
	RepoURL    *string           `json:"repo_url"`
	Evidence   []EvidenceItemDTO `json:"evidence"`
}

type PaginatedSourceAuditFindingsDTO struct {
	Items      []SourceAuditFindingDTO `json:"items"`
	Summary    map[string]int          `json:"summary"`
	Pagination sourceaudit.Pagination  `json:"pagination"`
}

func (h *SourceAuditHandler) RequireValidFindingID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := project.NormalizeUUID(chi.URLParam(r, "findingId")); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'findingId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *SourceAuditHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.svc == nil {
		return "", errors.New("sourceaudit service unavailable")
	}
	ownerID, err := h.svc.LookupFindingOwnerID(ctx, chi.URLParam(r, "findingId"))
	if errors.Is(err, sourceaudit.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	return ownerID, err
}

func (h *SourceAuditHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Source audit finding service unavailable", nil)
		return
	}
	filter, msg, ok := parseSourceAuditListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", msg, nil)
		return
	}
	res, err := h.svc.List(r.Context(), u.ID, chi.URLParam(r, "projectId"), filter)
	if err != nil {
		h.writeError(w, r, "source_audit_list_failed_internal", err)
		return
	}
	items := make([]SourceAuditFindingDTO, 0, len(res.Items))
	for _, it := range res.Items {
		items = append(items, toSourceAuditFindingDTO(it))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedSourceAuditFindingsDTO{
		Items:      items,
		Summary:    res.Summary,
		Pagination: res.Pagination,
	})
}

func (h *SourceAuditHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Source audit finding service unavailable", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "findingId"))
	if err != nil {
		h.writeError(w, r, "source_audit_detail_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toSourceAuditFindingDetailDTO(det))
}

func (h *SourceAuditHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Source audit finding service unavailable", nil)
		return
	}
	var req UpdateTriageStatusRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Status == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'status' is required", nil)
		return
	}
	updated, err := h.svc.Update(r.Context(), sourceaudit.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, chi.URLParam(r, "findingId"), sourceaudit.UpdateInput{
		Status:     *req.Status,
		TriageNote: req.TriageNote,
	})
	if err != nil {
		h.writeError(w, r, "source_audit_update_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toSourceAuditFindingDetailDTO(updated))
}

func (h *SourceAuditHandler) HandleExport(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Source audit finding service unavailable", nil)
		return
	}
	format, ok := parseExportFormat(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter 'format' must be 'csv' or 'xlsx'", nil)
		return
	}
	filter, msg, ok := parseSourceAuditListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", msg, nil)
		return
	}
	qCtx, cancel := context.WithTimeout(r.Context(), export.DefaultExportQueryTimeout)
	defer cancel()

	projectID := chi.URLParam(r, "projectId")
	items, truncated, err := h.svc.ListForExport(qCtx, u.ID, projectID, filter, export.DefaultMaxExportRows)
	if err != nil {
		h.writeError(w, r, "source_audit_export_failed_internal", err)
		return
	}
	writeTableExport(w, r, h.logger, format, "source-audit-findings-"+projectID, export.BuildSourceAuditFindingsTable(items), truncated)
}

func parseSourceAuditListFilter(r *http.Request) (sourceaudit.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := sourceaudit.ListFilter{Page: sourceaudit.DefaultPage, Limit: sourceaudit.DefaultLimit}

	for _, pair := range []struct {
		key string
		dst **string
	}{
		{"execution_result_id", &filter.ExecutionResultID},
		{"target_id", &filter.TargetID},
	} {
		if q.Has(pair.key) {
			val := strings.TrimSpace(q.Get(pair.key))
			if _, ok := project.NormalizeUUID(val); !ok {
				return sourceaudit.ListFilter{}, "Query parameter '" + pair.key + "' must be a valid UUID", false
			}
			*pair.dst = &val
		}
	}
	if q.Has("verdict") {
		v := strings.TrimSpace(q.Get("verdict"))
		if !sourceaudit.IsValidVerdict(v) {
			return sourceaudit.ListFilter{}, "Invalid verdict filter", false
		}
		filter.Verdict = &v
	}
	if q.Has("severity") {
		v := strings.TrimSpace(q.Get("severity"))
		if !sourceaudit.IsValidSeverity(v) {
			return sourceaudit.ListFilter{}, "Invalid severity filter", false
		}
		filter.Severity = &v
	}
	if q.Has("status") {
		v := strings.TrimSpace(q.Get("status"))
		if !sourceaudit.IsValidStatus(v) {
			return sourceaudit.ListFilter{}, "Invalid status filter", false
		}
		filter.Status = &v
	}
	if q.Has("finding_category") {
		v := strings.TrimSpace(q.Get("finding_category"))
		if !sourceaudit.IsValidCategory(v) {
			return sourceaudit.ListFilter{}, "Invalid finding_category filter", false
		}
		filter.FindingCategory = &v
	}
	if q.Has("search") {
		v := q.Get("search")
		filter.Search = &v
	}
	if q.Has("page") {
		p, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || p < 1 {
			return sourceaudit.ListFilter{}, "Query parameter 'page' must be >= 1", false
		}
		filter.Page = p
	}
	if q.Has("limit") {
		l, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || l < 1 || l > sourceaudit.MaxLimit {
			return sourceaudit.ListFilter{}, "Query parameter 'limit' must be 1..100", false
		}
		filter.Limit = l
	}
	if _, err := sourceaudit.NormalizeListFilter(filter); err != nil {
		return sourceaudit.ListFilter{}, "Invalid source audit finding query parameters", false
	}
	return filter, "", true
}

func (h *SourceAuditHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, sourceaudit.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid source audit finding payload or parameters", nil)
	case errors.Is(err, sourceaudit.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or source audit finding not found", nil)
	case errors.Is(err, sourceaudit.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this source audit finding", nil)
	case errors.Is(err, sourceaudit.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Source audit findings cannot be modified on an archived project", nil)
	default:
		h.logger.Error(logEvent, slog.String("request_id", chimw.GetReqID(r.Context())), slog.Any("error", err))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal source audit finding operation error", nil)
	}
}

func toSourceAuditFindingDTO(saf sourceaudit.Finding) SourceAuditFindingDTO {
	return SourceAuditFindingDTO{
		ID:                  saf.ID,
		ProjectID:           saf.ProjectID,
		ExecutionResultID:   saf.ExecutionResultID,
		TargetID:            saf.TargetID,
		CommitSHA:           saf.CommitSHA,
		AnalyzerSource:      saf.AnalyzerSource,
		FindingCategory:     saf.FindingCategory,
		Verdict:             saf.Verdict,
		Severity:            saf.Severity,
		Title:               saf.Title,
		Rationale:           saf.Rationale,
		FilePath:            saf.FilePath,
		LineStart:           saf.LineStart,
		LineEnd:             saf.LineEnd,
		CodeSnippetRedacted: saf.CodeSnippetRedacted,
		Remediation:         saf.Remediation,
		Status:              saf.Status,
		TriageNote:          saf.TriageNote,
		Fingerprint:         saf.Fingerprint,
		CreatedAt:           saf.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:           saf.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func toSourceAuditFindingDetailDTO(d sourceaudit.Detail) SourceAuditFindingDetailDTO {
	ev := make([]EvidenceItemDTO, 0, len(d.Evidence))
	for _, it := range d.Evidence {
		ev = append(ev, toEvidenceItemDTO(it))
	}
	return SourceAuditFindingDetailDTO{
		SourceAuditFindingDTO: toSourceAuditFindingDTO(d.Finding),
		TargetName:            d.TargetName,
		RepoURL:               d.RepoURL,
		Evidence:              ev,
	}
}
