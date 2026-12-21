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

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/report"
)

// ReportHandler serves /projects/{projectId}/reports, /reports/{reportId}, and /reports/{reportId}/export.
type ReportHandler struct {
	svc    *report.Service
	logger *slog.Logger
}

// NewReportHandler constructs a ReportHandler.
func NewReportHandler(svc *report.Service, logger *slog.Logger) *ReportHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ReportHandler{svc: svc, logger: logger}
}

// CreateReportRequestDTO mirrors OpenAPI CreateReportRequest.
type CreateReportRequestDTO struct {
	Title                *string  `json:"title"`
	IncludedExecutionIDs []string `json:"included_execution_ids"`
}

// ReportDTO mirrors OpenAPI Report.
type ReportDTO struct {
	ID                   string              `json:"id"`
	ProjectID            string              `json:"project_id"`
	Title                string              `json:"title"`
	IncludedExecutionIDs []string            `json:"included_execution_ids"`
	SummaryStats         report.SummaryStats `json:"summary_stats"`
	ExecutiveSummary     string              `json:"executive_summary"`
	ReportBodyMarkdown   string              `json:"report_body_markdown"`
	AISessionID          *string             `json:"ai_session_id"`
	GeneratedBy          string              `json:"generated_by"`
	CreatedAt            string              `json:"created_at"`
}

// PaginatedReportsDTO mirrors OpenAPI PaginatedReports.
type PaginatedReportsDTO struct {
	Items      []ReportDTO       `json:"items"`
	Pagination report.Pagination `json:"pagination"`
}

// RequireValidReportID validates that reportId path param is a canonical UUID.
func (h *ReportHandler) RequireValidReportID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := project.NormalizeUUID(chi.URLParam(r, "reportId")); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'reportId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner resolves project owner user ID for middleware ownership enforcement.
func (h *ReportHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.svc == nil {
		return "", errors.New("report service unavailable")
	}
	ownerID, err := h.svc.LookupReportOwnerID(ctx, chi.URLParam(r, "reportId"))
	if errors.Is(err, report.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	return ownerID, err
}

// HandleList serves GET /api/v1/projects/{projectId}/reports.
func (h *ReportHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Report service unavailable", nil)
		return
	}
	filter, msg, ok := parseReportListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", msg, nil)
		return
	}

	res, err := h.svc.List(r.Context(), u.ID, chi.URLParam(r, "projectId"), filter)
	if err != nil {
		h.writeError(w, r, "report_list_failed_internal", err)
		return
	}
	items := make([]ReportDTO, 0, len(res.Items))
	for _, rep := range res.Items {
		items = append(items, toReportDTO(rep))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedReportsDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

// HandleCreate serves POST /api/v1/projects/{projectId}/reports.
func (h *ReportHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Report service unavailable", nil)
		return
	}

	var req CreateReportRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Title == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'title' is required", nil)
		return
	}

	created, err := h.svc.Create(r.Context(), report.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, chi.URLParam(r, "projectId"), report.CreateInput{
		Title:                *req.Title,
		IncludedExecutionIDs: req.IncludedExecutionIDs,
	})
	if err != nil {
		h.writeError(w, r, "report_create_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, toReportDTO(created))
}

// HandleGetDetail serves GET /api/v1/reports/{reportId}.
func (h *ReportHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Report service unavailable", nil)
		return
	}

	rep, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "reportId"))
	if err != nil {
		h.writeError(w, r, "report_get_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toReportDTO(rep))
}

// HandleExport serves GET /api/v1/reports/{reportId}/export.
func (h *ReportHandler) HandleExport(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Report service unavailable", nil)
		return
	}
	rawFormat := strings.TrimSpace(r.URL.Query().Get("format"))
	if _, err := report.NormalizeExportFormat(rawFormat); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter 'format' must be 'markdown', 'json', 'html', or 'pdf'", nil)
		return
	}

	res, err := h.svc.Export(r.Context(), report.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, chi.URLParam(r, "reportId"), rawFormat)
	if err != nil {
		h.writeError(w, r, "report_export_failed_internal", err)
		return
	}

	csp := "default-src 'none'; sandbox"
	if res.Format == report.FormatHTML {
		csp = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
	}
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+res.FileName+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Body)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Body)
}

func parseReportListFilter(r *http.Request) (report.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := report.ListFilter{Page: report.DefaultPage, Limit: report.DefaultLimit}
	if q.Has("page") {
		p, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || p < 1 {
			return report.ListFilter{}, "Query parameter 'page' must be >= 1", false
		}
		filter.Page = p
	}
	if q.Has("limit") {
		l, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || l < 1 || l > report.MaxLimit {
			return report.ListFilter{}, "Query parameter 'limit' must be 1..100", false
		}
		filter.Limit = l
	}
	if _, err := report.NormalizeListFilter(filter); err != nil {
		return report.ListFilter{}, "Invalid report pagination query parameters", false
	}
	return filter, "", true
}

func (h *ReportHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	var polErr *report.PolicyRejection
	if errors.As(err, &polErr) {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "POLICY_VIOLATION", polErr.Message, map[string]any{
			"reason_code": polErr.ReasonCode,
		})
		return
	}
	switch {
	case errors.Is(err, report.ErrValidation), errors.Is(err, report.ErrUnsupportedFormat):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid report request or query parameters", nil)
	case errors.Is(err, report.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or report not found", nil)
	case errors.Is(err, report.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this report", nil)
	case errors.Is(err, report.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "PROJECT_ARCHIVED", "Cannot generate a new report for an archived project", nil)
	case errors.Is(err, report.ErrPDFRendererUnavailable):
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "PDF_RENDERER_UNAVAILABLE", "Isolated PDF renderer is not configured or unavailable", nil)
	case errors.Is(err, context.DeadlineExceeded):
		httpx.WriteError(w, r, http.StatusGatewayTimeout, "REQUEST_TIMEOUT", "Report generation exceeded processing timeout", nil)
	default:
		h.logger.Error(logEvent, slog.String("request_id", chimw.GetReqID(r.Context())), slog.Any("error", err))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal report operation error", nil)
	}
}

func toReportDTO(rep report.Report) ReportDTO {
	execIDs := rep.IncludedExecutionIDs
	if execIDs == nil {
		execIDs = []string{}
	}
	return ReportDTO{
		ID:                   rep.ID,
		ProjectID:            rep.ProjectID,
		Title:                rep.Title,
		IncludedExecutionIDs: execIDs,
		SummaryStats:         rep.SummaryStats,
		ExecutiveSummary:     rep.ExecutiveSummary,
		ReportBodyMarkdown:   rep.ReportBodyMarkdown,
		AISessionID:          rep.AISessionID,
		GeneratedBy:          rep.GeneratedBy,
		CreatedAt:            rep.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}
