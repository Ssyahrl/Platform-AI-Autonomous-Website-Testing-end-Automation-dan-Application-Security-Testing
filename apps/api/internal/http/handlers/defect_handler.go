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

	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/export"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// DefectHandler serves /projects/{projectId}/defects* and /defects/{defectId} endpoints.
type DefectHandler struct {
	svc    *defect.Service
	logger *slog.Logger
}

func NewDefectHandler(svc *defect.Service, logger *slog.Logger) *DefectHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &DefectHandler{svc: svc, logger: logger}
}

type CreateDefectRequestDTO struct {
	ExecutionResultID   *string `json:"execution_result_id"`
	TestCaseID          *string `json:"test_case_id"`
	TestCaseExecutionID *string `json:"test_case_execution_id"`
	Title               *string `json:"title"`
	Description         *string `json:"description"`
	DefectType          *string `json:"defect_type"`
	Priority            *string `json:"priority"`
	ExpectedBehavior    *string `json:"expected_behavior"`
	ActualBehavior      *string `json:"actual_behavior"`
	StepIndex           *int    `json:"step_index"`
	TriageNote          *string `json:"triage_note"`
}

type UpdateDefectRequestDTO struct {
	Status           *string `json:"status"`
	Priority         *string `json:"priority"`
	DefectType       *string `json:"defect_type"`
	Title            *string `json:"title"`
	Description      *string `json:"description"`
	ExpectedBehavior *string `json:"expected_behavior"`
	ActualBehavior   *string `json:"actual_behavior"`
	TriageNote       *string `json:"triage_note"`
}

type DefectDTO struct {
	ID                  string  `json:"id"`
	ProjectID           string  `json:"project_id"`
	ExecutionResultID   *string `json:"execution_result_id"`
	TestCaseID          *string `json:"test_case_id"`
	TestCaseExecutionID *string `json:"test_case_execution_id"`
	SourceType          string  `json:"source_type"`
	Title               string  `json:"title"`
	Description         string  `json:"description"`
	DefectType          string  `json:"defect_type"`
	Priority            string  `json:"priority"`
	ExpectedBehavior    string  `json:"expected_behavior"`
	ActualBehavior      string  `json:"actual_behavior"`
	StepIndex           *int    `json:"step_index"`
	Status              string  `json:"status"`
	TriageNote          string  `json:"triage_note"`
	AIRecommendation    string  `json:"ai_recommendation"`
	CreatedBy           *string `json:"created_by"`
	UpdatedBy           *string `json:"updated_by"`
	TriagedAt           *string `json:"triaged_at"`
	ResolvedAt          *string `json:"resolved_at"`
	CreatedAt           string  `json:"created_at"`
	UpdatedAt           string  `json:"updated_at"`
}

type DefectDetailDTO struct {
	DefectDTO
	TestCaseCode  *string           `json:"test_case_code"`
	TestCaseTitle *string           `json:"test_case_title"`
	Evidence      []EvidenceItemDTO `json:"evidence"`
}

type PaginatedDefectsDTO struct {
	Items      []DefectDTO       `json:"items"`
	Summary    map[string]int    `json:"summary"`
	Pagination defect.Pagination `json:"pagination"`
}

func (h *DefectHandler) RequireValidDefectID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := project.NormalizeUUID(chi.URLParam(r, "defectId")); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'defectId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *DefectHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.svc == nil {
		return "", errors.New("defect service unavailable")
	}
	ownerID, err := h.svc.LookupDefectOwnerID(ctx, chi.URLParam(r, "defectId"))
	if errors.Is(err, defect.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	return ownerID, err
}

func (h *DefectHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Defect service unavailable", nil)
		return
	}
	filter, msg, ok := parseDefectListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", msg, nil)
		return
	}
	res, err := h.svc.List(r.Context(), u.ID, chi.URLParam(r, "projectId"), filter)
	if err != nil {
		h.writeError(w, r, "defect_list_failed_internal", err)
		return
	}
	items := make([]DefectDTO, 0, len(res.Items))
	for _, d := range res.Items {
		items = append(items, toDefectDTO(d))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedDefectsDTO{
		Items:      items,
		Summary:    res.Summary,
		Pagination: res.Pagination,
	})
}

func (h *DefectHandler) HandleCreateManual(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Defect service unavailable", nil)
		return
	}
	var req CreateDefectRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Title == nil || req.DefectType == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'title' and 'defect_type' are required", nil)
		return
	}

	created, err := h.svc.CreateManual(r.Context(), defect.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, chi.URLParam(r, "projectId"), defect.CreateManualInput{
		ExecutionResultID:   req.ExecutionResultID,
		TestCaseID:          req.TestCaseID,
		TestCaseExecutionID: req.TestCaseExecutionID,
		Title:               *req.Title,
		Description:         derefString(req.Description),
		DefectType:          *req.DefectType,
		Priority:            derefString(req.Priority),
		ExpectedBehavior:    derefString(req.ExpectedBehavior),
		ActualBehavior:      derefString(req.ActualBehavior),
		StepIndex:           req.StepIndex,
		TriageNote:          derefString(req.TriageNote),
	})
	if err != nil {
		h.writeError(w, r, "defect_create_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, toDefectDetailDTO(created))
}

func (h *DefectHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Defect service unavailable", nil)
		return
	}
	det, err := h.svc.GetDetail(r.Context(), u.ID, chi.URLParam(r, "defectId"))
	if err != nil {
		h.writeError(w, r, "defect_detail_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toDefectDetailDTO(det))
}

func (h *DefectHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Defect service unavailable", nil)
		return
	}
	var req UpdateDefectRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	updated, err := h.svc.Update(r.Context(), defect.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, chi.URLParam(r, "defectId"), defect.UpdateInput{
		Status:           req.Status,
		Priority:         req.Priority,
		DefectType:       req.DefectType,
		Title:            req.Title,
		Description:      req.Description,
		ExpectedBehavior: req.ExpectedBehavior,
		ActualBehavior:   req.ActualBehavior,
		TriageNote:       req.TriageNote,
	})
	if err != nil {
		h.writeError(w, r, "defect_update_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toDefectDetailDTO(updated))
}

func (h *DefectHandler) HandleExport(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Defect service unavailable", nil)
		return
	}
	format, ok := parseExportFormat(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter 'format' must be 'csv' or 'xlsx'", nil)
		return
	}
	filter, msg, ok := parseDefectListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", msg, nil)
		return
	}
	qCtx, cancel := context.WithTimeout(r.Context(), export.DefaultExportQueryTimeout)
	defer cancel()

	projectID := chi.URLParam(r, "projectId")
	items, truncated, err := h.svc.ListForExport(qCtx, u.ID, projectID, filter, export.DefaultMaxExportRows)
	if err != nil {
		h.writeError(w, r, "defect_export_failed_internal", err)
		return
	}
	writeTableExport(w, r, h.logger, format, "defects-"+projectID, export.BuildDefectsTable(items), truncated)
}

func parseDefectListFilter(r *http.Request) (defect.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := defect.ListFilter{Page: defect.DefaultPage, Limit: defect.DefaultLimit}

	for _, pair := range []struct {
		key string
		dst **string
	}{
		{"test_case_id", &filter.TestCaseID},
		{"execution_result_id", &filter.ExecutionResultID},
	} {
		if q.Has(pair.key) {
			val := strings.TrimSpace(q.Get(pair.key))
			if _, ok := project.NormalizeUUID(val); !ok {
				return defect.ListFilter{}, "Query parameter '" + pair.key + "' must be a valid UUID", false
			}
			*pair.dst = &val
		}
	}
	if q.Has("status") {
		v := strings.TrimSpace(q.Get("status"))
		if !defect.IsValidStatus(v) {
			return defect.ListFilter{}, "Invalid defect status filter", false
		}
		filter.Status = &v
	}
	if q.Has("priority") {
		v := strings.TrimSpace(q.Get("priority"))
		if !defect.IsValidPriority(v) {
			return defect.ListFilter{}, "Invalid defect priority filter", false
		}
		filter.Priority = &v
	}
	if q.Has("defect_type") {
		v := strings.TrimSpace(q.Get("defect_type"))
		if !defect.IsValidDefectType(v) {
			return defect.ListFilter{}, "Invalid defect_type filter", false
		}
		filter.DefectType = &v
	}
	if q.Has("source_type") {
		v := strings.TrimSpace(q.Get("source_type"))
		if !defect.IsValidSourceType(v) {
			return defect.ListFilter{}, "Invalid source_type filter", false
		}
		filter.SourceType = &v
	}
	if q.Has("search") {
		v := q.Get("search")
		filter.Search = &v
	}
	if q.Has("page") {
		p, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || p < 1 {
			return defect.ListFilter{}, "Query parameter 'page' must be >= 1", false
		}
		filter.Page = p
	}
	if q.Has("limit") {
		l, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || l < 1 || l > defect.MaxLimit {
			return defect.ListFilter{}, "Query parameter 'limit' must be 1..100", false
		}
		filter.Limit = l
	}
	if _, err := defect.NormalizeListFilter(filter); err != nil {
		return defect.ListFilter{}, "Invalid defect query parameters", false
	}
	return filter, "", true
}

func (h *DefectHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	var polErr *defect.PolicyRejection
	if errors.As(err, &polErr) {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "POLICY_VIOLATION", polErr.Message, map[string]any{
			"reason_code": polErr.ReasonCode,
		})
		return
	}
	switch {
	case errors.Is(err, defect.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid defect payload or parameters", nil)
	case errors.Is(err, defect.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or defect not found", nil)
	case errors.Is(err, defect.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this defect", nil)
	case errors.Is(err, defect.ErrProjectArchived), errors.Is(err, defect.ErrDuplicateDefect):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Defect operation conflicts with project or execution state", nil)
	default:
		h.logger.Error(logEvent, slog.String("request_id", chimw.GetReqID(r.Context())), slog.Any("error", err))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal defect operation error", nil)
	}
}

func toDefectDTO(d defect.Defect) DefectDTO {
	var triagedAt, resolvedAt *string
	if d.TriagedAt != nil {
		s := d.TriagedAt.UTC().Format(time.RFC3339Nano)
		triagedAt = &s
	}
	if d.ResolvedAt != nil {
		s := d.ResolvedAt.UTC().Format(time.RFC3339Nano)
		resolvedAt = &s
	}
	return DefectDTO{
		ID:                  d.ID,
		ProjectID:           d.ProjectID,
		ExecutionResultID:   d.ExecutionResultID,
		TestCaseID:          d.TestCaseID,
		TestCaseExecutionID: d.TestCaseExecutionID,
		SourceType:          d.SourceType,
		Title:               d.Title,
		Description:         d.Description,
		DefectType:          d.DefectType,
		Priority:            d.Priority,
		ExpectedBehavior:    d.ExpectedBehavior,
		ActualBehavior:      d.ActualBehavior,
		StepIndex:           d.StepIndex,
		Status:              d.Status,
		TriageNote:          d.TriageNote,
		AIRecommendation:    d.AIRecommendation,
		CreatedBy:           d.CreatedBy,
		UpdatedBy:           d.UpdatedBy,
		TriagedAt:           triagedAt,
		ResolvedAt:          resolvedAt,
		CreatedAt:           d.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:           d.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func toDefectDetailDTO(d defect.Detail) DefectDetailDTO {
	ev := make([]EvidenceItemDTO, 0, len(d.Evidence))
	for _, it := range d.Evidence {
		ev = append(ev, toEvidenceItemDTO(it))
	}
	return DefectDetailDTO{
		DefectDTO:     toDefectDTO(d.Defect),
		TestCaseCode:  d.TestCaseCode,
		TestCaseTitle: d.TestCaseTitle,
		Evidence:      ev,
	}
}
