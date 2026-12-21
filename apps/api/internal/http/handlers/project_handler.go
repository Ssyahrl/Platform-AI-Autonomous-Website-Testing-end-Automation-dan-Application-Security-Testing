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
)

// ProjectHandler serves /api/v1/projects HTTP endpoints.
type ProjectHandler struct {
	projectSvc *project.Service
	logger     *slog.Logger
}

// NewProjectHandler constructs a ProjectHandler.
func NewProjectHandler(projectSvc *project.Service, logger *slog.Logger) *ProjectHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ProjectHandler{
		projectSvc: projectSvc,
		logger:     logger,
	}
}

// CreateProjectRequestDTO matches OpenAPI CreateProjectRequest.
type CreateProjectRequestDTO struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

// UpdateProjectRequestDTO matches OpenAPI UpdateProjectRequest.
type UpdateProjectRequestDTO struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

// ProjectDTO matches OpenAPI Project.
type ProjectDTO struct {
	ID          string  `json:"id"`
	CreatedBy   string  `json:"created_by"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Status      string  `json:"status"`
	ArchivedAt  *string `json:"archived_at"`
	CreatedAt   string  `json:"created_at"`
	UpdatedAt   string  `json:"updated_at"`
}

// ProjectDetailDTO matches OpenAPI ProjectDetail.
type ProjectDetailDTO struct {
	ProjectDTO
	TargetsCount             int `json:"targets_count"`
	TestPlansCount           int `json:"test_plans_count"`
	OpenDefectsCount         int `json:"open_defects_count"`
	OpenVulnerabilitiesCount int `json:"open_vulnerabilities_count"`
}

// PaginatedProjectsDTO matches OpenAPI PaginatedProjects.
type PaginatedProjectsDTO struct {
	Items      []ProjectDTO       `json:"items"`
	Pagination project.Pagination `json:"pagination"`
}

// RequireValidProjectID validates that the {projectId} Chi URL param is a canonical UUID.
func (h *ProjectHandler) RequireValidProjectID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "projectId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'projectId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner implements middleware.ResourceOwnerLookup for /{projectId} routes.
func (h *ProjectHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.projectSvc == nil {
		return "", errors.New("project service unavailable")
	}
	rawID := chi.URLParam(r, "projectId")
	ownerID, err := h.projectSvc.LookupOwnerID(ctx, rawID)
	if err != nil {
		if errors.Is(err, project.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleList handles GET /api/v1/projects.
func (h *ProjectHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.projectSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Project service unavailable", nil)
		return
	}

	filter, errMsg, ok := parseProjectListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	res, err := h.projectSvc.List(r.Context(), u.ID, filter)
	if err != nil {
		h.writeServiceError(w, r, "project_list_failed_internal", err)
		return
	}

	items := make([]ProjectDTO, 0, len(res.Items))
	for _, p := range res.Items {
		items = append(items, toProjectDTO(p))
	}

	httpx.WriteJSON(w, http.StatusOK, PaginatedProjectsDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

// HandleCreate handles POST /api/v1/projects.
func (h *ProjectHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.projectSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Project service unavailable", nil)
		return
	}

	var req CreateProjectRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Name == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'name' is required", nil)
		return
	}

	desc := ""
	if req.Description != nil {
		desc = *req.Description
	}

	created, err := h.projectSvc.Create(r.Context(), project.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, project.CreateInput{
		Name:        *req.Name,
		Description: desc,
	})
	if err != nil {
		h.writeServiceError(w, r, "project_create_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toProjectDTO(created))
}

// HandleGetDetail handles GET /api/v1/projects/{projectId}.
func (h *ProjectHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.projectSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Project service unavailable", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	detail, err := h.projectSvc.GetDetail(r.Context(), u.ID, projectID)
	if err != nil {
		h.writeServiceError(w, r, "project_get_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, ProjectDetailDTO{
		ProjectDTO:               toProjectDTO(detail.Project),
		TargetsCount:             detail.TargetsCount,
		TestPlansCount:           detail.TestPlansCount,
		OpenDefectsCount:         detail.OpenDefectsCount,
		OpenVulnerabilitiesCount: detail.OpenVulnerabilitiesCount,
	})
}

// HandleUpdate handles PATCH /api/v1/projects/{projectId}.
func (h *ProjectHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.projectSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Project service unavailable", nil)
		return
	}

	var req UpdateProjectRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Name == nil && req.Description == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "At least one updatable field ('name' or 'description') is required", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	updated, err := h.projectSvc.Update(r.Context(), project.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, project.UpdateInput{
		Name:        req.Name,
		Description: req.Description,
	})
	if err != nil {
		h.writeServiceError(w, r, "project_update_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toProjectDTO(updated))
}

// HandleArchive handles POST /api/v1/projects/{projectId}/archive.
func (h *ProjectHandler) HandleArchive(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.projectSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Project service unavailable", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	archived, err := h.projectSvc.Archive(r.Context(), project.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID)
	if err != nil {
		h.writeServiceError(w, r, "project_archive_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toProjectDTO(archived))
}

func (h *ProjectHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, project.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid project input or query parameters", nil)
	case errors.Is(err, project.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project not found", nil)
	case errors.Is(err, project.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this project", nil)
	case errors.Is(err, project.ErrDuplicateName):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "A project with this name already exists", nil)
	case errors.Is(err, project.ErrArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Archived project cannot be modified", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal project operation error", nil)
	}
}

func parseProjectListFilter(r *http.Request) (project.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := project.ListFilter{
		Page:  project.DefaultPage,
		Limit: project.DefaultLimit,
	}

	if q.Has("status") {
		rawStatus := strings.TrimSpace(q.Get("status"))
		if !project.ValidateStatus(rawStatus) {
			return project.ListFilter{}, "Query parameter 'status' must be 'active' or 'archived'", false
		}
		filter.Status = &rawStatus
	}
	if rawPage := strings.TrimSpace(q.Get("page")); rawPage != "" {
		page, err := strconv.Atoi(rawPage)
		if err != nil || page < 1 {
			return project.ListFilter{}, "Query parameter 'page' must be an integer >= 1", false
		}
		filter.Page = page
	}
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		limit, err := strconv.Atoi(rawLimit)
		if err != nil || limit < 1 || limit > project.MaxLimit {
			return project.ListFilter{}, "Query parameter 'limit' must be between 1 and 100", false
		}
		filter.Limit = limit
	}

	return filter, "", true
}

func toProjectDTO(p project.Project) ProjectDTO {
	var archivedAt *string
	if p.ArchivedAt != nil {
		formatted := p.ArchivedAt.UTC().Format(time.RFC3339)
		archivedAt = &formatted
	}
	return ProjectDTO{
		ID:          p.ID,
		CreatedBy:   p.CreatedBy,
		Name:        p.Name,
		Description: p.Description,
		Status:      p.Status,
		ArchivedAt:  archivedAt,
		CreatedAt:   p.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:   p.UpdatedAt.UTC().Format(time.RFC3339),
	}
}
