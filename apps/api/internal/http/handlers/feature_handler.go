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

	"github.com/sentriq/sentriq/apps/api/internal/feature"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// FeatureHandler serves /api/v1/projects/{projectId}/features and /api/v1/features/* endpoints.
type FeatureHandler struct {
	featureSvc *feature.Service
	logger     *slog.Logger
}

// NewFeatureHandler constructs a FeatureHandler.
func NewFeatureHandler(featureSvc *feature.Service, logger *slog.Logger) *FeatureHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &FeatureHandler{
		featureSvc: featureSvc,
		logger:     logger,
	}
}

// CreateFeatureRequestDTO matches OpenAPI CreateFeatureRequest.
type CreateFeatureRequestDTO struct {
	Name                *string `json:"name"`
	Description         *string `json:"description"`
	ExplorationID       *string `json:"exploration_id"`
	SourceObservationID *string `json:"source_observation_id"`
}

// UpdateFeatureRequestDTO matches OpenAPI UpdateFeatureRequest.
type UpdateFeatureRequestDTO struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

// FeatureDTO matches OpenAPI Feature.
type FeatureDTO struct {
	ID                  string  `json:"id"`
	ProjectID           string  `json:"project_id"`
	ExplorationID       *string `json:"exploration_id"`
	SourceObservationID *string `json:"source_observation_id"`
	Name                string  `json:"name"`
	Description         string  `json:"description"`
	TestCasesCount      int     `json:"test_cases_count"`
	CreatedAt           string  `json:"created_at"`
	UpdatedAt           string  `json:"updated_at"`
}

// FeatureTestCaseSummaryDTO matches OpenAPI FeatureTestCaseSummary.
type FeatureTestCaseSummaryDTO struct {
	ID                    string  `json:"id"`
	TargetID              string  `json:"target_id"`
	TestPlanID            *string `json:"test_plan_id"`
	TestCaseCode          string  `json:"test_case_code"`
	Classification        string  `json:"classification"`
	Title                 string  `json:"title"`
	SourceType            string  `json:"source_type"`
	ReviewStatus          string  `json:"review_status"`
	Priority              string  `json:"priority"`
	IsEnabled             bool    `json:"is_enabled"`
	OrderIndex            int     `json:"order_index"`
	LatestExecutionStatus string  `json:"latest_execution_status"`
	CreatedAt             string  `json:"created_at"`
	UpdatedAt             string  `json:"updated_at"`
}

// FeatureDetailDTO matches OpenAPI FeatureDetail.
type FeatureDetailDTO struct {
	FeatureDTO
	TestCases []FeatureTestCaseSummaryDTO `json:"test_cases"`
}

// PaginatedFeaturesDTO matches OpenAPI PaginatedFeatures.
type PaginatedFeaturesDTO struct {
	Items      []FeatureDTO       `json:"items"`
	Pagination feature.Pagination `json:"pagination"`
}

// RequireValidFeatureID validates that {featureId} is a canonical UUID.
func (h *FeatureHandler) RequireValidFeatureID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "featureId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'featureId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner implements middleware.ResourceOwnerLookup for /{featureId} routes.
func (h *FeatureHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.featureSvc == nil {
		return "", errors.New("feature service unavailable")
	}
	rawID := chi.URLParam(r, "featureId")
	ownerID, err := h.featureSvc.LookupFeatureOwnerID(ctx, rawID)
	if err != nil {
		if errors.Is(err, feature.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleList handles GET /api/v1/projects/{projectId}/features.
func (h *FeatureHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.featureSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Feature service unavailable", nil)
		return
	}

	filter, errMsg, ok := parseFeatureListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	res, err := h.featureSvc.List(r.Context(), u.ID, projectID, filter)
	if err != nil {
		h.writeServiceError(w, r, "feature_list_failed_internal", err)
		return
	}

	items := make([]FeatureDTO, 0, len(res.Items))
	for _, f := range res.Items {
		items = append(items, toFeatureDTO(f))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedFeaturesDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

// HandleCreate handles POST /api/v1/projects/{projectId}/features.
func (h *FeatureHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.featureSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Feature service unavailable", nil)
		return
	}

	var req CreateFeatureRequestDTO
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

	projectID := chi.URLParam(r, "projectId")
	created, err := h.featureSvc.Create(r.Context(), feature.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, feature.CreateInput{
		Name:                *req.Name,
		Description:         desc,
		ExplorationID:       req.ExplorationID,
		SourceObservationID: req.SourceObservationID,
	})
	if err != nil {
		h.writeServiceError(w, r, "feature_create_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toFeatureDTO(created))
}

// HandleGetDetail handles GET /api/v1/features/{featureId}.
func (h *FeatureHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.featureSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Feature service unavailable", nil)
		return
	}

	featureID := chi.URLParam(r, "featureId")
	detail, err := h.featureSvc.GetDetail(r.Context(), u.ID, featureID)
	if err != nil {
		h.writeServiceError(w, r, "feature_get_failed_internal", err)
		return
	}

	testCases := make([]FeatureTestCaseSummaryDTO, 0, len(detail.TestCases))
	for _, tc := range detail.TestCases {
		testCases = append(testCases, toFeatureTestCaseSummaryDTO(tc))
	}
	httpx.WriteJSON(w, http.StatusOK, FeatureDetailDTO{
		FeatureDTO: toFeatureDTO(detail.Feature),
		TestCases:  testCases,
	})
}

// HandleUpdate handles PATCH /api/v1/features/{featureId}.
func (h *FeatureHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.featureSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Feature service unavailable", nil)
		return
	}

	var req UpdateFeatureRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Name == nil && req.Description == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "At least one updatable field ('name' or 'description') is required", nil)
		return
	}

	featureID := chi.URLParam(r, "featureId")
	updated, err := h.featureSvc.Update(r.Context(), feature.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, featureID, feature.UpdateInput{
		Name:        req.Name,
		Description: req.Description,
	})
	if err != nil {
		h.writeServiceError(w, r, "feature_update_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toFeatureDTO(updated))
}

// HandleDelete handles DELETE /api/v1/features/{featureId}.
func (h *FeatureHandler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.featureSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Feature service unavailable", nil)
		return
	}

	featureID := chi.URLParam(r, "featureId")
	if err := h.featureSvc.Delete(r.Context(), feature.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, featureID); err != nil {
		h.writeServiceError(w, r, "feature_delete_failed_internal", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func parseFeatureListFilter(r *http.Request) (feature.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := feature.ListFilter{
		Page:  feature.DefaultPage,
		Limit: feature.DefaultLimit,
	}

	if q.Has("search") {
		rawSearch := q.Get("search")
		filter.Search = &rawSearch
	}
	if q.Has("exploration_id") {
		rawExpID := strings.TrimSpace(q.Get("exploration_id"))
		if rawExpID == "" {
			return feature.ListFilter{}, "Query parameter 'exploration_id' must be a valid UUID", false
		}
		if _, ok := project.NormalizeUUID(rawExpID); !ok {
			return feature.ListFilter{}, "Query parameter 'exploration_id' must be a valid UUID", false
		}
		filter.ExplorationID = &rawExpID
	}
	if q.Has("page") {
		rawPage := strings.TrimSpace(q.Get("page"))
		page, err := strconv.Atoi(rawPage)
		if err != nil || page < 1 {
			return feature.ListFilter{}, "Query parameter 'page' must be an integer >= 1", false
		}
		filter.Page = page
	}
	if q.Has("limit") {
		rawLimit := strings.TrimSpace(q.Get("limit"))
		limit, err := strconv.Atoi(rawLimit)
		if err != nil || limit < 1 || limit > feature.MaxLimit {
			return feature.ListFilter{}, "Query parameter 'limit' must be an integer between 1 and 100", false
		}
		filter.Limit = limit
	}

	if _, err := feature.NormalizeListFilter(filter); err != nil {
		return feature.ListFilter{}, "Invalid feature query parameters", false
	}
	return filter, "", true
}

func (h *FeatureHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, feature.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid feature payload or parameters", nil)
	case errors.Is(err, feature.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or feature not found", nil)
	case errors.Is(err, feature.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this feature", nil)
	case errors.Is(err, feature.ErrDuplicateName):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "A feature with this name already exists in the project", nil)
	case errors.Is(err, feature.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Features cannot be modified on an archived project", nil)
	case errors.Is(err, feature.ErrFeatureHasTestCases):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Feature cannot be deleted while linked test cases remain associated with it", nil)
	case errors.Is(err, feature.ErrInvalidProvenance):
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Exploration or observation provenance is invalid for this project", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal feature operation error", nil)
	}
}

func toFeatureDTO(f feature.Feature) FeatureDTO {
	return FeatureDTO{
		ID:                  f.ID,
		ProjectID:           f.ProjectID,
		ExplorationID:       f.ExplorationID,
		SourceObservationID: f.SourceObservationID,
		Name:                f.Name,
		Description:         f.Description,
		TestCasesCount:      f.TestCasesCount,
		CreatedAt:           f.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:           f.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func toFeatureTestCaseSummaryDTO(tc feature.TestCaseSummary) FeatureTestCaseSummaryDTO {
	return FeatureTestCaseSummaryDTO{
		ID:                    tc.ID,
		TargetID:              tc.TargetID,
		TestPlanID:            tc.TestPlanID,
		TestCaseCode:          tc.TestCaseCode,
		Classification:        tc.Classification,
		Title:                 tc.Title,
		SourceType:            tc.SourceType,
		ReviewStatus:          tc.ReviewStatus,
		Priority:              tc.Priority,
		IsEnabled:             tc.IsEnabled,
		OrderIndex:            tc.OrderIndex,
		LatestExecutionStatus: tc.LatestExecutionStatus,
		CreatedAt:             tc.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:             tc.UpdatedAt.UTC().Format(time.RFC3339),
	}
}
