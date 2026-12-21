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

	"github.com/sentriq/sentriq/apps/api/internal/exploration"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// ExplorationHandler serves read-only /api/v1/projects/{projectId}/explorations and
// /api/v1/explorations/{explorationId}* endpoints.
type ExplorationHandler struct {
	expSvc *exploration.Service
	logger *slog.Logger
}

// NewExplorationHandler constructs an ExplorationHandler.
func NewExplorationHandler(expSvc *exploration.Service, logger *slog.Logger) *ExplorationHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ExplorationHandler{
		expSvc: expSvc,
		logger: logger,
	}
}

// ExplorationDTO matches OpenAPI Exploration.
type ExplorationDTO struct {
	ID             string  `json:"id"`
	ProjectID      string  `json:"project_id"`
	TargetID       string  `json:"target_id"`
	ExecutionJobID string  `json:"execution_job_id"`
	Status         string  `json:"status"`
	PagesVisited   int     `json:"pages_visited"`
	FormsDetected  int     `json:"forms_detected"`
	Summary        string  `json:"summary"`
	BlockedReason  *string `json:"blocked_reason"`
	CreatedBy      string  `json:"created_by"`
	StartedAt      *string `json:"started_at"`
	FinishedAt     *string `json:"finished_at"`
	CreatedAt      string  `json:"created_at"`
}

// ExplorationDetailDTO matches OpenAPI ExplorationDetail, extended backward-compatibly with optional inventory overview metadata.
type ExplorationDetailDTO struct {
	ExplorationDTO
	ObservationsCount  int                            `json:"observations_count"`
	ObservationSummary map[string]int                 `json:"observation_summary"`
	Inventory          *exploration.InventoryOverview `json:"inventory,omitempty"`
}

// ExplorationObservationDTO matches OpenAPI ExplorationObservation.
type ExplorationObservationDTO struct {
	ID                    string  `json:"id"`
	ProjectID             string  `json:"project_id"`
	ExplorationID         string  `json:"exploration_id"`
	ObservationType       string  `json:"observation_type"`
	ObservedURL           string  `json:"observed_url"`
	PageTitle             string  `json:"page_title"`
	DOMSelectorCandidates []any   `json:"dom_selector_candidates"`
	FormFields            []any   `json:"form_fields"`
	ObservationNotes      string  `json:"observation_notes"`
	ScreenshotEvidenceID  *string `json:"screenshot_evidence_id"`
	DOMSnapshotEvidenceID *string `json:"dom_snapshot_evidence_id"`
	ObservedAt            string  `json:"observed_at"`
}

// PaginatedExplorationsDTO matches OpenAPI PaginatedExplorations.
type PaginatedExplorationsDTO struct {
	Items      []ExplorationDTO       `json:"items"`
	Pagination exploration.Pagination `json:"pagination"`
}

// PaginatedExplorationObservationsDTO matches OpenAPI PaginatedExplorationObservations.
type PaginatedExplorationObservationsDTO struct {
	Items      []ExplorationObservationDTO `json:"items"`
	Pagination exploration.Pagination      `json:"pagination"`
}

// RequireValidExplorationID validates that {explorationId} is a canonical UUID.
func (h *ExplorationHandler) RequireValidExplorationID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "explorationId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'explorationId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner implements middleware.ResourceOwnerLookup for /{explorationId} routes.
func (h *ExplorationHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.expSvc == nil {
		return "", errors.New("exploration service unavailable")
	}
	rawID := chi.URLParam(r, "explorationId")
	ownerID, err := h.expSvc.LookupExplorationOwnerID(ctx, rawID)
	if err != nil {
		if errors.Is(err, exploration.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleList handles GET /api/v1/projects/{projectId}/explorations.
func (h *ExplorationHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}

	filter, errMsg, ok := parseExplorationListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	res, err := h.expSvc.List(r.Context(), u.ID, projectID, filter)
	if err != nil {
		h.writeServiceError(w, r, "exploration_list_failed_internal", err)
		return
	}

	items := make([]ExplorationDTO, 0, len(res.Items))
	for _, exp := range res.Items {
		items = append(items, toExplorationDTO(exp))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedExplorationsDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

// HandleGetDetail handles GET /api/v1/explorations/{explorationId}.
func (h *ExplorationHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}

	expID := chi.URLParam(r, "explorationId")
	detail, err := h.expSvc.GetDetail(r.Context(), u.ID, expID)
	if err != nil {
		h.writeServiceError(w, r, "exploration_get_failed_internal", err)
		return
	}

	var invPtr *exploration.InventoryOverview
	if ov, ovErr := h.expSvc.GetInventoryOverview(r.Context(), u.ID, expID); ovErr == nil {
		invPtr = &ov
	}

	httpx.WriteJSON(w, http.StatusOK, ExplorationDetailDTO{
		ExplorationDTO:     toExplorationDTO(detail.Exploration),
		ObservationsCount:  detail.ObservationsCount,
		ObservationSummary: detail.ObservationSummary,
		Inventory:          invPtr,
	})
}

// HandleGetInventoryOverview handles GET /api/v1/explorations/{explorationId}/inventory.
func (h *ExplorationHandler) HandleGetInventoryOverview(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}
	ov, err := h.expSvc.GetInventoryOverview(r.Context(), u.ID, chi.URLParam(r, "explorationId"))
	if err != nil {
		h.writeServiceError(w, r, "exploration_inventory_overview_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ov)
}

// HandleListInventoryPages handles GET /api/v1/explorations/{explorationId}/inventory/pages.
func (h *ExplorationHandler) HandleListInventoryPages(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}
	q := r.URL.Query()
	page, limit, errMsg, ok := parsePaginationParams(q)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}
	f := exploration.DiscoveredPageFilter{
		ScopeStatus:      optQueryStr(q, "scope_status"),
		InspectionStatus: optQueryStr(q, "inspection_status"),
		DiscoveryStatus:  optQueryStr(q, "discovery_status"),
		Search:           optQueryStr(q, "search"),
		Page:             page,
		Limit:            limit,
	}
	res, err := h.expSvc.ListDiscoveredPages(r.Context(), u.ID, chi.URLParam(r, "explorationId"), f)
	if err != nil {
		h.writeServiceError(w, r, "exploration_inventory_pages_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// HandleListInventoryElements handles GET /api/v1/explorations/{explorationId}/inventory/elements.
func (h *ExplorationHandler) HandleListInventoryElements(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}
	q := r.URL.Query()
	page, limit, errMsg, ok := parsePaginationParams(q)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}
	f := exploration.InteractiveElementFilter{
		PageID:             optQueryStr(q, "page_id"),
		ScopeStatus:        optQueryStr(q, "scope_status"),
		DiscoveryStatus:    optQueryStr(q, "discovery_status"),
		DispositionStatus:  optQueryStr(q, "disposition_status"),
		IdentityConfidence: optQueryStr(q, "identity_confidence"),
		ElementType:        optQueryStr(q, "element_type"),
		Search:             optQueryStr(q, "search"),
		Page:               page,
		Limit:              limit,
	}
	res, err := h.expSvc.ListInteractiveElements(r.Context(), u.ID, chi.URLParam(r, "explorationId"), f)
	if err != nil {
		h.writeServiceError(w, r, "exploration_inventory_elements_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// HandleListInventoryLinks handles GET /api/v1/explorations/{explorationId}/inventory/links.
func (h *ExplorationHandler) HandleListInventoryLinks(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}
	q := r.URL.Query()
	page, limit, errMsg, ok := parsePaginationParams(q)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}
	f := exploration.ElementLinkFilter{
		TestCaseID: optQueryStr(q, "test_case_id"),
		ElementID:  optQueryStr(q, "interactive_element_id"),
		Page:       page,
		Limit:      limit,
	}
	res, err := h.expSvc.ListElementLinks(r.Context(), u.ID, chi.URLParam(r, "explorationId"), f)
	if err != nil {
		h.writeServiceError(w, r, "exploration_inventory_links_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// HandleGetInventoryReceipt handles GET /api/v1/explorations/{explorationId}/inventory/receipt.
func (h *ExplorationHandler) HandleGetInventoryReceipt(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}
	rcpt, err := h.expSvc.GetInventoryReceipt(r.Context(), u.ID, chi.URLParam(r, "explorationId"))
	if err != nil {
		h.writeServiceError(w, r, "exploration_inventory_receipt_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, rcpt)
}

func optQueryStr(q interface {
	Has(string) bool
	Get(string) string
}, key string) *string {
	if !q.Has(key) {
		return nil
	}
	v := q.Get(key)
	return &v
}

func parsePaginationParams(q interface {
	Has(string) bool
	Get(string) string
}) (int, int, string, bool) {
	page := exploration.DefaultPage
	limit := exploration.DefaultLimit
	if q.Has("page") {
		p, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || p < 1 {
			return 0, 0, "Query parameter 'page' must be an integer >= 1", false
		}
		page = p
	}
	if q.Has("limit") {
		l, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || l < 1 || l > exploration.MaxLimit {
			return 0, 0, "Query parameter 'limit' must be an integer between 1 and 100", false
		}
		limit = l
	}
	return page, limit, "", true
}

// HandleListObservations handles GET /api/v1/explorations/{explorationId}/observations.
func (h *ExplorationHandler) HandleListObservations(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.expSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Exploration service unavailable", nil)
		return
	}

	filter, errMsg, ok := parseObservationListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	expID := chi.URLParam(r, "explorationId")
	res, err := h.expSvc.ListObservations(r.Context(), u.ID, expID, filter)
	if err != nil {
		h.writeServiceError(w, r, "exploration_observations_list_failed_internal", err)
		return
	}

	items := make([]ExplorationObservationDTO, 0, len(res.Items))
	for _, obs := range res.Items {
		items = append(items, toExplorationObservationDTO(obs))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedExplorationObservationsDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

func parseExplorationListFilter(r *http.Request) (exploration.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := exploration.ListFilter{
		Page:  exploration.DefaultPage,
		Limit: exploration.DefaultLimit,
	}

	if q.Has("target_id") {
		raw := strings.TrimSpace(q.Get("target_id"))
		if norm, ok := project.NormalizeUUID(raw); !ok {
			return exploration.ListFilter{}, "Query parameter 'target_id' must be a valid UUID", false
		} else {
			filter.TargetID = &norm
		}
	}
	if q.Has("execution_job_id") {
		raw := strings.TrimSpace(q.Get("execution_job_id"))
		if norm, ok := project.NormalizeUUID(raw); !ok {
			return exploration.ListFilter{}, "Query parameter 'execution_job_id' must be a valid UUID", false
		} else {
			filter.ExecutionJobID = &norm
		}
	}
	if q.Has("status") {
		raw := strings.ToUpper(strings.TrimSpace(q.Get("status")))
		if !exploration.IsValidStatus(raw) {
			return exploration.ListFilter{}, "Query parameter 'status' is invalid", false
		}
		filter.Status = &raw
	}
	if q.Has("page") {
		page, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || page < 1 {
			return exploration.ListFilter{}, "Query parameter 'page' must be an integer >= 1", false
		}
		filter.Page = page
	}
	if q.Has("limit") {
		limit, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || limit < 1 || limit > exploration.MaxLimit {
			return exploration.ListFilter{}, "Query parameter 'limit' must be an integer between 1 and 100", false
		}
		filter.Limit = limit
	}

	if _, err := exploration.NormalizeListFilter(filter); err != nil {
		return exploration.ListFilter{}, "Invalid exploration query parameters", false
	}
	return filter, "", true
}

func parseObservationListFilter(r *http.Request) (exploration.ObservationFilter, string, bool) {
	q := r.URL.Query()
	filter := exploration.ObservationFilter{
		Page:  exploration.DefaultPage,
		Limit: exploration.DefaultLimit,
	}

	if q.Has("observation_type") {
		raw := strings.TrimSpace(q.Get("observation_type"))
		if !exploration.IsValidObservationType(raw) {
			return exploration.ObservationFilter{}, "Query parameter 'observation_type' is invalid", false
		}
		filter.ObservationType = &raw
	}
	if q.Has("search") {
		raw := q.Get("search")
		filter.Search = &raw
	}
	if q.Has("page") {
		page, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || page < 1 {
			return exploration.ObservationFilter{}, "Query parameter 'page' must be an integer >= 1", false
		}
		filter.Page = page
	}
	if q.Has("limit") {
		limit, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || limit < 1 || limit > exploration.MaxLimit {
			return exploration.ObservationFilter{}, "Query parameter 'limit' must be an integer between 1 and 100", false
		}
		filter.Limit = limit
	}

	norm, err := exploration.NormalizeObservationFilter(filter)
	if err != nil {
		return exploration.ObservationFilter{}, "Invalid observation query parameters", false
	}
	return norm, "", true
}

func (h *ExplorationHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, exploration.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid exploration parameters", nil)
	case errors.Is(err, exploration.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or exploration not found", nil)
	case errors.Is(err, exploration.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this exploration", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal exploration operation error", nil)
	}
}

func toExplorationDTO(exp exploration.Exploration) ExplorationDTO {
	var startedAt, finishedAt *string
	if exp.StartedAt != nil {
		s := exp.StartedAt.UTC().Format(time.RFC3339)
		startedAt = &s
	}
	if exp.FinishedAt != nil {
		s := exp.FinishedAt.UTC().Format(time.RFC3339)
		finishedAt = &s
	}
	return ExplorationDTO{
		ID:             exp.ID,
		ProjectID:      exp.ProjectID,
		TargetID:       exp.TargetID,
		ExecutionJobID: exp.ExecutionJobID,
		Status:         exp.Status,
		PagesVisited:   exp.PagesVisited,
		FormsDetected:  exp.FormsDetected,
		Summary:        exp.Summary,
		BlockedReason:  exp.BlockedReason,
		CreatedBy:      exp.CreatedBy,
		StartedAt:      startedAt,
		FinishedAt:     finishedAt,
		CreatedAt:      exp.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func toExplorationObservationDTO(obs exploration.Observation) ExplorationObservationDTO {
	selectors := obs.DOMSelectorCandidates
	if selectors == nil {
		selectors = []any{}
	}
	fields := obs.FormFields
	if fields == nil {
		fields = []any{}
	}
	return ExplorationObservationDTO{
		ID:                    obs.ID,
		ProjectID:             obs.ProjectID,
		ExplorationID:         obs.ExplorationID,
		ObservationType:       obs.ObservationType,
		ObservedURL:           obs.ObservedURL,
		PageTitle:             obs.PageTitle,
		DOMSelectorCandidates: selectors,
		FormFields:            fields,
		ObservationNotes:      obs.ObservationNotes,
		ScreenshotEvidenceID:  obs.ScreenshotEvidenceID,
		DOMSnapshotEvidenceID: obs.DOMSnapshotEvidenceID,
		ObservedAt:            obs.ObservedAt.UTC().Format(time.RFC3339),
	}
}
