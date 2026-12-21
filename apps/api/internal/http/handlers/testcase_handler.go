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
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
)

// TestCaseHandler serves /api/v1/projects/{projectId}/test-cases and /api/v1/test-cases/{testCaseId}* endpoints.
type TestCaseHandler struct {
	tcSvc  *testcase.Service
	logger *slog.Logger
}

// NewTestCaseHandler constructs a TestCaseHandler.
func NewTestCaseHandler(tcSvc *testcase.Service, logger *slog.Logger) *TestCaseHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &TestCaseHandler{
		tcSvc:  tcSvc,
		logger: logger,
	}
}

// CreateTestCaseRequestDTO matches OpenAPI CreateTestCaseRequest.
type CreateTestCaseRequestDTO struct {
	TargetID       *string        `json:"target_id"`
	FeatureID      *string        `json:"feature_id"`
	TestPlanID     *string        `json:"test_plan_id"`
	ObservationID  *string        `json:"observation_id"`
	ExplorationID  *string        `json:"exploration_id"`
	TestCaseCode   *string        `json:"test_case_code"`
	Classification *string        `json:"classification"`
	Title          *string        `json:"title"`
	Objective      *string        `json:"objective"`
	SourceType     *string        `json:"source_type"`
	Priority       *string        `json:"priority"`
	Preconditions  *string        `json:"preconditions"`
	TestData       map[string]any `json:"test_data"`
	Steps          []any          `json:"steps"`
	ExpectedResult *string        `json:"expected_result"`
	Assertions     []any          `json:"assertions"`
	Dependencies   []string       `json:"dependencies"`
	Assignee1      *string        `json:"assignee_1"`
	Assignee2      *string        `json:"assignee_2"`
	Notes          *string        `json:"notes"`
	IsEnabled      *bool          `json:"is_enabled"`
	OrderIndex     *int           `json:"order_index"`
}

// UpdateTestCaseRequestDTO matches OpenAPI UpdateTestCaseRequest.
type UpdateTestCaseRequestDTO struct {
	FeatureID       *string         `json:"feature_id"`
	ClearFeatureID  *bool           `json:"clear_feature_id"`
	TestPlanID      *string         `json:"test_plan_id"`
	ClearTestPlanID *bool           `json:"clear_test_plan_id"`
	TestCaseCode    *string         `json:"test_case_code"`
	Classification  *string         `json:"classification"`
	Title           *string         `json:"title"`
	Objective       *string         `json:"objective"`
	Priority        *string         `json:"priority"`
	Preconditions   *string         `json:"preconditions"`
	TestData        *map[string]any `json:"test_data"`
	Steps           *[]any          `json:"steps"`
	ExpectedResult  *string         `json:"expected_result"`
	Assertions      *[]any          `json:"assertions"`
	Dependencies    *[]string       `json:"dependencies"`
	Assignee1       *string         `json:"assignee_1"`
	Assignee2       *string         `json:"assignee_2"`
	Notes           *string         `json:"notes"`
	IsEnabled       *bool           `json:"is_enabled"`
	OrderIndex      *int            `json:"order_index"`
}

// ReviewTestCaseRequestDTO matches OpenAPI ReviewTestCaseRequest.
type ReviewTestCaseRequestDTO struct {
	Decision   *string `json:"decision"`
	ReviewNote *string `json:"review_note"`
}

// TestCaseDTO matches OpenAPI TestCase.
type TestCaseDTO struct {
	ID                    string         `json:"id"`
	ProjectID             string         `json:"project_id"`
	TargetID              string         `json:"target_id"`
	FeatureID             *string        `json:"feature_id"`
	TestPlanID            *string        `json:"test_plan_id"`
	ObservationID         *string        `json:"observation_id"`
	TestCaseCode          string         `json:"test_case_code"`
	Classification        string         `json:"classification"`
	Title                 string         `json:"title"`
	Objective             string         `json:"objective"`
	SourceType            string         `json:"source_type"`
	ReviewStatus          string         `json:"review_status"`
	Priority              string         `json:"priority"`
	Preconditions         string         `json:"preconditions"`
	TestData              map[string]any `json:"test_data"`
	Steps                 []any          `json:"steps"`
	ExpectedResult        string         `json:"expected_result"`
	Assertions            []any          `json:"assertions"`
	Dependencies          []string       `json:"dependencies"`
	Assignee1             string         `json:"assignee_1"`
	Assignee2             string         `json:"assignee_2"`
	Notes                 string         `json:"notes"`
	IsEnabled             bool           `json:"is_enabled"`
	OrderIndex            int            `json:"order_index"`
	LatestExecutionStatus string         `json:"latest_execution_status"`
	LatestExecutionCaseID *string        `json:"latest_execution_case_id"`
	CreatedBy             string         `json:"created_by"`
	CreatedAt             string         `json:"created_at"`
	UpdatedAt             string         `json:"updated_at"`
}

// TestCaseReviewSummaryDTO matches OpenAPI TestCaseReviewSummary.
type TestCaseReviewSummaryDTO struct {
	Decision   string `json:"decision"`
	ReviewedBy string `json:"reviewed_by"`
	ReviewedAt string `json:"reviewed_at"`
	ReviewNote string `json:"review_note"`
}

// TestCaseObservationSummaryDTO matches OpenAPI TestCaseObservationSummary.
type TestCaseObservationSummaryDTO struct {
	ID              string `json:"id"`
	ExplorationID   string `json:"exploration_id"`
	TargetID        string `json:"target_id"`
	ObservationType string `json:"observation_type"`
	ObservedURL     string `json:"observed_url"`
	PageTitle       string `json:"page_title"`
	ObservedAt      string `json:"observed_at"`
}

// TestCaseExecutionSummaryDTO matches OpenAPI TestCaseExecutionSummary.
type TestCaseExecutionSummaryDTO struct {
	ID             string  `json:"id"`
	ExecutionJobID string  `json:"execution_job_id"`
	Status         string  `json:"status"`
	ActualResult   string  `json:"actual_result"`
	DurationMS     int64   `json:"duration_ms"`
	TriggeredBy    string  `json:"triggered_by"`
	StartedAt      *string `json:"started_at"`
	FinishedAt     *string `json:"finished_at"`
	CreatedAt      string  `json:"created_at"`
}

// TestCaseDetailDTO matches OpenAPI TestCaseDetail.
type TestCaseDetailDTO struct {
	TestCaseDTO
	FeatureName     *string                        `json:"feature_name"`
	TestPlanTitle   *string                        `json:"test_plan_title"`
	Observation     *TestCaseObservationSummaryDTO `json:"observation"`
	LatestReview    *TestCaseReviewSummaryDTO      `json:"latest_review"`
	ExecutionsCount int                            `json:"executions_count"`
	Executions      []TestCaseExecutionSummaryDTO  `json:"executions"`
}

// PaginatedTestCasesDTO matches OpenAPI PaginatedTestCases.
type PaginatedTestCasesDTO struct {
	Items      []TestCaseDTO        `json:"items"`
	Summary    testcase.ListSummary `json:"summary"`
	Pagination testcase.Pagination  `json:"pagination"`
}

// RequireValidTestCaseID validates {testCaseId} is a canonical UUID.
func (h *TestCaseHandler) RequireValidTestCaseID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "testCaseId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'testCaseId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner implements middleware.ResourceOwnerLookup for /{testCaseId} routes.
func (h *TestCaseHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.tcSvc == nil {
		return "", errors.New("testcase service unavailable")
	}
	rawID := chi.URLParam(r, "testCaseId")
	ownerID, err := h.tcSvc.LookupTestCaseOwnerID(ctx, rawID)
	if err != nil {
		if errors.Is(err, testcase.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleList handles GET /api/v1/projects/{projectId}/test-cases.
func (h *TestCaseHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	filter, errMsg, ok := parseTestCaseListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	res, err := h.tcSvc.List(r.Context(), u.ID, projectID, filter)
	if err != nil {
		h.writeServiceError(w, r, "testcase_list_failed_internal", err)
		return
	}

	items := make([]TestCaseDTO, 0, len(res.Items))
	for _, tc := range res.Items {
		items = append(items, toTestCaseDTO(tc))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedTestCasesDTO{
		Items:      items,
		Summary:    res.Summary,
		Pagination: res.Pagination,
	})
}

// HandleExport handles GET /api/v1/projects/{projectId}/test-cases/export?format=csv|xlsx.
func (h *TestCaseHandler) HandleExport(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	format, ok := parseExportFormat(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter 'format' must be 'csv' or 'xlsx'", nil)
		return
	}
	filter, errMsg, ok := parseTestCaseListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	qCtx, cancel := context.WithTimeout(r.Context(), export.DefaultExportQueryTimeout)
	defer cancel()

	projectID := chi.URLParam(r, "projectId")
	items, truncated, err := h.tcSvc.ListForExport(qCtx, u.ID, projectID, filter, export.DefaultMaxExportRows)
	if err != nil {
		h.writeServiceError(w, r, "testcase_export_failed_internal", err)
		return
	}

	writeTableExport(w, r, h.logger, format, "test-cases-"+projectID, export.BuildTestCasesTable(items), truncated)
}

// HandleCreate handles POST /api/v1/projects/{projectId}/test-cases.
func (h *TestCaseHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	var req CreateTestCaseRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.TargetID == nil || req.Classification == nil || req.Title == nil || req.SourceType == nil || req.ExpectedResult == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED",
			"Fields 'target_id', 'classification', 'title', 'source_type', and 'expected_result' are required", nil)
		return
	}

	in := testcase.CreateInput{
		TargetID:       *req.TargetID,
		FeatureID:      req.FeatureID,
		TestPlanID:     req.TestPlanID,
		ObservationID:  req.ObservationID,
		ExplorationID:  req.ExplorationID,
		TestCaseCode:   req.TestCaseCode,
		Classification: *req.Classification,
		Title:          *req.Title,
		Objective:      derefString(req.Objective),
		SourceType:     *req.SourceType,
		Priority:       derefString(req.Priority),
		Preconditions:  derefString(req.Preconditions),
		TestData:       req.TestData,
		Steps:          req.Steps,
		ExpectedResult: *req.ExpectedResult,
		Assertions:     req.Assertions,
		Dependencies:   req.Dependencies,
		Assignee1:      derefString(req.Assignee1),
		Assignee2:      derefString(req.Assignee2),
		Notes:          derefString(req.Notes),
		IsEnabled:      req.IsEnabled,
	}
	if req.OrderIndex != nil {
		in.OrderIndex = *req.OrderIndex
	}

	projectID := chi.URLParam(r, "projectId")
	detail, err := h.tcSvc.Create(r.Context(), testcase.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, in)
	if err != nil {
		h.writeServiceError(w, r, "testcase_create_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toTestCaseDetailDTO(detail))
}

// HandleGetDetail handles GET /api/v1/test-cases/{testCaseId}.
func (h *TestCaseHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	testCaseID := chi.URLParam(r, "testCaseId")
	detail, err := h.tcSvc.GetDetail(r.Context(), u.ID, testCaseID)
	if err != nil {
		h.writeServiceError(w, r, "testcase_get_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toTestCaseDetailDTO(detail))
}

// HandleUpdate handles PATCH /api/v1/test-cases/{testCaseId}.
func (h *TestCaseHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	var req UpdateTestCaseRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	in := testcase.UpdateInput{
		FeatureID:       req.FeatureID,
		ClearFeatureID:  req.ClearFeatureID != nil && *req.ClearFeatureID,
		TestPlanID:      req.TestPlanID,
		ClearTestPlanID: req.ClearTestPlanID != nil && *req.ClearTestPlanID,
		TestCaseCode:    req.TestCaseCode,
		Classification:  req.Classification,
		Title:           req.Title,
		Objective:       req.Objective,
		Priority:        req.Priority,
		Preconditions:   req.Preconditions,
		TestData:        req.TestData,
		Steps:           req.Steps,
		ExpectedResult:  req.ExpectedResult,
		Assertions:      req.Assertions,
		Dependencies:    req.Dependencies,
		Assignee1:       req.Assignee1,
		Assignee2:       req.Assignee2,
		Notes:           req.Notes,
		IsEnabled:       req.IsEnabled,
		OrderIndex:      req.OrderIndex,
	}

	testCaseID := chi.URLParam(r, "testCaseId")
	detail, err := h.tcSvc.Update(r.Context(), testcase.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, testCaseID, in)
	if err != nil {
		h.writeServiceError(w, r, "testcase_update_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toTestCaseDetailDTO(detail))
}

// HandleReview handles POST /api/v1/test-cases/{testCaseId}/review.
func (h *TestCaseHandler) HandleReview(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	var req ReviewTestCaseRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Decision == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'decision' ('approved' or 'rejected') is required", nil)
		return
	}

	testCaseID := chi.URLParam(r, "testCaseId")
	detail, err := h.tcSvc.Review(r.Context(), testcase.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, testCaseID, testcase.ReviewInput{
		Decision:   *req.Decision,
		ReviewNote: derefString(req.ReviewNote),
	})
	if err != nil {
		h.writeServiceError(w, r, "testcase_review_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toTestCaseDetailDTO(detail))
}

// HandleEnable handles POST /api/v1/test-cases/{testCaseId}/enable.
func (h *TestCaseHandler) HandleEnable(w http.ResponseWriter, r *http.Request) {
	h.handleSetEnabled(w, r, true)
}

// HandleDisable handles POST /api/v1/test-cases/{testCaseId}/disable.
func (h *TestCaseHandler) HandleDisable(w http.ResponseWriter, r *http.Request) {
	h.handleSetEnabled(w, r, false)
}

func (h *TestCaseHandler) handleSetEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	testCaseID := chi.URLParam(r, "testCaseId")
	detail, err := h.tcSvc.SetEnabled(r.Context(), testcase.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, testCaseID, enabled)
	if err != nil {
		h.writeServiceError(w, r, "testcase_toggle_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toTestCaseDetailDTO(detail))
}

// HandleDelete handles DELETE /api/v1/test-cases/{testCaseId}.
func (h *TestCaseHandler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.tcSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Test case service unavailable", nil)
		return
	}

	testCaseID := chi.URLParam(r, "testCaseId")
	if err := h.tcSvc.Delete(r.Context(), testcase.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, testCaseID); err != nil {
		h.writeServiceError(w, r, "testcase_delete_failed_internal", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func parseTestCaseListFilter(r *http.Request) (testcase.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := testcase.ListFilter{
		Page:  testcase.DefaultPage,
		Limit: testcase.DefaultLimit,
	}

	for _, pair := range []struct {
		key string
		dst **string
	}{
		{"feature_id", &filter.FeatureID},
		{"test_plan_id", &filter.TestPlanID},
		{"target_id", &filter.TargetID},
	} {
		if q.Has(pair.key) {
			val := strings.TrimSpace(q.Get(pair.key))
			if _, ok := project.NormalizeUUID(val); !ok {
				return testcase.ListFilter{}, "Query parameter '" + pair.key + "' must be a valid UUID", false
			}
			*pair.dst = &val
		}
	}

	if q.Has("classification") {
		val := strings.TrimSpace(q.Get("classification"))
		if !testcase.IsValidClassification(val) {
			return testcase.ListFilter{}, "Query parameter 'classification' must be Positive, Negative, or Boundary", false
		}
		filter.Classification = &val
	}
	if q.Has("source_type") {
		val := strings.TrimSpace(q.Get("source_type"))
		if !testcase.IsValidSourceType(val) {
			return testcase.ListFilter{}, "Query parameter 'source_type' must be observed, ai_recommended, or manual", false
		}
		filter.SourceType = &val
	}
	if q.Has("review_status") {
		val := strings.TrimSpace(q.Get("review_status"))
		if !testcase.IsValidReviewStatus(val) {
			return testcase.ListFilter{}, "Query parameter 'review_status' must be ai_suggested, approved, or rejected", false
		}
		filter.ReviewStatus = &val
	}
	if q.Has("latest_execution_status") {
		val := strings.TrimSpace(q.Get("latest_execution_status"))
		if !testcase.IsValidExecutionStatus(val) {
			return testcase.ListFilter{}, "Query parameter 'latest_execution_status' is invalid", false
		}
		filter.LatestExecutionStatus = &val
	}
	if q.Has("is_enabled") {
		parsed, err := strconv.ParseBool(strings.TrimSpace(q.Get("is_enabled")))
		if err != nil {
			return testcase.ListFilter{}, "Query parameter 'is_enabled' must be true or false", false
		}
		filter.IsEnabled = &parsed
	}
	if q.Has("search") {
		val := q.Get("search")
		filter.Search = &val
	}
	if q.Has("page") {
		page, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || page < 1 {
			return testcase.ListFilter{}, "Query parameter 'page' must be an integer >= 1", false
		}
		filter.Page = page
	}
	if q.Has("limit") {
		limit, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || limit < 1 || limit > testcase.MaxLimit {
			return testcase.ListFilter{}, "Query parameter 'limit' must be an integer between 1 and 100", false
		}
		filter.Limit = limit
	}

	if _, err := testcase.NormalizeListFilter(filter); err != nil {
		return testcase.ListFilter{}, "Invalid test case query parameters", false
	}
	return filter, "", true
}

func (h *TestCaseHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	var polErr *testcase.PolicyRejection
	if errors.As(err, &polErr) {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "POLICY_VIOLATION", polErr.Message, map[string]any{
			"reason_code": polErr.ReasonCode,
		})
		return
	}

	switch {
	case errors.Is(err, testcase.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid test case payload or parameters", nil)
	case errors.Is(err, testcase.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or test case not found", nil)
	case errors.Is(err, testcase.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this test case", nil)
	case errors.Is(err, testcase.ErrDuplicateCode):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "A test case with this test_case_code already exists in the project", nil)
	case errors.Is(err, testcase.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Test cases cannot be modified on an archived project", nil)
	case errors.Is(err, testcase.ErrTestCaseHasExecutions):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Test case cannot be deleted because immutable execution history exists", nil)
	case errors.Is(err, testcase.ErrExecutionInFlight):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Test case cannot be modified while an execution is queued or running", nil)
	case errors.Is(err, testcase.ErrBoundToActiveApproval):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Test case belongs to a plan bound to an active approval", nil)
	case errors.Is(err, testcase.ErrPlanLocked):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Target test plan is archived or locked by execution history", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal test case operation error", nil)
	}
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func toTestCaseDTO(tc testcase.TestCase) TestCaseDTO {
	return TestCaseDTO{
		ID:                    tc.ID,
		ProjectID:             tc.ProjectID,
		TargetID:              tc.TargetID,
		FeatureID:             tc.FeatureID,
		TestPlanID:            tc.TestPlanID,
		ObservationID:         tc.ObservationID,
		TestCaseCode:          tc.TestCaseCode,
		Classification:        tc.Classification,
		Title:                 tc.Title,
		Objective:             tc.Objective,
		SourceType:            tc.SourceType,
		ReviewStatus:          tc.ReviewStatus,
		Priority:              tc.Priority,
		Preconditions:         tc.Preconditions,
		TestData:              tc.TestData,
		Steps:                 tc.Steps,
		ExpectedResult:        tc.ExpectedResult,
		Assertions:            tc.Assertions,
		Dependencies:          tc.Dependencies,
		Assignee1:             tc.Assignee1,
		Assignee2:             tc.Assignee2,
		Notes:                 tc.Notes,
		IsEnabled:             tc.IsEnabled,
		OrderIndex:            tc.OrderIndex,
		LatestExecutionStatus: tc.LatestExecutionStatus,
		LatestExecutionCaseID: tc.LatestExecutionCaseID,
		CreatedBy:             tc.CreatedBy,
		CreatedAt:             tc.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:             tc.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func toTestCaseDetailDTO(d testcase.Detail) TestCaseDetailDTO {
	var obsDTO *TestCaseObservationSummaryDTO
	if d.Observation != nil {
		obsDTO = &TestCaseObservationSummaryDTO{
			ID:              d.Observation.ID,
			ExplorationID:   d.Observation.ExplorationID,
			TargetID:        d.Observation.TargetID,
			ObservationType: d.Observation.ObservationType,
			ObservedURL:     d.Observation.ObservedURL,
			PageTitle:       d.Observation.PageTitle,
			ObservedAt:      d.Observation.ObservedAt.UTC().Format(time.RFC3339),
		}
	}

	var revDTO *TestCaseReviewSummaryDTO
	if d.LatestReview != nil {
		revDTO = &TestCaseReviewSummaryDTO{
			Decision:   d.LatestReview.Decision,
			ReviewedBy: d.LatestReview.ReviewedBy,
			ReviewedAt: d.LatestReview.ReviewedAt.UTC().Format(time.RFC3339),
			ReviewNote: d.LatestReview.ReviewNote,
		}
	}

	execs := make([]TestCaseExecutionSummaryDTO, 0, len(d.Executions))
	for _, ex := range d.Executions {
		var started, finished *string
		if ex.StartedAt != nil {
			s := ex.StartedAt.UTC().Format(time.RFC3339)
			started = &s
		}
		if ex.FinishedAt != nil {
			s := ex.FinishedAt.UTC().Format(time.RFC3339)
			finished = &s
		}
		execs = append(execs, TestCaseExecutionSummaryDTO{
			ID:             ex.ID,
			ExecutionJobID: ex.ExecutionJobID,
			Status:         ex.Status,
			ActualResult:   ex.ActualResult,
			DurationMS:     ex.DurationMS,
			TriggeredBy:    ex.TriggeredBy,
			StartedAt:      started,
			FinishedAt:     finished,
			CreatedAt:      ex.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	return TestCaseDetailDTO{
		TestCaseDTO:     toTestCaseDTO(d.TestCase),
		FeatureName:     d.FeatureName,
		TestPlanTitle:   d.TestPlanTitle,
		Observation:     obsDTO,
		LatestReview:    revDTO,
		ExecutionsCount: d.ExecutionsCount,
		Executions:      execs,
	}
}
