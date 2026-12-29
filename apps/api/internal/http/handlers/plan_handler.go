package handlers

import (
	"context"
	"encoding/json"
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
	"github.com/sentriq/sentriq/apps/api/internal/plan"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// PlanHandler serves /api/v1/projects/{projectId}/test-plans*, module plan
// creation routes, and /api/v1/test-plans/{planId} HTTP endpoints.
type PlanHandler struct {
	planSvc *plan.Service
	logger  *slog.Logger
}

// NewPlanHandler constructs a PlanHandler.
func NewPlanHandler(planSvc *plan.Service, logger *slog.Logger) *PlanHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &PlanHandler{
		planSvc: planSvc,
		logger:  logger,
	}
}

// CreateTestPlanRequestDTO matches OpenAPI CreateTestPlanRequest.
type CreateTestPlanRequestDTO struct {
	TargetID    *string        `json:"target_id"`
	AISessionID *string        `json:"ai_session_id"`
	Title       *string        `json:"title"`
	Module      *string        `json:"module"`
	ScanMode    *string        `json:"scan_mode"`
	Tools       []string       `json:"tools"`
	Parameters  map[string]any `json:"parameters"`
	TestCaseIDs []string       `json:"test_case_ids"`
	Status      *string        `json:"status"`
}

// CreateAutomationPlanRequestDTO matches OpenAPI CreateAutomationPlanRequest.
type CreateAutomationPlanRequestDTO struct {
	TargetID    *string        `json:"target_id"`
	AISessionID *string        `json:"ai_session_id"`
	Title       *string        `json:"title"`
	ScanMode    *string        `json:"scan_mode"`
	Parameters  map[string]any `json:"parameters"`
	TestCaseIDs []string       `json:"test_case_ids"`
	Status      *string        `json:"status"`
}

// CreateSecurityPlanRequestDTO matches OpenAPI CreateSecurityPlanRequest.
type CreateSecurityPlanRequestDTO struct {
	TargetID   *string        `json:"target_id"`
	Title      *string        `json:"title"`
	ScanMode   *string        `json:"scan_mode"`
	Tools      []string       `json:"tools"`
	Parameters map[string]any `json:"parameters"`
	Status     *string        `json:"status"`
}

// CreateSourceAuditPlanRequestDTO matches OpenAPI CreateSourceAuditPlanRequest.
type CreateSourceAuditPlanRequestDTO struct {
	TargetID   *string        `json:"target_id"`
	Title      *string        `json:"title"`
	Parameters map[string]any `json:"parameters"`
	Status     *string        `json:"status"`
}

// UpdateTestPlanRequestDTO matches OpenAPI UpdateTestPlanRequest.
type UpdateTestPlanRequestDTO struct {
	Title       *string         `json:"title"`
	ScanMode    *string         `json:"scan_mode"`
	Tools       *[]string       `json:"tools"`
	Parameters  *map[string]any `json:"parameters"`
	TestCaseIDs *[]string       `json:"test_case_ids"`
	Status      *string         `json:"status"`
}

// TestPlanDTO matches OpenAPI TestPlan.
type TestPlanDTO struct {
	ID          string         `json:"id"`
	ProjectID   string         `json:"project_id"`
	TargetID    string         `json:"target_id"`
	AISessionID *string        `json:"ai_session_id"`
	Title       string         `json:"title"`
	Module      string         `json:"module"`
	ScanMode    string         `json:"scan_mode"`
	Tools       []string       `json:"tools"`
	Parameters  map[string]any `json:"parameters"`
	PlanHash    string         `json:"plan_hash"`
	Version     int            `json:"version"`
	Status      string         `json:"status"`
	CreatedBy   string         `json:"created_by"`
	CreatedAt   string         `json:"created_at"`
	UpdatedAt   string         `json:"updated_at"`
}

// PlanApprovalSummaryDTO matches OpenAPI PlanApprovalSummary.
type PlanApprovalSummaryDTO struct {
	ID             string  `json:"id"`
	PlanVersion    int     `json:"plan_version"`
	PlanHash       string  `json:"plan_hash"`
	Status         string  `json:"status"`
	ExecutionsUsed int     `json:"executions_used"`
	RequestedAt    string  `json:"requested_at"`
	DecidedAt      *string `json:"decided_at"`
	ExpiresAt      *string `json:"expires_at"`
	InvalidatedAt  *string `json:"invalidated_at"`
}

// PlanApprovalReadinessDTO matches OpenAPI PlanApprovalReadiness.
type PlanApprovalReadinessDTO struct {
	ReadyForApproval         bool                    `json:"ready_for_approval"`
	PlanHashMatchesLiveState bool                    `json:"plan_hash_matches_live_state"`
	CanonicalSnapshotHash    string                  `json:"canonical_snapshot_hash"`
	ActiveApprovalID         *string                 `json:"active_approval_id"`
	LatestApproval           *PlanApprovalSummaryDTO `json:"latest_approval"`
	BlockingReasons          []string                `json:"blocking_reasons"`
}

// TestPlanDetailDTO matches OpenAPI TestPlanDetail.
type TestPlanDetailDTO struct {
	TestPlanDTO
	Target            planhash.TargetSnapshot     `json:"target"`
	Scope             planhash.ScopeSnapshot      `json:"scope"`
	CanonicalSnapshot json.RawMessage             `json:"canonical_snapshot"`
	TestCases         []planhash.TestCaseSnapshot `json:"test_cases"`
	ApprovalReadiness PlanApprovalReadinessDTO    `json:"approval_readiness"`
}

// PaginatedTestPlansDTO matches OpenAPI PaginatedTestPlans.
type PaginatedTestPlansDTO struct {
	Items      []TestPlanDTO   `json:"items"`
	Pagination plan.Pagination `json:"pagination"`
}

// RequireValidPlanID validates that {planId} Chi URL parameter is a canonical UUID.
func (h *PlanHandler) RequireValidPlanID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "planId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'planId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner implements middleware.ResourceOwnerLookup for /{planId} routes.
func (h *PlanHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.planSvc == nil {
		return "", errors.New("plan service unavailable")
	}
	rawID := chi.URLParam(r, "planId")
	ownerID, err := h.planSvc.LookupPlanOwnerID(ctx, rawID)
	if err != nil {
		if errors.Is(err, plan.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleList handles GET /api/v1/projects/{projectId}/test-plans.
func (h *PlanHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	filter, errMsg, ok := parsePlanListFilter(r)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	res, err := h.planSvc.List(r.Context(), u.ID, projectID, filter)
	if err != nil {
		h.writeServiceError(w, r, "plan_list_failed_internal", err)
		return
	}

	items := make([]TestPlanDTO, 0, len(res.Items))
	for _, pl := range res.Items {
		items = append(items, toTestPlanDTO(pl))
	}
	httpx.WriteJSON(w, http.StatusOK, PaginatedTestPlansDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

// HandleCreate handles POST /api/v1/projects/{projectId}/test-plans.
func (h *PlanHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	var req CreateTestPlanRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.TargetID == nil || req.Title == nil || req.Module == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'target_id', 'title', and 'module' are required", nil)
		return
	}

	scanMode := ""
	if req.ScanMode != nil {
		scanMode = *req.ScanMode
	}
	planStatus := ""
	if req.Status != nil {
		planStatus = *req.Status
	}

	projectID := chi.URLParam(r, "projectId")
	detail, err := h.planSvc.Create(r.Context(), plan.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, plan.CreateInput{
		TargetID:    *req.TargetID,
		AISessionID: req.AISessionID,
		Title:       *req.Title,
		Module:      *req.Module,
		ScanMode:    scanMode,
		Tools:       req.Tools,
		Parameters:  req.Parameters,
		TestCaseIDs: req.TestCaseIDs,
		Status:      planStatus,
	})
	if err != nil {
		h.writeServiceError(w, r, "plan_create_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toTestPlanDetailDTO(detail))
}

// HandleCreateAutomation handles POST /api/v1/projects/{projectId}/automation/plans.
func (h *PlanHandler) HandleCreateAutomation(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	var req CreateAutomationPlanRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.TargetID == nil || req.Title == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'target_id' and 'title' are required", nil)
		return
	}

	scanMode := plan.ScanModeFunctional
	if req.ScanMode != nil {
		scanMode = *req.ScanMode
	}
	planStatus := ""
	if req.Status != nil {
		planStatus = *req.Status
	}

	projectID := chi.URLParam(r, "projectId")
	detail, err := h.planSvc.Create(r.Context(), plan.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, plan.CreateInput{
		TargetID:    *req.TargetID,
		AISessionID: req.AISessionID,
		Title:       *req.Title,
		Module:      plan.ModuleAutomation,
		ScanMode:    scanMode,
		Tools:       []string{"playwright"},
		Parameters:  req.Parameters,
		TestCaseIDs: req.TestCaseIDs,
		Status:      planStatus,
	})
	if err != nil {
		h.writeServiceError(w, r, "plan_create_automation_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toTestPlanDetailDTO(detail))
}

// HandleCreateSecurity handles POST /api/v1/projects/{projectId}/security/plans.
func (h *PlanHandler) HandleCreateSecurity(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	var req CreateSecurityPlanRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.TargetID == nil || req.Title == nil || req.ScanMode == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'target_id', 'title', and 'scan_mode' are required", nil)
		return
	}

	planStatus := ""
	if req.Status != nil {
		planStatus = *req.Status
	}

	projectID := chi.URLParam(r, "projectId")
	detail, err := h.planSvc.Create(r.Context(), plan.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, plan.CreateInput{
		TargetID:   *req.TargetID,
		Title:      *req.Title,
		Module:     plan.ModuleSecurity,
		ScanMode:   *req.ScanMode,
		Tools:      req.Tools,
		Parameters: req.Parameters,
		Status:     planStatus,
	})
	if err != nil {
		h.writeServiceError(w, r, "plan_create_security_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toTestPlanDetailDTO(detail))
}

// HandleCreateSourceAudit handles POST /api/v1/projects/{projectId}/source-audit/plans.
func (h *PlanHandler) HandleCreateSourceAudit(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	var req CreateSourceAuditPlanRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.TargetID == nil || req.Title == nil || req.Parameters == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'target_id', 'title', and 'parameters' are required", nil)
		return
	}

	tools, ok, errMsg := extractAnalyzers(req.Parameters)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}
	if errMsg := validateSourceAuditParameters(req.Parameters); errMsg != "" {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}
	planStatus := ""
	if req.Status != nil {
		planStatus = *req.Status
	}

	projectID := chi.URLParam(r, "projectId")
	detail, err := h.planSvc.Create(r.Context(), plan.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, plan.CreateInput{
		TargetID:   *req.TargetID,
		Title:      *req.Title,
		Module:     plan.ModuleSourceAudit,
		ScanMode:   plan.ScanModeStaticAI,
		Tools:      tools,
		Parameters: req.Parameters,
		Status:     planStatus,
	})
	if err != nil {
		h.writeServiceError(w, r, "plan_create_source_audit_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toTestPlanDetailDTO(detail))
}

// HandleGetDetail handles GET /api/v1/test-plans/{planId}.
func (h *PlanHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	planID := chi.URLParam(r, "planId")
	detail, err := h.planSvc.GetDetail(r.Context(), u.ID, planID)
	if err != nil {
		h.writeServiceError(w, r, "plan_get_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toTestPlanDetailDTO(detail))
}

// HandleUpdate handles PATCH /api/v1/test-plans/{planId}.
func (h *PlanHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	var req UpdateTestPlanRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Title == nil && req.ScanMode == nil && req.Tools == nil &&
		req.Parameters == nil && req.TestCaseIDs == nil && req.Status == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "At least one updatable field is required", nil)
		return
	}

	planID := chi.URLParam(r, "planId")
	detail, err := h.planSvc.Update(r.Context(), plan.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, planID, plan.UpdateInput{
		Title:       req.Title,
		ScanMode:    req.ScanMode,
		Tools:       req.Tools,
		Parameters:  req.Parameters,
		TestCaseIDs: req.TestCaseIDs,
		Status:      req.Status,
	})
	if err != nil {
		h.writeServiceError(w, r, "plan_update_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toTestPlanDetailDTO(detail))
}

// HandleDelete handles DELETE /api/v1/test-plans/{planId}.
func (h *PlanHandler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.planSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Plan service unavailable", nil)
		return
	}

	planID := chi.URLParam(r, "planId")
	if err := h.planSvc.Delete(r.Context(), plan.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, planID); err != nil {
		h.writeServiceError(w, r, "plan_delete_failed_internal", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func parsePlanListFilter(r *http.Request) (plan.ListFilter, string, bool) {
	q := r.URL.Query()
	filter := plan.ListFilter{
		Page:  plan.DefaultPage,
		Limit: plan.DefaultLimit,
	}

	if q.Has("module") {
		rawModule := strings.TrimSpace(q.Get("module"))
		if !plan.IsValidModule(rawModule) {
			return plan.ListFilter{}, "Query parameter 'module' must be one of exploration, automation, security, source_audit", false
		}
		filter.Module = &rawModule
	}
	if q.Has("status") {
		rawStatus := strings.TrimSpace(q.Get("status"))
		if !plan.IsValidStatus(rawStatus) {
			return plan.ListFilter{}, "Query parameter 'status' must be one of draft, ready, archived", false
		}
		filter.Status = &rawStatus
	}
	if q.Has("target_id") {
		rawTarget := strings.TrimSpace(q.Get("target_id"))
		if _, ok := project.NormalizeUUID(rawTarget); !ok {
			return plan.ListFilter{}, "Query parameter 'target_id' must be a valid UUID", false
		}
		filter.TargetID = &rawTarget
	}
	if q.Has("page") {
		page, err := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		if err != nil || page < 1 {
			return plan.ListFilter{}, "Query parameter 'page' must be an integer >= 1", false
		}
		filter.Page = page
	}
	if q.Has("limit") {
		limit, err := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
		if err != nil || limit < 1 || limit > plan.MaxLimit {
			return plan.ListFilter{}, "Query parameter 'limit' must be an integer between 1 and 100", false
		}
		filter.Limit = limit
	}

	if _, err := plan.NormalizeListFilter(filter); err != nil {
		return plan.ListFilter{}, "Invalid test plan query parameters", false
	}
	return filter, "", true
}

var allowedSourceAuditAnalyzers = map[string]struct{}{
	"gitleaks":        {},
	"semgrep":         {},
	"ai_audit_hybrid": {},
}

var allowedSourceAuditProfiles = map[string]struct{}{
	"quick":    {},
	"standard": {},
	"deep":     {},
}

func extractAnalyzers(params map[string]any) ([]string, bool, string) {
	raw, exists := params["analyzers"]
	if !exists || raw == nil {
		return nil, false, "Field 'parameters.analyzers' must be a non-empty array of analyzer names"
	}
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return nil, false, "Field 'parameters.analyzers' must be a non-empty array of analyzer names"
	}
	seen := make(map[string]struct{}, len(arr))
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, false, "Field 'parameters.analyzers' entries must be non-empty strings"
		}
		norm := strings.ToLower(strings.TrimSpace(s))
		if _, allowed := allowedSourceAuditAnalyzers[norm]; !allowed {
			return nil, false, "Unsupported analyzer '" + norm + "'; allowed: gitleaks, semgrep, ai_audit_hybrid"
		}
		if _, dup := seen[norm]; dup {
			return nil, false, "Duplicate analyzer '" + norm + "' in parameters.analyzers"
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, true, ""
}

func validateSourceAuditParameters(params map[string]any) string {
	for k := range params {
		switch k {
		case "analyzers", "commit_sha", "audit_profile":
		default:
			return "Unsupported field 'parameters." + k + "' for source audit plan"
		}
	}
	if rawSHA, exists := params["commit_sha"]; exists && rawSHA != nil {
		sha, ok := rawSHA.(string)
		if !ok || len(sha) != 40 {
			return "Field 'parameters.commit_sha' must be a 40-char lowercase hex SHA-1"
		}
		for _, ch := range sha {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
				return "Field 'parameters.commit_sha' must be a 40-char lowercase hex SHA-1"
			}
		}
	}
	if rawProf, exists := params["audit_profile"]; exists && rawProf != nil {
		prof, ok := rawProf.(string)
		if !ok {
			return "Field 'parameters.audit_profile' must be a string (quick, standard, deep)"
		}
		if _, allowed := allowedSourceAuditProfiles[strings.ToLower(strings.TrimSpace(prof))]; !allowed {
			return "Invalid 'parameters.audit_profile'; allowed: quick, standard, deep"
		}
	}
	return ""
}

func (h *PlanHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	if errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval) {
		httpx.WriteError(w, r, http.StatusConflict, planhash.ErrCodeEnvelopeExpansionRequiresApproval, "Autonomous envelope expands authorized scope or approval bounds; new QA approval is required", nil)
		return
	}

	var polErr *plan.PolicyRejection
	if errors.As(err, &polErr) {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "POLICY_VIOLATION", polErr.Message, map[string]any{
			"reason_code": polErr.ReasonCode,
		})
		return
	}

	switch {
	case errors.Is(err, plan.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid test plan payload or parameters", nil)
	case errors.Is(err, plan.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or test plan not found", nil)
	case errors.Is(err, plan.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this test plan", nil)
	case errors.Is(err, plan.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Test plans cannot be modified on an archived project", nil)
	case errors.Is(err, plan.ErrPlanArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Archived test plan cannot be modified", nil)
	case errors.Is(err, plan.ErrPlanLockedByApproval):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Test plan is bound to an active approval and cannot be modified or deleted", nil)
	case errors.Is(err, plan.ErrPlanLockedByExecution):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Test plan has execution history and cannot be mutated or deleted", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal test plan operation error", nil)
	}
}

func toTestPlanDTO(pl plan.Plan) TestPlanDTO {
	tools := pl.Tools
	if tools == nil {
		tools = []string{}
	}
	params := pl.Parameters
	if params == nil {
		params = map[string]any{}
	}
	return TestPlanDTO{
		ID:          pl.ID,
		ProjectID:   pl.ProjectID,
		TargetID:    pl.TargetID,
		AISessionID: pl.AISessionID,
		Title:       pl.Title,
		Module:      pl.Module,
		ScanMode:    pl.ScanMode,
		Tools:       tools,
		Parameters:  params,
		PlanHash:    pl.PlanHash,
		Version:     pl.Version,
		Status:      pl.Status,
		CreatedBy:   pl.CreatedBy,
		CreatedAt:   pl.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:   pl.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func toTestPlanDetailDTO(d plan.Detail) TestPlanDetailDTO {
	var latestDTO *PlanApprovalSummaryDTO
	if d.ApprovalReadiness.LatestApproval != nil {
		a := d.ApprovalReadiness.LatestApproval
		var decided, expires, invalidated *string
		if a.DecidedAt != nil {
			s := a.DecidedAt.UTC().Format(time.RFC3339)
			decided = &s
		}
		if a.ExpiresAt != nil {
			s := a.ExpiresAt.UTC().Format(time.RFC3339)
			expires = &s
		}
		if a.InvalidatedAt != nil {
			s := a.InvalidatedAt.UTC().Format(time.RFC3339)
			invalidated = &s
		}
		latestDTO = &PlanApprovalSummaryDTO{
			ID:             a.ID,
			PlanVersion:    a.PlanVersion,
			PlanHash:       a.PlanHash,
			Status:         a.Status,
			ExecutionsUsed: a.ExecutionsUsed,
			RequestedAt:    a.RequestedAt.UTC().Format(time.RFC3339),
			DecidedAt:      decided,
			ExpiresAt:      expires,
			InvalidatedAt:  invalidated,
		}
	}

	reasons := d.ApprovalReadiness.BlockingReasons
	if reasons == nil {
		reasons = []string{}
	}
	cases := d.TestCases
	if cases == nil {
		cases = []planhash.TestCaseSnapshot{}
	}

	return TestPlanDetailDTO{
		TestPlanDTO:       toTestPlanDTO(d.Plan),
		Target:            d.Target,
		Scope:             d.Scope,
		CanonicalSnapshot: d.CanonicalSnapshot,
		TestCases:         cases,
		ApprovalReadiness: PlanApprovalReadinessDTO{
			ReadyForApproval:         d.ApprovalReadiness.ReadyForApproval,
			PlanHashMatchesLiveState: d.ApprovalReadiness.PlanHashMatchesLiveState,
			CanonicalSnapshotHash:    d.ApprovalReadiness.CanonicalSnapshotHash,
			ActiveApprovalID:         d.ApprovalReadiness.ActiveApprovalID,
			LatestApproval:           latestDTO,
			BlockingReasons:          reasons,
		},
	}
}
