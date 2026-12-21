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

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

// ApprovalHandler serves /api/v1/test-plans/{planId}/approvals and /api/v1/approvals* HTTP endpoints.
type ApprovalHandler struct {
	approvalSvc *approval.Service
	logger      *slog.Logger
}

// NewApprovalHandler constructs an ApprovalHandler.
func NewApprovalHandler(approvalSvc *approval.Service, logger *slog.Logger) *ApprovalHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ApprovalHandler{
		approvalSvc: approvalSvc,
		logger:      logger,
	}
}

// ApproveRequestDTO matches OpenAPI ApproveRequest.
type ApproveRequestDTO struct {
	ExpectedPlanHash *string `json:"expected_plan_hash"`
	DecisionNote     *string `json:"decision_note"`
}

// RejectRequestDTO matches OpenAPI RejectRequest.
type RejectRequestDTO struct {
	DecisionNote *string `json:"decision_note"`
}

// ApprovalDTO matches OpenAPI Approval with explicit lifecycle state and consumption flags.
type ApprovalDTO struct {
	ID                 string          `json:"id"`
	ProjectID          string          `json:"project_id"`
	TestPlanID         string          `json:"test_plan_id"`
	PlanVersion        int             `json:"plan_version"`
	PlanHash           string          `json:"plan_hash"`
	PlanSnapshot       json.RawMessage `json:"plan_snapshot"`
	Status             string          `json:"status"`
	EffectiveState     string          `json:"effective_state"`
	IsConsumed         bool            `json:"is_consumed"`
	IsExpired          bool            `json:"is_expired"`
	RequestedBy        string          `json:"requested_by"`
	DecidedBy          *string         `json:"decided_by"`
	DecisionNote       string          `json:"decision_note"`
	MaxExecutions      int             `json:"max_executions"`
	ExecutionsUsed     int             `json:"executions_used"`
	RequestedAt        string          `json:"requested_at"`
	DecidedAt          *string         `json:"decided_at"`
	ExpiresAt          *string         `json:"expires_at"`
	InvalidatedAt      *string         `json:"invalidated_at"`
	InvalidationReason *string         `json:"invalidation_reason,omitempty"`
}

// PaginatedApprovalsDTO matches OpenAPI PaginatedApprovals.
type PaginatedApprovalsDTO struct {
	Items      []ApprovalDTO       `json:"items"`
	Pagination approval.Pagination `json:"pagination"`
}

// RequireValidApprovalID validates that {approvalId} URL param is a canonical UUID.
func (h *ApprovalHandler) RequireValidApprovalID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "approvalId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid approval identifier", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner resolves the owning user ID for middleware.RequireResourceOwner.
func (h *ApprovalHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.approvalSvc == nil {
		return "", errors.New("approval service unavailable")
	}
	approvalID := chi.URLParam(r, "approvalId")
	ownerID, err := h.approvalSvc.LookupApprovalOwnerID(ctx, approvalID)
	if errors.Is(err, approval.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	if err != nil {
		return "", err
	}
	return ownerID, nil
}

// HandleRequestForPlan handles POST /api/v1/test-plans/{planId}/approvals.
func (h *ApprovalHandler) HandleRequestForPlan(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.approvalSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Approval service unavailable", nil)
		return
	}

	if r.Body != nil && r.ContentLength > 0 {
		var emptyReq struct{}
		status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &emptyReq)
		if !ok {
			httpx.WriteError(w, r, status, code, msg, nil)
			return
		}
	}

	planID := chi.URLParam(r, "planId")
	created, err := h.approvalSvc.RequestForPlan(r.Context(), approval.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, planID)
	if err != nil {
		h.writeServiceError(w, r, "approval_request_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toApprovalDTO(created, h.approvalSvc.Now()))
}

// HandleList handles GET /api/v1/approvals.
func (h *ApprovalHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.approvalSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Approval service unavailable", nil)
		return
	}

	q := r.URL.Query()
	filter := approval.ListFilter{}
	if pRaw := strings.TrimSpace(q.Get("page")); pRaw != "" {
		v, err := strconv.Atoi(pRaw)
		if err != nil || v < 1 {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Parameter 'page' must be a positive integer", nil)
			return
		}
		filter.Page = v
	}
	if lRaw := strings.TrimSpace(q.Get("limit")); lRaw != "" {
		v, err := strconv.Atoi(lRaw)
		if err != nil || v < 1 {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Parameter 'limit' must be a positive integer", nil)
			return
		}
		filter.Limit = v
	}
	if projRaw := strings.TrimSpace(q.Get("project_id")); projRaw != "" {
		filter.ProjectID = &projRaw
	}
	if planRaw := strings.TrimSpace(q.Get("test_plan_id")); planRaw != "" {
		filter.TestPlanID = &planRaw
	}
	if stRaw := strings.TrimSpace(q.Get("status")); stRaw != "" {
		filter.Status = &stRaw
	}

	res, err := h.approvalSvc.List(r.Context(), u.ID, filter)
	if err != nil {
		h.writeServiceError(w, r, "approval_list_failed_internal", err)
		return
	}

	now := h.approvalSvc.Now()
	items := make([]ApprovalDTO, 0, len(res.Items))
	for _, item := range res.Items {
		items = append(items, toApprovalDTO(item, now))
	}

	httpx.WriteJSON(w, http.StatusOK, PaginatedApprovalsDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

// HandleGetDetail handles GET /api/v1/approvals/{approvalId}.
func (h *ApprovalHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.approvalSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Approval service unavailable", nil)
		return
	}

	approvalID := chi.URLParam(r, "approvalId")
	app, err := h.approvalSvc.GetDetail(r.Context(), u.ID, approvalID)
	if err != nil {
		h.writeServiceError(w, r, "approval_get_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toApprovalDTO(app, h.approvalSvc.Now()))
}

// HandleApprove handles POST /api/v1/approvals/{approvalId}/approve.
func (h *ApprovalHandler) HandleApprove(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.approvalSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Approval service unavailable", nil)
		return
	}

	var req ApproveRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.ExpectedPlanHash == nil || strings.TrimSpace(*req.ExpectedPlanHash) == "" {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'expected_plan_hash' is required", nil)
		return
	}
	note := ""
	if req.DecisionNote != nil {
		note = *req.DecisionNote
	}

	approvalID := chi.URLParam(r, "approvalId")
	updated, err := h.approvalSvc.Approve(r.Context(), approval.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, approvalID, *req.ExpectedPlanHash, note)
	if err != nil {
		h.writeServiceError(w, r, "approval_approve_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toApprovalDTO(updated, h.approvalSvc.Now()))
}

// HandleReject handles POST /api/v1/approvals/{approvalId}/reject.
func (h *ApprovalHandler) HandleReject(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.approvalSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Approval service unavailable", nil)
		return
	}

	var req RejectRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.DecisionNote == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'decision_note' is required (3..1000 chars)", nil)
		return
	}

	approvalID := chi.URLParam(r, "approvalId")
	updated, err := h.approvalSvc.Reject(r.Context(), approval.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, approvalID, *req.DecisionNote)
	if err != nil {
		h.writeServiceError(w, r, "approval_reject_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toApprovalDTO(updated, h.approvalSvc.Now()))
}

func (h *ApprovalHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, approval.ErrValidation), errors.Is(err, approval.ErrMissingDecisionNote):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
	case errors.Is(err, approval.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Approval or test plan not found", nil)
	case errors.Is(err, approval.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this approval", nil)
	case errors.Is(err, approval.ErrPlanNotReady):
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "POLICY_VIOLATION", err.Error(), nil)
	case errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval):
		httpx.WriteError(w, r, http.StatusConflict, planhash.ErrCodeEnvelopeExpansionRequiresApproval, "Autonomous envelope expansion requires new QA approval", nil)
	case errors.Is(err, approval.ErrProjectArchived),
		errors.Is(err, approval.ErrPlanArchived),
		errors.Is(err, approval.ErrActiveApprovalExists),
		errors.Is(err, approval.ErrInvalidTransition),
		errors.Is(err, approval.ErrAlreadyConsumed),
		errors.Is(err, approval.ErrAlreadyExpired),
		errors.Is(err, approval.ErrPlanHashMismatch),
		errors.Is(err, approval.ErrInvalidSnapshot),
		errors.Is(err, approval.ErrRetryNotEligible):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", err.Error(), nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal approval operation error", nil)
	}
}

func toApprovalDTO(a approval.Approval, now time.Time) ApprovalDTO {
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
	snap := a.PlanSnapshot
	if len(snap) == 0 {
		snap = json.RawMessage(`{}`)
	}
	return ApprovalDTO{
		ID:                 a.ID,
		ProjectID:          a.ProjectID,
		TestPlanID:         a.TestPlanID,
		PlanVersion:        a.PlanVersion,
		PlanHash:           a.PlanHash,
		PlanSnapshot:       snap,
		Status:             a.Status,
		EffectiveState:     a.EffectiveState(now),
		IsConsumed:         a.IsConsumed(),
		IsExpired:          a.IsExpiredAt(now),
		RequestedBy:        a.RequestedBy,
		DecidedBy:          a.DecidedBy,
		DecisionNote:       a.DecisionNote,
		MaxExecutions:      a.MaxExecutions,
		ExecutionsUsed:     a.ExecutionsUsed,
		RequestedAt:        a.RequestedAt.UTC().Format(time.RFC3339),
		DecidedAt:          decided,
		ExpiresAt:          expires,
		InvalidatedAt:      invalidated,
		InvalidationReason: a.InvalidationReason,
	}
}
