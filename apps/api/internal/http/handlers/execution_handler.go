package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/approval"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/planhash"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	defaultSSEPollInterval      = 1 * time.Second
	defaultSSEHeartbeatInterval = 15 * time.Second
	defaultWSWriteTimeout       = 5 * time.Second
	sseReplayModeSnapshot       = "snapshot_on_reconnect"
)

// ExecutionHandler serves /api/v1/approvals/{approvalId}/execute and /api/v1/executions* endpoints.
type ExecutionHandler struct {
	execSvc           *execution.Service
	logger            *slog.Logger
	ssePollInterval   time.Duration
	sseHeartbeatEvery time.Duration
	wsWriteTimeout    time.Duration
	allowedOrigins    []string
	cookieSecure      bool
}

// NewExecutionHandler constructs an ExecutionHandler with production SSE/WS intervals.
func NewExecutionHandler(execSvc *execution.Service, logger *slog.Logger) *ExecutionHandler {
	return NewExecutionHandlerWithIntervals(execSvc, logger, defaultSSEPollInterval, defaultSSEHeartbeatInterval)
}

// NewExecutionHandlerWithIntervals constructs an ExecutionHandler with custom stream intervals for testing.
func NewExecutionHandlerWithIntervals(
	execSvc *execution.Service,
	logger *slog.Logger,
	pollInterval time.Duration,
	heartbeatInterval time.Duration,
) *ExecutionHandler {
	if logger == nil {
		logger = slog.Default()
	}
	if pollInterval <= 0 {
		pollInterval = defaultSSEPollInterval
	}
	if heartbeatInterval <= 0 {
		heartbeatInterval = defaultSSEHeartbeatInterval
	}
	return &ExecutionHandler{
		execSvc:           execSvc,
		logger:            logger,
		ssePollInterval:   pollInterval,
		sseHeartbeatEvery: heartbeatInterval,
		wsWriteTimeout:    defaultWSWriteTimeout,
	}
}

// SetWebSocketOriginPolicy configures allowed browser origins for WebSocket CSWSH checks.
func (h *ExecutionHandler) SetWebSocketOriginPolicy(allowedOrigins []string, cookieSecure bool) {
	if h == nil {
		return
	}
	h.allowedOrigins = append([]string(nil), allowedOrigins...)
	h.cookieSecure = cookieSecure
}

// SetWSWriteTimeout overrides the bounded per-message WebSocket write timeout (intended for testing).
func (h *ExecutionHandler) SetWSWriteTimeout(d time.Duration) {
	if h == nil || d <= 0 {
		return
	}
	h.wsWriteTimeout = d
}

// ExecuteApprovalRequestDTO matches OpenAPI ExecuteApprovalRequest.
type ExecuteApprovalRequestDTO struct {
	IdempotencyKey *string `json:"idempotency_key"`
}

// ExecutionQueuedResponseDTO matches OpenAPI ExecutionQueuedResponse.
type ExecutionQueuedResponseDTO struct {
	ExecutionID      string `json:"execution_id"`
	AttemptNumber    int    `json:"attempt_number"`
	Status           string `json:"status"`
	VerifiedPlanHash string `json:"verified_plan_hash"`
}

// RetryExecutionRequestDTO matches OpenAPI RetryExecutionRequest.
type RetryExecutionRequestDTO struct {
	Reason *string `json:"reason"`
}

// RetryQueuedResponseDTO matches OpenAPI RetryQueuedResponse.
type RetryQueuedResponseDTO struct {
	ExecutionID       string `json:"execution_id"`
	ParentExecutionID string `json:"parent_execution_id"`
	AttemptNumber     int    `json:"attempt_number"`
	Status            string `json:"status"`
}

// CancelExecutionRequestDTO optionally accepts a cancellation rationale.
type CancelExecutionRequestDTO struct {
	Reason *string `json:"reason"`
}

// ExecutionJobDTO matches OpenAPI ExecutionJob without exposing internal paths, secrets,
// frozen_test_cases payloads, or dispatching sentinels.
type ExecutionJobDTO struct {
	ID                    string  `json:"id"`
	ParentExecutionID     *string `json:"parent_execution_id"`
	AttemptNumber         int     `json:"attempt_number"`
	ProjectID             string  `json:"project_id"`
	TestPlanID            string  `json:"test_plan_id"`
	ApprovalID            string  `json:"approval_id"`
	VerifiedPlanHash      string  `json:"verified_plan_hash"`
	TargetContacted       bool    `json:"target_contacted"`
	Module                string  `json:"module"`
	WorkerType            string  `json:"worker_type"`
	Status                string  `json:"status"`
	WorkerID              *string `json:"worker_id"`
	LastHeartbeatAt       *string `json:"last_heartbeat_at"`
	FailureClassification *string `json:"failure_classification"`
	TimeoutSeconds        int     `json:"timeout_seconds"`
	ErrorMessage          *string `json:"error_message"`
	QueuedAt              string  `json:"queued_at"`
	StartedAt             *string `json:"started_at"`
	FinishedAt            *string `json:"finished_at"`
}

// ExecutionResultDTO matches OpenAPI ExecutionResult.
type ExecutionResultDTO struct {
	ID                  string          `json:"id"`
	ExecutionJobID      string          `json:"execution_job_id"`
	Outcome             string          `json:"outcome"`
	SummaryMetrics      json.RawMessage `json:"summary_metrics"`
	AIAnalysisSessionID *string         `json:"ai_analysis_session_id"`
	AISummary           string          `json:"ai_summary"`
	DurationMs          int64           `json:"duration_ms"`
	CreatedAt           string          `json:"created_at"`
}

// ExecutionDetailDTO matches OpenAPI ExecutionDetail.
type ExecutionDetailDTO struct {
	ExecutionJobDTO
	Result *ExecutionResultDTO `json:"result"`
}

// PaginatedExecutionsDTO matches OpenAPI PaginatedExecutions.
type PaginatedExecutionsDTO struct {
	Items      []ExecutionJobDTO    `json:"items"`
	Pagination execution.Pagination `json:"pagination"`
}

// RequireValidExecutionID validates that {executionId} URL param is a canonical UUID.
func (h *ExecutionHandler) RequireValidExecutionID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "executionId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid execution identifier", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner resolves the owning user ID for middleware.RequireResourceOwner.
func (h *ExecutionHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.execSvc == nil {
		return "", errors.New("execution service unavailable")
	}
	execID := chi.URLParam(r, "executionId")
	ownerID, err := h.execSvc.LookupExecutionOwnerID(ctx, execID)
	if errors.Is(err, execution.ErrNotFound) || errors.Is(err, approval.ErrNotFound) {
		return "", middleware.ErrResourceNotFound
	}
	if err != nil {
		return "", err
	}
	return ownerID, nil
}

// HandleExecute handles POST /api/v1/approvals/{approvalId}/execute.
func (h *ExecutionHandler) HandleExecute(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	var req ExecuteApprovalRequestDTO
	status, code, msg, ok := decodeOptionalStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.IdempotencyKey != nil {
		normKey, valid := project.NormalizeUUID(*req.IdempotencyKey)
		if !valid {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'idempotency_key' must be a valid UUID", nil)
			return
		}
		req.IdempotencyKey = &normKey
	}

	approvalID := chi.URLParam(r, "approvalId")
	job, err := h.execSvc.EnqueueFromApproval(r.Context(), execution.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, approvalID, execution.EnqueueInput{
		IdempotencyKey: req.IdempotencyKey,
	})
	if err != nil {
		h.writeServiceError(w, r, "execution_enqueue_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusAccepted, ExecutionQueuedResponseDTO{
		ExecutionID:      job.ID,
		AttemptNumber:    job.AttemptNumber,
		Status:           job.Status,
		VerifiedPlanHash: job.VerifiedPlanHash,
	})
}

// HandleList handles GET /api/v1/executions.
func (h *ExecutionHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	q := r.URL.Query()
	filter := execution.ListFilter{}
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
		normProj, valid := project.NormalizeUUID(projRaw)
		if !valid {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Parameter 'project_id' must be a valid UUID", nil)
			return
		}
		filter.ProjectID = &normProj
	}
	if modRaw := strings.TrimSpace(q.Get("module")); modRaw != "" {
		filter.Module = &modRaw
	}
	if stRaw := strings.TrimSpace(q.Get("status")); stRaw != "" {
		filter.Status = &stRaw
	}

	res, err := h.execSvc.List(r.Context(), u.ID, filter)
	if err != nil {
		h.writeServiceError(w, r, "execution_list_failed_internal", err)
		return
	}

	items := make([]ExecutionJobDTO, 0, len(res.Items))
	for _, item := range res.Items {
		items = append(items, toExecutionJobDTO(item))
	}

	httpx.WriteJSON(w, http.StatusOK, PaginatedExecutionsDTO{
		Items:      items,
		Pagination: res.Pagination,
	})
}

// HandleGetDetail handles GET /api/v1/executions/{executionId}.
func (h *ExecutionHandler) HandleGetDetail(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	execID := chi.URLParam(r, "executionId")
	detail, err := h.execSvc.GetDetail(r.Context(), u.ID, execID)
	if err != nil {
		h.writeServiceError(w, r, "execution_get_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toExecutionDetailDTO(detail))
}

// HandleRetry handles POST /api/v1/executions/{executionId}/retry.
func (h *ExecutionHandler) HandleRetry(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	var req RetryExecutionRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Reason == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'reason' is required", nil)
		return
	}

	execID := chi.URLParam(r, "executionId")
	retryJob, err := h.execSvc.RetryZeroContact(r.Context(), execution.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, execID, execution.RetryInput{
		Reason: *req.Reason,
	})
	if err != nil {
		h.writeServiceError(w, r, "execution_retry_failed_internal", err)
		return
	}

	parentID := ""
	if retryJob.ParentExecutionID != nil {
		parentID = *retryJob.ParentExecutionID
	}

	httpx.WriteJSON(w, http.StatusAccepted, RetryQueuedResponseDTO{
		ExecutionID:       retryJob.ID,
		ParentExecutionID: parentID,
		AttemptNumber:     retryJob.AttemptNumber,
		Status:            retryJob.Status,
	})
}

// HandleCancel handles POST /api/v1/executions/{executionId}/cancel.
func (h *ExecutionHandler) HandleCancel(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	var req CancelExecutionRequestDTO
	status, code, msg, ok := decodeOptionalStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	reason := ""
	if req.Reason != nil {
		reason = *req.Reason
	}

	execID := chi.URLParam(r, "executionId")
	updated, err := h.execSvc.Cancel(r.Context(), execution.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, execID, execution.CancelInput{
		Reason: reason,
	})
	if err != nil {
		h.writeServiceError(w, r, "execution_cancel_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toExecutionJobDTO(updated))
}

func detailStateSignature(d execution.Detail) string {
	var workerID, hb, errMsg, fin, resID string
	if d.Job.WorkerID != nil {
		workerID = *d.Job.WorkerID
	}
	if d.Job.LastHeartbeatAt != nil {
		hb = d.Job.LastHeartbeatAt.UTC().Format(time.RFC3339Nano)
	}
	if d.Job.ErrorMessage != nil {
		errMsg = *d.Job.ErrorMessage
	}
	if d.Job.FinishedAt != nil {
		fin = d.Job.FinishedAt.UTC().Format(time.RFC3339Nano)
	}
	if d.Result != nil {
		resID = d.Result.ID
	}
	return strings.Join([]string{
		d.Job.Status,
		strconv.FormatBool(d.Job.TargetContacted),
		workerID,
		hb,
		errMsg,
		fin,
		resID,
	}, "|")
}

func decodeOptionalStrictJSON(w http.ResponseWriter, r *http.Request, dst any) (int, string, string, bool) {
	if r.Body == nil || r.ContentLength == 0 {
		return 0, "", "", true
	}

	r.Body = http.MaxBytesReader(w, r.Body, httpx.MaxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Request body exceeds maximum allowed size of 1 MiB", false
		}
		return http.StatusBadRequest, "VALIDATION_FAILED", "Malformed or unreadable JSON request body", false
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, "", "", true
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return http.StatusBadRequest, "VALIDATION_FAILED", "Request body must be a JSON object", false
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, "VALIDATION_FAILED", "Malformed or invalid JSON request body", false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, "VALIDATION_FAILED", "Request body must contain a single JSON object", false
	}

	return 0, "", "", true
}

func (h *ExecutionHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	switch {
	case errors.Is(err, execution.ErrNotFound), errors.Is(err, approval.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Execution or approval resource not found", nil)
	case errors.Is(err, execution.ErrForbidden), errors.Is(err, approval.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this resource", nil)
	case errors.Is(err, execution.ErrValidation),
		errors.Is(err, approval.ErrValidation),
		errors.Is(err, project.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Execution request validation failed", nil)
	case errors.Is(err, approval.ErrPlanNotReady):
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "PLAN_NOT_READY", "Test plan is not ready for execution", nil)
	case errors.Is(err, approval.ErrPlanHashMismatch), errors.Is(err, approval.ErrInvalidSnapshot):
		httpx.WriteError(w, r, http.StatusConflict, "PLAN_HASH_MISMATCH", "Approval plan hash does not match current canonical plan snapshot", nil)
	case errors.Is(err, approval.ErrAlreadyExpired), errors.Is(err, execution.ErrApprovalExpired):
		httpx.WriteError(w, r, http.StatusConflict, "APPROVAL_EXPIRED", "Approval has expired and can no longer be executed", nil)
	case errors.Is(err, approval.ErrAlreadyConsumed):
		httpx.WriteError(w, r, http.StatusConflict, "APPROVAL_CONSUMED", "Approval single-use quota has already been consumed", nil)
	case errors.Is(err, execution.ErrRetryBlocked), errors.Is(err, approval.ErrRetryNotEligible):
		httpx.WriteError(w, r, http.StatusConflict, "RETRY_NOT_ELIGIBLE", "Zero-contact retry policy blocked this execution; request a new approval", nil)
	case errors.Is(err, execution.ErrJobTerminal),
		errors.Is(err, execution.ErrInvalidTransition),
		errors.Is(err, execution.ErrDoubleDispatch),
		errors.Is(err, approval.ErrInvalidTransition),
		errors.Is(err, approval.ErrProjectArchived),
		errors.Is(err, approval.ErrPlanArchived),
		errors.Is(err, approval.ErrActiveApprovalExists):
		httpx.WriteError(w, r, http.StatusConflict, "INVALID_STATE_TRANSITION", "Execution state does not allow this operation", nil)
	case errors.Is(err, planhash.ErrEnvelopeExpansionRequiresApproval):
		httpx.WriteError(w, r, http.StatusConflict, planhash.ErrCodeEnvelopeExpansionRequiresApproval, "Execution exceeds approved autonomous envelope bounds; new QA approval is required", nil)
	case errors.Is(err, execution.ErrScopeViolation):
		httpx.WriteError(w, r, http.StatusConflict, "SCOPE_VIOLATION", formatScopeViolationMessage(err), nil)
	case errors.Is(err, execution.ErrFrozenPayloadSecretDetected):
		httpx.WriteError(w, r, http.StatusConflict, "FROZEN_PAYLOAD_REJECTED", "Execution payload failed credential sanitization checks", nil)
	case errors.Is(err, context.DeadlineExceeded):
		httpx.WriteError(w, r, http.StatusGatewayTimeout, "REQUEST_TIMEOUT", "Request exceeded server processing timeout", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.Any("error", err),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal execution processing failure", nil)
	}
}

func formatScopeViolationMessage(err error) string {
	const fallback = "Execution violates authorized target scope policy"
	if err == nil {
		return fallback
	}
	raw := execution.RedactExecutionText(err.Error(), 300)
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "mutating method") && strings.Contains(lower, "safe_validation"):
		return "Target scope policy denied execution: " + extractAfterLastColon(raw, "mutating HTTP method is forbidden in SAFE_VALIDATION (remove PUT/PATCH/DELETE from target scope)")
	case strings.Contains(lower, "allow_active_scan"):
		return "Target scope policy denied execution: " + extractAfterLastColon(raw, "active scan flag is incompatible with selected scan mode")
	case strings.Contains(lower, "authorization_status"):
		return "Target scope policy denied execution: target authorization status is not authorized"
	case strings.Contains(lower, "auto_registration"):
		return "Target scope policy denied execution: " + extractAfterLastColon(raw, "auto_registration scope requirements not satisfied")
	default:
		return fallback
	}
}

func extractAfterLastColon(s, fallback string) string {
	idx := strings.LastIndex(s, ":")
	if idx == -1 || idx+1 >= len(s) {
		return fallback
	}
	msg := strings.TrimSpace(s[idx+1:])
	if msg == "" {
		return fallback
	}
	return msg
}

func toExecutionJobDTO(j execution.Job) ExecutionJobDTO {
	var heartbeat *string
	if j.LastHeartbeatAt != nil {
		s := j.LastHeartbeatAt.UTC().Format(time.RFC3339Nano)
		heartbeat = &s
	}
	var started *string
	if j.StartedAt != nil {
		s := j.StartedAt.UTC().Format(time.RFC3339Nano)
		started = &s
	}
	var finished *string
	if j.FinishedAt != nil {
		s := j.FinishedAt.UTC().Format(time.RFC3339Nano)
		finished = &s
	}
	return ExecutionJobDTO{
		ID:                    j.ID,
		ParentExecutionID:     j.ParentExecutionID,
		AttemptNumber:         j.AttemptNumber,
		ProjectID:             j.ProjectID,
		TestPlanID:            j.TestPlanID,
		ApprovalID:            j.ApprovalID,
		VerifiedPlanHash:      j.VerifiedPlanHash,
		TargetContacted:       j.TargetContacted,
		Module:                j.Module,
		WorkerType:            j.WorkerType,
		Status:                j.Status,
		WorkerID:              j.WorkerID,
		LastHeartbeatAt:       heartbeat,
		FailureClassification: j.FailureClassification,
		TimeoutSeconds:        j.TimeoutSeconds,
		ErrorMessage:          j.ErrorMessage,
		QueuedAt:              j.QueuedAt.UTC().Format(time.RFC3339Nano),
		StartedAt:             started,
		FinishedAt:            finished,
	}
}

func toExecutionResultDTO(res execution.ResultSummary) ExecutionResultDTO {
	summary := res.SummaryMetrics
	if len(bytes.TrimSpace(summary)) == 0 {
		summary = json.RawMessage(`{}`)
	}
	return ExecutionResultDTO{
		ID:                  res.ID,
		ExecutionJobID:      res.ExecutionJobID,
		Outcome:             res.Outcome,
		SummaryMetrics:      summary,
		AIAnalysisSessionID: res.AIAnalysisSessionID,
		AISummary:           res.AISummary,
		DurationMs:          res.DurationMs,
		CreatedAt:           res.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func toExecutionDetailDTO(d execution.Detail) ExecutionDetailDTO {
	dto := ExecutionDetailDTO{
		ExecutionJobDTO: toExecutionJobDTO(d.Job),
	}
	if d.Result != nil {
		resDTO := toExecutionResultDTO(*d.Result)
		dto.Result = &resDTO
	}
	return dto
}
