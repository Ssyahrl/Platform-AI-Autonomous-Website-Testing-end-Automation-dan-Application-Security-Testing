// Package handlers implements HTTP transport handlers for SENTRIQ API v1 domains.
package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
)

// AuditHandler serves GET /api/v1/audit-logs.
type AuditHandler struct {
	auditSvc *auditlog.Service
	logger   *slog.Logger
}

// NewAuditHandler constructs an AuditHandler.
func NewAuditHandler(auditSvc *auditlog.Service, logger *slog.Logger) *AuditHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditHandler{
		auditSvc: auditSvc,
		logger:   logger,
	}
}

// HandleListAuditLogs handles GET /api/v1/audit-logs.
//
// Results are strictly scoped to the authenticated principal (actor_id = caller)
// so a QA engineer cannot read another user's audit trail across accounts.
func (h *AuditHandler) HandleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.auditSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit service unavailable", nil)
		return
	}

	filter, errMsg, ok := parseAuditLogFilter(r, u.ID)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", errMsg, nil)
		return
	}

	res, err := h.auditSvc.List(r.Context(), filter)
	if err != nil {
		if errors.Is(err, auditlog.ErrInvalidInput) {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid audit log query parameters", nil)
			return
		}
		h.logger.Error("audit_logs_list_failed_internal",
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to query audit logs", nil)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, res)
}

func parseAuditLogFilter(r *http.Request, callerID string) (auditlog.Filter, string, bool) {
	q := r.URL.Query()
	filter := auditlog.Filter{
		ActorID: &callerID,
		Page:    auditlog.DefaultPage,
		Limit:   auditlog.DefaultLimit,
	}

	if rawProjectID := strings.TrimSpace(q.Get("project_id")); rawProjectID != "" {
		filter.ProjectID = &rawProjectID
	}
	if rawEventType := strings.TrimSpace(q.Get("event_type")); rawEventType != "" {
		filter.EventType = &rawEventType
	}
	if rawFrom := strings.TrimSpace(q.Get("from")); rawFrom != "" {
		parsedFrom, err := time.Parse(time.RFC3339Nano, rawFrom)
		if err != nil {
			return auditlog.Filter{}, "Query parameter 'from' must be a valid RFC3339 timestamp", false
		}
		utcFrom := parsedFrom.UTC()
		filter.From = &utcFrom
	}
	if rawTo := strings.TrimSpace(q.Get("to")); rawTo != "" {
		parsedTo, err := time.Parse(time.RFC3339Nano, rawTo)
		if err != nil {
			return auditlog.Filter{}, "Query parameter 'to' must be a valid RFC3339 timestamp", false
		}
		utcTo := parsedTo.UTC()
		filter.To = &utcTo
	}
	if q.Has("page") {
		rawPage := strings.TrimSpace(q.Get("page"))
		page, err := strconv.Atoi(rawPage)
		if err != nil || page < 1 {
			return auditlog.Filter{}, "Query parameter 'page' must be an integer >= 1", false
		}
		filter.Page = page
	}
	if q.Has("limit") {
		rawLimit := strings.TrimSpace(q.Get("limit"))
		limit, err := strconv.Atoi(rawLimit)
		if err != nil || limit < 1 || limit > auditlog.MaxLimit {
			return auditlog.Filter{}, "Query parameter 'limit' must be an integer between 1 and 100", false
		}
		filter.Limit = limit
	}

	return filter, "", true
}
