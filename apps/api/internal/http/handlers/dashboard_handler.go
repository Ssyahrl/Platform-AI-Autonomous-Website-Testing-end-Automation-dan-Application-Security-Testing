package handlers

import (
	"database/sql"
	"log/slog"
	"net/http"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
)

// DashboardSummaryDTO matches canonical OpenAPI DashboardSummary strictly scoped to caller-owned resources.
type DashboardSummaryDTO struct {
	TotalProjects       int              `json:"total_projects"`
	TotalTestExecutions int              `json:"total_test_executions"`
	PassedTests         int              `json:"passed_tests"`
	FailedTests         int              `json:"failed_tests"`
	TotalVulns          int              `json:"total_vulnerabilities"`
	CriticalFindings    int              `json:"critical_findings"`
	RecentActivities    []auditlog.Entry `json:"recent_activities"`
	LatestTestResults   []execution.Job  `json:"latest_test_results"`
}

// DashboardHandler serves GET /api/v1/dashboard/summary.
type DashboardHandler struct {
	db     *sql.DB
	audit  *auditlog.Service
	exec   *execution.Service
	logger *slog.Logger
}

// NewDashboardHandler constructs a DashboardHandler backed by PostgreSQL.
func NewDashboardHandler(db *sql.DB, audit *auditlog.Service, exec *execution.Service, logger *slog.Logger) *DashboardHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &DashboardHandler{
		db:     db,
		audit:  audit,
		exec:   exec,
		logger: logger,
	}
}

// HandleSummary handles GET /api/v1/dashboard/summary.
func (h *DashboardHandler) HandleSummary(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.db == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "DB_UNAVAILABLE", "Database unavailable", nil)
		return
	}

	out := DashboardSummaryDTO{
		RecentActivities:  []auditlog.Entry{},
		LatestTestResults: []execution.Job{},
	}

	// Count projects owned by caller.
	if err := h.db.QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM projects WHERE created_by = $1::uuid`, u.ID,
	).Scan(&out.TotalProjects); err != nil {
		h.logger.Error("dashboard_projects_count_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to aggregate dashboard summary", nil)
		return
	}

	// Count execution jobs and pass/fail test case executions for caller's projects.
	if err := h.db.QueryRowContext(r.Context(), `
		SELECT
			COUNT(*)::int,
			COALESCE(COUNT(*) FILTER (WHERE ej.status = 'Completed'), 0)::int,
			COALESCE(COUNT(*) FILTER (WHERE ej.status IN ('Failed', 'TimedOut')), 0)::int
		FROM execution_jobs ej
		JOIN projects p ON p.id = ej.project_id
		WHERE p.created_by = $1::uuid`, u.ID,
	).Scan(&out.TotalTestExecutions, &out.PassedTests, &out.FailedTests); err != nil {
		h.logger.Error("dashboard_executions_count_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to aggregate execution metrics", nil)
		return
	}

	// Count security_findings + source_audit_findings (distinct entities summed only for KPI display).
	var secTotal, secCrit, srcTotal, srcCrit int
	if err := h.db.QueryRowContext(r.Context(), `
		SELECT COUNT(*)::int, COALESCE(COUNT(*) FILTER (WHERE sf.severity = 'Critical'), 0)::int
		FROM security_findings sf
		JOIN projects p ON p.id = sf.project_id
		WHERE p.created_by = $1::uuid`, u.ID,
	).Scan(&secTotal, &secCrit); err != nil {
		h.logger.Error("dashboard_sec_findings_count_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to aggregate security findings", nil)
		return
	}
	if err := h.db.QueryRowContext(r.Context(), `
		SELECT COUNT(*)::int, COALESCE(COUNT(*) FILTER (WHERE saf.severity = 'Critical'), 0)::int
		FROM source_audit_findings saf
		JOIN projects p ON p.id = saf.project_id
		WHERE p.created_by = $1::uuid`, u.ID,
	).Scan(&srcTotal, &srcCrit); err != nil {
		h.logger.Error("dashboard_src_findings_count_failed", slog.String("request_id", chimw.GetReqID(r.Context())), slog.String("err", err.Error()))
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to aggregate source audit findings", nil)
		return
	}
	out.TotalVulns = secTotal + srcTotal
	out.CriticalFindings = secCrit + srcCrit

	// Recent audit activities for caller.
	if h.audit != nil {
		actorID := u.ID
		res, err := h.audit.List(r.Context(), auditlog.Filter{
			ActorID: &actorID,
			Page:    1,
			Limit:   10,
		})
		if err == nil && res.Items != nil {
			out.RecentActivities = res.Items
		}
	}

	// Latest execution jobs for caller.
	if h.exec != nil {
		res, err := h.exec.List(r.Context(), u.ID, execution.ListFilter{
			Page:  1,
			Limit: 10,
		})
		if err == nil && res.Items != nil {
			out.LatestTestResults = res.Items
		}
	}

	_ = time.Second
	httpx.WriteJSON(w, http.StatusOK, out)
}
