package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
)

// SecurityMultiToolHandler exposes execution.MultiToolSecurityOrchestrator via HTTP.
type SecurityMultiToolHandler struct {
	db            *sql.DB
	execSvc       *execution.Service
	audit         *auditlog.Service
	workerImages  map[string]string
	lockedDigests map[string]string
	logger        *slog.Logger
}

// NewSecurityMultiToolHandler constructs a SecurityMultiToolHandler.
func NewSecurityMultiToolHandler(
	db *sql.DB,
	execSvc *execution.Service,
	audit *auditlog.Service,
	workerImages map[string]string,
	lockedDigests map[string]string,
	logger *slog.Logger,
) *SecurityMultiToolHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &SecurityMultiToolHandler{
		db:            db,
		execSvc:       execSvc,
		audit:         audit,
		workerImages:  workerImages,
		lockedDigests: lockedDigests,
		logger:        logger,
	}
}

// HandleRun handles POST /api/v1/projects/{projectId}/security/multi-tool-run.
// Each tool requires its own single-use approved approval_id; multi-tool execution never
// shares or reuses a single approval across tools.
func (h *SecurityMultiToolHandler) HandleRun(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.db == nil || h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "EXECUTION_UNAVAILABLE", "Execution service unavailable", nil)
		return
	}
	_ = chi.URLParam(r, "projectId")

	var req struct {
		Targets []struct {
			Tool           string `json:"tool"`
			ApprovalID     string `json:"approval_id"`
			IdempotencyKey string `json:"idempotency_key"`
		} `json:"targets"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || len(req.Targets) == 0 {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "targets must be a non-empty array of {tool, approval_id}", nil)
		return
	}

	targets := make([]execution.MultiToolTarget, 0, len(req.Targets))
	for _, t := range req.Targets {
		targets = append(targets, execution.MultiToolTarget{
			Tool:           t.Tool,
			ApprovalID:     t.ApprovalID,
			IdempotencyKey: t.IdempotencyKey,
		})
	}

	auditSink := func(aCtx context.Context, entry auditlog.EntryInput) error {
		tx, bErr := h.db.BeginTx(aCtx, nil)
		if bErr != nil {
			return bErr
		}
		defer func() { _ = tx.Rollback() }()
		if _, rErr := h.audit.RecordTx(aCtx, tx, entry); rErr != nil {
			return rErr
		}
		return tx.Commit()
	}

	orch := &execution.MultiToolSecurityOrchestrator{
		Launcher:      &execution.ServiceMultiToolLauncher{Svc: h.execSvc},
		VerifyTool:    execution.NewPolicyBoundToolVerifier(h.db, auditSink, u.ID),
		WorkerImages:  h.workerImages,
		LockedDigests: h.lockedDigests,
		Audit:         auditSink,
	}

	res, err := orch.Run(r.Context(), u.ID, targets)
	if err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "MULTI_TOOL_RUN_REJECTED", err.Error(), nil)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, res)
}
