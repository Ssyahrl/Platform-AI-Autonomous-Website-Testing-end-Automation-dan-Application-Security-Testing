package handlers

import (
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
)

const (
	lockedApprovalTTLHours        = 24
	lockedMaxExecutionsPerApprove = 1
)

// GovernanceSettingsDTO matches canonical OpenAPI GovernanceSettings.
type GovernanceSettingsDTO struct {
	ApprovalTTLHours          int `json:"approval_ttl_hours"`
	MaxExecutionsPerApproval  int `json:"max_executions_per_approval"`
	EvidenceRetentionDays     int `json:"evidence_retention_days"`
	RepoMaxSizeMB             int `json:"repo_max_size_mb"`
	RepoMaxExtractedMB        int `json:"repo_max_extracted_mb"`
	RepoMaxFileCount          int `json:"repo_max_file_count"`
	MaxConcurrentHeavyWorkers int `json:"max_concurrent_heavy_workers"`
	MaxConcurrentWorkers      int `json:"max_concurrent_workers"`
}

// GovernanceHandler serves GET and PUT /api/v1/settings/governance.
// Security guardrails (24h TTL, single-use approvals, resource caps) remain locked fail-closed.
type GovernanceHandler struct {
	mu       sync.RWMutex
	settings GovernanceSettingsDTO
	db       *sql.DB
	audit    *auditlog.Service
	logger   *slog.Logger
}

// NewGovernanceHandler constructs a GovernanceHandler initialized from authoritative server config.
func NewGovernanceHandler(initial GovernanceSettingsDTO, db *sql.DB, audit *auditlog.Service, logger *slog.Logger) *GovernanceHandler {
	if logger == nil {
		logger = slog.Default()
	}
	initial.ApprovalTTLHours = lockedApprovalTTLHours
	initial.MaxExecutionsPerApproval = lockedMaxExecutionsPerApprove
	if initial.EvidenceRetentionDays < 1 || initial.EvidenceRetentionDays > 365 {
		initial.EvidenceRetentionDays = 30
	}
	if initial.RepoMaxSizeMB < 1 || initial.RepoMaxSizeMB > 100 {
		initial.RepoMaxSizeMB = 100
	}
	if initial.RepoMaxExtractedMB < 1 || initial.RepoMaxExtractedMB > 250 {
		initial.RepoMaxExtractedMB = 250
	}
	if initial.RepoMaxFileCount < 1 || initial.RepoMaxFileCount > 15000 {
		initial.RepoMaxFileCount = 15000
	}
	if initial.MaxConcurrentHeavyWorkers < 1 || initial.MaxConcurrentHeavyWorkers > 2 {
		initial.MaxConcurrentHeavyWorkers = 1
	}
	if initial.MaxConcurrentWorkers < 1 || initial.MaxConcurrentWorkers > 4 {
		initial.MaxConcurrentWorkers = 2
	}
	return &GovernanceHandler{
		settings: initial,
		db:       db,
		audit:    audit,
		logger:   logger,
	}
}

// Snapshot returns a thread-safe copy of the active governance policy.
func (h *GovernanceHandler) Snapshot() GovernanceSettingsDTO {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.settings
}

// HandleGet handles GET /api/v1/settings/governance.
func (h *GovernanceHandler) HandleGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := middleware.AuthenticatedUserFromContext(r.Context()); !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, h.Snapshot())
}

// HandleUpdate handles PUT /api/v1/settings/governance.
func (h *GovernanceHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	var req GovernanceSettingsDTO
	dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid governance settings payload", nil)
		return
	}
	if req.ApprovalTTLHours != lockedApprovalTTLHours {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "GUARDRAIL_LOCKED", "approval_ttl_hours is locked at 24 hours per ADR-010", nil)
		return
	}
	if req.MaxExecutionsPerApproval != lockedMaxExecutionsPerApprove {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "GUARDRAIL_LOCKED", "max_executions_per_approval is locked at 1 per ADR-010", nil)
		return
	}
	if req.EvidenceRetentionDays < 1 || req.EvidenceRetentionDays > 365 ||
		req.RepoMaxSizeMB < 1 || req.RepoMaxSizeMB > 100 ||
		req.RepoMaxExtractedMB < 1 || req.RepoMaxExtractedMB > 250 ||
		req.RepoMaxFileCount < 1 || req.RepoMaxFileCount > 15000 ||
		req.MaxConcurrentHeavyWorkers < 1 || req.MaxConcurrentHeavyWorkers > 2 ||
		req.MaxConcurrentWorkers < 1 || req.MaxConcurrentWorkers > 4 ||
		req.MaxConcurrentHeavyWorkers > req.MaxConcurrentWorkers {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Governance setting exceeds permitted operational bounds", nil)
		return
	}

	h.mu.Lock()
	h.settings = req
	h.mu.Unlock()

	if h.audit != nil && h.db != nil {
		actorID := u.ID
		tx, err := h.db.BeginTx(r.Context(), nil)
		if err == nil {
			_, _ = h.audit.RecordTx(r.Context(), tx, auditlog.EntryInput{
				ActorID:    &actorID,
				EventType:  "governance_settings.updated",
				EntityType: "governance_settings",
				EntityID:   "global",
				Metadata: map[string]any{
					"evidence_retention_days":      req.EvidenceRetentionDays,
					"repo_max_size_mb":             req.RepoMaxSizeMB,
					"repo_max_extracted_mb":        req.RepoMaxExtractedMB,
					"repo_max_file_count":          req.RepoMaxFileCount,
					"max_concurrent_heavy_workers": req.MaxConcurrentHeavyWorkers,
					"max_concurrent_workers":       req.MaxConcurrentWorkers,
				},
			})
			_ = tx.Commit()
		}
	}

	httpx.WriteJSON(w, http.StatusOK, req)
}
