package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/scope"
)

// ScopeHandler serves GET and PUT /api/v1/targets/{targetId}/scope.
type ScopeHandler struct {
	scopeSvc *scope.Service
	logger   *slog.Logger
}

// NewScopeHandler constructs a ScopeHandler.
func NewScopeHandler(scopeSvc *scope.Service, logger *slog.Logger) *ScopeHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ScopeHandler{
		scopeSvc: scopeSvc,
		logger:   logger,
	}
}

// TargetScopeDTO matches OpenAPI TargetScope v1.2 (including allow_auto_register and consent_policy).
type TargetScopeDTO struct {
	ID                  string   `json:"id"`
	TargetID            string   `json:"target_id"`
	AllowedHosts        []string `json:"allowed_hosts"`
	IncludePaths        []string `json:"include_paths"`
	ExcludePaths        []string `json:"exclude_paths"`
	AllowedMethods      []string `json:"allowed_methods"`
	AllowActiveScan     bool     `json:"allow_active_scan"`
	MaxRequestsPerSec   int      `json:"max_requests_per_sec"`
	MaxCrawlDepth       int      `json:"max_crawl_depth"`
	RepoMaxSizeMB       int      `json:"repo_max_size_mb"`
	RepoMaxExtractedMB  int      `json:"repo_max_extracted_mb"`
	RepoMaxFileCount    int      `json:"repo_max_file_count"`
	RepoMaxSingleFileKB int      `json:"repo_max_single_file_kb"`
	RepoExcludeGlobs    []string `json:"repo_exclude_globs"`
	PrivacyLevel        string   `json:"privacy_level"`
	AllowAutoRegister   bool     `json:"allow_auto_register"`
	ConsentPolicy       string   `json:"consent_policy"`
	UpdatedAt           string   `json:"updated_at"`
}

// UpdateScopeRequestDTO matches OpenAPI UpdateScopeRequest strictly.
type UpdateScopeRequestDTO struct {
	AllowedHosts        *[]string `json:"allowed_hosts"`
	IncludePaths        *[]string `json:"include_paths"`
	ExcludePaths        *[]string `json:"exclude_paths"`
	AllowedMethods      *[]string `json:"allowed_methods"`
	AllowActiveScan     *bool     `json:"allow_active_scan"`
	MaxRequestsPerSec   *int      `json:"max_requests_per_sec"`
	MaxCrawlDepth       *int      `json:"max_crawl_depth"`
	RepoMaxSizeMB       *int      `json:"repo_max_size_mb"`
	RepoMaxExtractedMB  *int      `json:"repo_max_extracted_mb"`
	RepoMaxFileCount    *int      `json:"repo_max_file_count"`
	RepoMaxSingleFileKB *int      `json:"repo_max_single_file_kb"`
	RepoExcludeGlobs    *[]string `json:"repo_exclude_globs"`
	PrivacyLevel        *string   `json:"privacy_level"`
	AllowAutoRegister   *bool     `json:"allow_auto_register"`
	ConsentPolicy       *string   `json:"consent_policy"`
}

// UpdateScopeResponseDTO matches OpenAPI UpdateScopeResponse.
type UpdateScopeResponseDTO struct {
	Scope                  TargetScopeDTO `json:"scope"`
	InvalidatedApprovalIDs []string       `json:"invalidated_approval_ids"`
}

// HandleGet handles GET /api/v1/targets/{targetId}/scope.
func (h *ScopeHandler) HandleGet(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.scopeSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Scope service unavailable", nil)
		return
	}

	targetID := chi.URLParam(r, "targetId")
	s, err := h.scopeSvc.Get(r.Context(), u.ID, targetID)
	if err != nil {
		h.writeServiceError(w, r, "scope_get_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, toTargetScopeDTO(s))
}

// HandleUpdate handles PUT /api/v1/targets/{targetId}/scope.
func (h *ScopeHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.scopeSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Scope service unavailable", nil)
		return
	}

	var req UpdateScopeRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	if req.AllowedHosts == nil ||
		req.IncludePaths == nil ||
		req.ExcludePaths == nil ||
		req.AllowedMethods == nil ||
		req.AllowActiveScan == nil ||
		req.MaxRequestsPerSec == nil ||
		req.MaxCrawlDepth == nil ||
		req.PrivacyLevel == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED",
			"Fields 'allowed_hosts', 'include_paths', 'exclude_paths', 'allowed_methods', 'allow_active_scan', 'max_requests_per_sec', 'max_crawl_depth', and 'privacy_level' are required",
			nil)
		return
	}

	targetID := chi.URLParam(r, "targetId")
	res, err := h.scopeSvc.Update(r.Context(), scope.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, targetID, scope.UpdateInput{
		AllowedHosts:        *req.AllowedHosts,
		IncludePaths:        *req.IncludePaths,
		ExcludePaths:        *req.ExcludePaths,
		AllowedMethods:      *req.AllowedMethods,
		AllowActiveScan:     *req.AllowActiveScan,
		MaxRequestsPerSec:   *req.MaxRequestsPerSec,
		MaxCrawlDepth:       *req.MaxCrawlDepth,
		RepoMaxSizeMB:       req.RepoMaxSizeMB,
		RepoMaxExtractedMB:  req.RepoMaxExtractedMB,
		RepoMaxFileCount:    req.RepoMaxFileCount,
		RepoMaxSingleFileKB: req.RepoMaxSingleFileKB,
		RepoExcludeGlobs:    req.RepoExcludeGlobs,
		PrivacyLevel:        *req.PrivacyLevel,
		AllowAutoRegister:   req.AllowAutoRegister,
		ConsentPolicy:       req.ConsentPolicy,
	})
	if err != nil {
		h.writeServiceError(w, r, "scope_update_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, UpdateScopeResponseDTO{
		Scope:                  toTargetScopeDTO(res.Scope),
		InvalidatedApprovalIDs: res.InvalidatedApprovalIDs,
	})
}

func (h *ScopeHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	var polErr *scope.PolicyRejection
	if errors.As(err, &polErr) {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "SCOPE_POLICY_VIOLATION", polErr.Message, map[string]any{
			"reason_code": polErr.ReasonCode,
		})
		return
	}

	switch {
	case errors.Is(err, scope.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid target scope configuration", nil)
	case errors.Is(err, scope.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Target or scope not found", nil)
	case errors.Is(err, scope.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this target scope", nil)
	case errors.Is(err, scope.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Target scope cannot be modified on an archived project", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal scope operation error", nil)
	}
}

func toTargetScopeDTO(s scope.Scope) TargetScopeDTO {
	return TargetScopeDTO{
		ID:                  s.ID,
		TargetID:            s.TargetID,
		AllowedHosts:        s.AllowedHosts,
		IncludePaths:        s.IncludePaths,
		ExcludePaths:        s.ExcludePaths,
		AllowedMethods:      s.AllowedMethods,
		AllowActiveScan:     s.AllowActiveScan,
		MaxRequestsPerSec:   s.MaxRequestsPerSec,
		MaxCrawlDepth:       s.MaxCrawlDepth,
		RepoMaxSizeMB:       s.RepoMaxSizeMB,
		RepoMaxExtractedMB:  s.RepoMaxExtractedMB,
		RepoMaxFileCount:    s.RepoMaxFileCount,
		RepoMaxSingleFileKB: s.RepoMaxSingleFileKB,
		RepoExcludeGlobs:    s.RepoExcludeGlobs,
		PrivacyLevel:        s.PrivacyLevel,
		AllowAutoRegister:   s.AllowAutoRegister,
		ConsentPolicy:       s.ConsentPolicy,
		UpdatedAt:           s.UpdatedAt.UTC().Format(time.RFC3339),
	}
}
