package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/ssrf"
	"github.com/sentriq/sentriq/apps/api/internal/target"
)

// TargetHandler serves /api/v1/projects/{projectId}/targets and /api/v1/targets* HTTP endpoints.
type TargetHandler struct {
	targetSvc *target.Service
	logger    *slog.Logger
}

// NewTargetHandler constructs a TargetHandler.
func NewTargetHandler(targetSvc *target.Service, logger *slog.Logger) *TargetHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &TargetHandler{
		targetSvc: targetSvc,
		logger:    logger,
	}
}

// PrivateLabEndpointDTO matches OpenAPI PrivateLabEndpoint.
type PrivateLabEndpointDTO struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// TargetAuthConfigInputDTO matches OpenAPI TargetAuthConfigInput.
type TargetAuthConfigInputDTO struct {
	Type     *string `json:"type"`
	Token    *string `json:"token"` // #nosec G117 -- request DTO immediately encrypted into Vault and never returned
	Username *string `json:"username"`
}

// CreateTargetRequestDTO matches OpenAPI CreateTargetRequest.
type CreateTargetRequestDTO struct {
	TargetType          *string                   `json:"target_type"`
	Name                *string                   `json:"name"`
	WebURL              *string                   `json:"web_url"`
	RepoURL             *string                   `json:"repo_url"`
	DefaultBranch       *string                   `json:"default_branch"`
	AuthorizationStatus *string                   `json:"authorization_status"`
	AuthorizationNote   *string                   `json:"authorization_note"`
	IsPrivateLab        *bool                     `json:"is_private_lab"`
	PrivateLabEndpoints []PrivateLabEndpointDTO   `json:"private_lab_endpoints"`
	AuthConfig          *TargetAuthConfigInputDTO `json:"auth_config"`
}

// UpdateTargetRequestDTO matches OpenAPI UpdateTargetRequest.
type UpdateTargetRequestDTO struct {
	Name                *string                   `json:"name"`
	WebURL              *string                   `json:"web_url"`
	RepoURL             *string                   `json:"repo_url"`
	DefaultBranch       *string                   `json:"default_branch"`
	AuthorizationStatus *string                   `json:"authorization_status"`
	AuthorizationNote   *string                   `json:"authorization_note"`
	IsPrivateLab        *bool                     `json:"is_private_lab"`
	PrivateLabEndpoints *[]PrivateLabEndpointDTO  `json:"private_lab_endpoints"`
	AuthConfig          *TargetAuthConfigInputDTO `json:"auth_config"`
}

// ProjectTargetDTO matches OpenAPI ProjectTarget (credentials strictly omitted, only has_auth_config returned).
type ProjectTargetDTO struct {
	ID                  string                  `json:"id"`
	ProjectID           string                  `json:"project_id"`
	TargetType          string                  `json:"target_type"`
	Name                string                  `json:"name"`
	WebURL              *string                 `json:"web_url"`
	RepoURL             *string                 `json:"repo_url"`
	DefaultBranch       *string                 `json:"default_branch"`
	AuthorizationStatus string                  `json:"authorization_status"`
	AuthorizationNote   string                  `json:"authorization_note"`
	IsPrivateLab        bool                    `json:"is_private_lab"`
	PrivateLabEndpoints []PrivateLabEndpointDTO `json:"private_lab_endpoints"`
	HasAuthConfig       bool                    `json:"has_auth_config"`
	ValidationStatus    string                  `json:"validation_status"`
	LastValidatedAt     *string                 `json:"last_validated_at"`
	CreatedAt           string                  `json:"created_at"`
}

// ProjectTargetsListDTO matches the OpenAPI list response for GET /projects/{projectId}/targets.
type ProjectTargetsListDTO struct {
	Items []ProjectTargetDTO `json:"items"`
}

// TargetUpdateResponseDTO matches OpenAPI TargetUpdateResponse.
type TargetUpdateResponseDTO struct {
	Target                 ProjectTargetDTO `json:"target"`
	InvalidatedApprovalIDs []string         `json:"invalidated_approval_ids"`
}

// TargetValidationResponseDTO matches OpenAPI TargetValidationResponse.
type TargetValidationResponseDTO struct {
	TargetID         string         `json:"target_id"`
	ValidationStatus string         `json:"validation_status"`
	Details          map[string]any `json:"details,omitempty"`
	CheckedAt        string         `json:"checked_at"`
}

// RequireValidTargetID validates that the {targetId} Chi URL param is a canonical UUID.
func (h *TargetHandler) RequireValidTargetID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "targetId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'targetId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupOwner implements middleware.ResourceOwnerLookup for /{targetId} routes.
func (h *TargetHandler) LookupOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.targetSvc == nil {
		return "", errors.New("target service unavailable")
	}
	rawID := chi.URLParam(r, "targetId")
	ownerID, err := h.targetSvc.LookupTargetOwnerID(ctx, rawID)
	if err != nil {
		if errors.Is(err, target.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleList handles GET /api/v1/projects/{projectId}/targets.
func (h *TargetHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.targetSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Target service unavailable", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	items, err := h.targetSvc.ListByProject(r.Context(), u.ID, projectID)
	if err != nil {
		h.writeServiceError(w, r, "target_list_failed_internal", err)
		return
	}

	out := make([]ProjectTargetDTO, 0, len(items))
	for _, t := range items {
		out = append(out, toProjectTargetDTO(t))
	}
	httpx.WriteJSON(w, http.StatusOK, ProjectTargetsListDTO{Items: out})
}

// HandleCreate handles POST /api/v1/projects/{projectId}/targets.
func (h *TargetHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.targetSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Target service unavailable", nil)
		return
	}

	var req CreateTargetRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	if req.TargetType == nil || req.Name == nil || req.AuthorizationStatus == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'target_type', 'name', and 'authorization_status' are required", nil)
		return
	}

	authCfg, ok := convertAuthConfigDTO(req.AuthConfig)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'auth_config' requires non-empty 'type' and 'token'", nil)
		return
	}

	note := ""
	if req.AuthorizationNote != nil {
		note = *req.AuthorizationNote
	}
	isPrivateLab := false
	if req.IsPrivateLab != nil {
		isPrivateLab = *req.IsPrivateLab
	}

	projectID := chi.URLParam(r, "projectId")
	created, err := h.targetSvc.Create(r.Context(), target.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, target.CreateInput{
		TargetType:          *req.TargetType,
		Name:                *req.Name,
		WebURL:              req.WebURL,
		RepoURL:             req.RepoURL,
		DefaultBranch:       req.DefaultBranch,
		AuthorizationStatus: *req.AuthorizationStatus,
		AuthorizationNote:   note,
		IsPrivateLab:        isPrivateLab,
		PrivateLabEndpoints: convertEndpointsDTO(req.PrivateLabEndpoints),
		AuthConfig:          authCfg,
	})
	if err != nil {
		h.writeServiceError(w, r, "target_create_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusCreated, toProjectTargetDTO(created))
}

// HandleUpdate handles PATCH /api/v1/targets/{targetId}.
func (h *TargetHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.targetSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Target service unavailable", nil)
		return
	}

	var req UpdateTargetRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	if req.Name == nil && req.WebURL == nil && req.RepoURL == nil && req.DefaultBranch == nil &&
		req.AuthorizationStatus == nil && req.AuthorizationNote == nil && req.IsPrivateLab == nil &&
		req.PrivateLabEndpoints == nil && req.AuthConfig == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "At least one updatable field is required", nil)
		return
	}

	authCfg, ok := convertAuthConfigDTO(req.AuthConfig)
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Field 'auth_config' requires non-empty 'type' and 'token'", nil)
		return
	}

	var endpointsPtr *[]ssrf.LabEndpoint
	if req.PrivateLabEndpoints != nil {
		eps := convertEndpointsDTO(*req.PrivateLabEndpoints)
		endpointsPtr = &eps
	}

	targetID := chi.URLParam(r, "targetId")
	res, err := h.targetSvc.Update(r.Context(), target.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, targetID, target.UpdateInput{
		Name:                req.Name,
		WebURL:              req.WebURL,
		RepoURL:             req.RepoURL,
		DefaultBranch:       req.DefaultBranch,
		AuthorizationStatus: req.AuthorizationStatus,
		AuthorizationNote:   req.AuthorizationNote,
		IsPrivateLab:        req.IsPrivateLab,
		PrivateLabEndpoints: endpointsPtr,
		AuthConfig:          authCfg,
	})
	if err != nil {
		h.writeServiceError(w, r, "target_update_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, TargetUpdateResponseDTO{
		Target:                 toProjectTargetDTO(res.Target),
		InvalidatedApprovalIDs: res.InvalidatedApprovalIDs,
	})
}

// HandleDelete handles DELETE /api/v1/targets/{targetId}.
func (h *TargetHandler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.targetSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Target service unavailable", nil)
		return
	}

	targetID := chi.URLParam(r, "targetId")
	if err := h.targetSvc.Delete(r.Context(), target.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, targetID); err != nil {
		h.writeServiceError(w, r, "target_delete_failed_internal", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// HandleValidate handles POST /api/v1/targets/{targetId}/validate.
func (h *TargetHandler) HandleValidate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.targetSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Target service unavailable", nil)
		return
	}

	targetID := chi.URLParam(r, "targetId")
	res, err := h.targetSvc.Validate(r.Context(), target.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, targetID)
	if err != nil {
		h.writeServiceError(w, r, "target_validate_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, TargetValidationResponseDTO{
		TargetID:         res.TargetID,
		ValidationStatus: res.ValidationStatus,
		Details:          res.Details,
		CheckedAt:        res.CheckedAt.UTC().Format(time.RFC3339),
	})
}

func (h *TargetHandler) writeServiceError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	var polErr *target.PolicyRejection
	if errors.As(err, &polErr) {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "SSRF_POLICY_VIOLATION", polErr.Message, map[string]any{
			"reason_code": polErr.ReasonCode,
		})
		return
	}

	switch {
	case errors.Is(err, target.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid target payload or parameters", nil)
	case errors.Is(err, target.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project or target not found", nil)
	case errors.Is(err, target.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this target", nil)
	case errors.Is(err, target.ErrDuplicateTarget):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "A target with this name or URL already exists in the project", nil)
	case errors.Is(err, target.ErrProjectArchived):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Targets cannot be modified on an archived project", nil)
	case errors.Is(err, target.ErrTargetRunning):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", "Target cannot be deleted while an execution is running", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal target operation error", nil)
	}
}

func convertEndpointsDTO(in []PrivateLabEndpointDTO) []ssrf.LabEndpoint {
	if len(in) == 0 {
		return []ssrf.LabEndpoint{}
	}
	out := make([]ssrf.LabEndpoint, 0, len(in))
	for _, ep := range in {
		out = append(out, ssrf.LabEndpoint{
			Host: ep.Host,
			IP:   ep.IP,
			Port: ep.Port,
		})
	}
	return out
}

func convertAuthConfigDTO(in *TargetAuthConfigInputDTO) (*target.AuthConfigInput, bool) {
	if in == nil {
		return nil, true
	}
	if in.Type == nil || in.Token == nil {
		return nil, false
	}
	return &target.AuthConfigInput{
		Type:     *in.Type,
		Token:    *in.Token,
		Username: in.Username,
	}, true
}

func toProjectTargetDTO(t target.Target) ProjectTargetDTO {
	var lastValidated *string
	if t.LastValidatedAt != nil {
		formatted := t.LastValidatedAt.UTC().Format(time.RFC3339)
		lastValidated = &formatted
	}
	endpoints := make([]PrivateLabEndpointDTO, 0, len(t.PrivateLabEndpoints))
	for _, ep := range t.PrivateLabEndpoints {
		endpoints = append(endpoints, PrivateLabEndpointDTO{
			Host: ep.Host,
			IP:   ep.IP,
			Port: ep.Port,
		})
	}
	return ProjectTargetDTO{
		ID:                  t.ID,
		ProjectID:           t.ProjectID,
		TargetType:          t.TargetType,
		Name:                t.Name,
		WebURL:              t.WebURL,
		RepoURL:             t.RepoURL,
		DefaultBranch:       t.DefaultBranch,
		AuthorizationStatus: t.AuthorizationStatus,
		AuthorizationNote:   t.AuthorizationNote,
		IsPrivateLab:        t.IsPrivateLab,
		PrivateLabEndpoints: endpoints,
		HasAuthConfig:       t.HasAuthConfig,
		ValidationStatus:    t.ValidationStatus,
		LastValidatedAt:     lastValidated,
		CreatedAt:           t.CreatedAt.UTC().Format(time.RFC3339),
	}
}
