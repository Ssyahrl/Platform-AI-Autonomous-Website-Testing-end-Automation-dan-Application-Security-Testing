package handlers

import (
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

	"github.com/sentriq/sentriq/apps/api/internal/githubconn"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const maxGitHubRequestBodyBytes = 32 * 1024

// GitHubHandler serves E10-T01 read-only GitHub integration endpoints.
type GitHubHandler struct {
	svc    *githubconn.Service
	logger *slog.Logger
}

// NewGitHubHandler constructs a GitHubHandler.
func NewGitHubHandler(svc *githubconn.Service, logger *slog.Logger) *GitHubHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &GitHubHandler{svc: svc, logger: logger}
}

// RequireValidConnectionID validates {connectionId} is a canonical UUID.
func (h *GitHubHandler) RequireValidConnectionID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "connectionId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid connectionId UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupConnectionOwner resolves ownership for RequireResourceOwner middleware.
func (h *GitHubHandler) LookupConnectionOwner(ctx context.Context, r *http.Request) (string, error) {
	connID := chi.URLParam(r, "connectionId")
	owner, found, err := h.svc.LookupConnectionOwner(ctx, connID)
	if err != nil {
		return "", err
	}
	if !found {
		return "", middleware.ErrResourceNotFound
	}
	return owner, nil
}

// GitHubConnectionDTO is the strictly secret-free API representation of a GitHub connection.
type GitHubConnectionDTO struct {
	ID                 string   `json:"id"`
	AuthType           string   `json:"auth_type"`
	Label              string   `json:"label"`
	GitHubAccountLogin string   `json:"github_account_login"`
	GitHubAccountID    *int64   `json:"github_account_id"`
	GitHubAccountType  string   `json:"github_account_type"`
	InstallationID     *int64   `json:"installation_id"`
	AppID              *int64   `json:"app_id"`
	HasCredential      bool     `json:"has_credential"`
	TokenFingerprint   string   `json:"token_fingerprint"`
	GrantedScopes      []string `json:"granted_scopes"`
	PermissionWarning  string   `json:"permission_warning"`
	ReadOnlyEnforced   bool     `json:"read_only_enforced"`
	Status             string   `json:"status"`
	LastErrorCode      *string  `json:"last_error_code"`
	LastValidatedAt    *string  `json:"last_validated_at"`
	RateLimitRemaining *int     `json:"rate_limit_remaining"`
	RateLimitResetAt   *string  `json:"rate_limit_reset_at"`
	RevokedAt          *string  `json:"revoked_at"`
	CreatedAt          string   `json:"created_at"`
	UpdatedAt          string   `json:"updated_at"`
}

func toGitHubConnectionDTO(c githubconn.Connection) GitHubConnectionDTO {
	dto := GitHubConnectionDTO{
		ID:                 c.ID,
		AuthType:           c.AuthType,
		Label:              c.Label,
		GitHubAccountLogin: c.GitHubAccountLogin,
		GitHubAccountID:    c.GitHubAccountID,
		GitHubAccountType:  c.GitHubAccountType,
		InstallationID:     c.InstallationID,
		AppID:              c.AppID,
		HasCredential:      c.HasCredential,
		TokenFingerprint:   c.TokenFingerprint,
		GrantedScopes:      c.GrantedScopes,
		PermissionWarning:  c.PermissionWarning,
		ReadOnlyEnforced:   c.ReadOnlyEnforced,
		Status:             c.Status,
		LastErrorCode:      c.LastErrorCode,
		RateLimitRemaining: c.RateLimitRemaining,
		CreatedAt:          c.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:          c.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if dto.GrantedScopes == nil {
		dto.GrantedScopes = []string{}
	}
	if c.LastValidatedAt != nil {
		v := c.LastValidatedAt.UTC().Format(time.RFC3339)
		dto.LastValidatedAt = &v
	}
	if c.RateLimitResetAt != nil {
		v := c.RateLimitResetAt.UTC().Format(time.RFC3339)
		dto.RateLimitResetAt = &v
	}
	if c.RevokedAt != nil {
		v := c.RevokedAt.UTC().Format(time.RFC3339)
		dto.RevokedAt = &v
	}
	return dto
}

// HandleListConnections handles GET /api/v1/integrations/github/connections.
func (h *GitHubHandler) HandleListConnections(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	items, err := h.svc.ListConnections(r.Context(), u.ID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]GitHubConnectionDTO, 0, len(items))
	for _, it := range items {
		out = append(out, toGitHubConnectionDTO(it))
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

// HandleCreateConnection handles POST /api/v1/integrations/github/connections.
func (h *GitHubHandler) HandleCreateConnection(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	var req struct {
		Label          string `json:"label"`
		AuthType       string `json:"auth_type"`
		Token          string `json:"token"`           // #nosec G117 -- encrypted in Vault immediately
		PrivateKeyPEM  string `json:"private_key_pem"` // #nosec G117 -- encrypted in Vault immediately
		AppID          *int64 `json:"app_id"`
		InstallationID *int64 `json:"installation_id"`
	}
	if err := decodeStrictJSON(r, &req, maxGitHubRequestBodyBytes); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid GitHub connection payload", nil)
		return
	}
	created, err := h.svc.CreateConnection(r.Context(), githubconn.ActorContext{
		UserID:  u.ID,
		ActorIP: clientIPPtr(r),
	}, githubconn.CreateConnectionInput{
		Label:          req.Label,
		AuthType:       req.AuthType,
		Token:          req.Token,
		PrivateKeyPEM:  req.PrivateKeyPEM,
		AppID:          req.AppID,
		InstallationID: req.InstallationID,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, toGitHubConnectionDTO(created))
}

// HandleGetConnection handles GET /api/v1/integrations/github/connections/{connectionId}.
func (h *GitHubHandler) HandleGetConnection(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	c, err := h.svc.GetConnection(r.Context(), u.ID, chi.URLParam(r, "connectionId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toGitHubConnectionDTO(c))
}

// HandleValidateConnection handles POST /api/v1/integrations/github/connections/{connectionId}/validate.
func (h *GitHubHandler) HandleValidateConnection(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	updated, err := h.svc.ValidateConnection(r.Context(), githubconn.ActorContext{
		UserID:  u.ID,
		ActorIP: clientIPPtr(r),
	}, chi.URLParam(r, "connectionId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toGitHubConnectionDTO(updated))
}

// HandleDisconnectConnection handles POST /api/v1/integrations/github/connections/{connectionId}/disconnect.
func (h *GitHubHandler) HandleDisconnectConnection(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	}
	updated, err := h.svc.DisconnectConnection(r.Context(), githubconn.ActorContext{
		UserID:  u.ID,
		ActorIP: clientIPPtr(r),
	}, chi.URLParam(r, "connectionId"), req.Mode)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toGitHubConnectionDTO(updated))
}

// HandleListRepositories handles GET /api/v1/integrations/github/connections/{connectionId}/repositories.
func (h *GitHubHandler) HandleListRepositories(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	vis := r.URL.Query().Get("visibility")
	search := r.URL.Query().Get("search")
	res, err := h.svc.ListRepositories(r.Context(), u.ID, chi.URLParam(r, "connectionId"), page, perPage, vis, search)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// HandleGetRepositoryMetadata handles GET /api/v1/integrations/github/connections/{connectionId}/repositories/{owner}/{repo}.
func (h *GitHubHandler) HandleGetRepositoryMetadata(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	meta, rl, err := h.svc.GetRepositoryMetadata(r.Context(), u.ID, chi.URLParam(r, "connectionId"), chi.URLParam(r, "owner"), chi.URLParam(r, "repo"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"repository": meta,
		"rate_limit": rl,
	})
}

// HandleGetRepositoryTree handles GET /api/v1/integrations/github/connections/{connectionId}/repositories/{owner}/{repo}/tree.
func (h *GitHubHandler) HandleGetRepositoryTree(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	ref := r.URL.Query().Get("ref")
	recursive := strings.EqualFold(r.URL.Query().Get("recursive"), "true") || r.URL.Query().Get("recursive") == "1"
	maxEntries, _ := strconv.Atoi(r.URL.Query().Get("max_entries"))
	res, err := h.svc.GetRepositoryTree(r.Context(), u.ID, chi.URLParam(r, "connectionId"), chi.URLParam(r, "owner"), chi.URLParam(r, "repo"), ref, recursive, maxEntries)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// HandleGetRepositoryContent handles GET /api/v1/integrations/github/connections/{connectionId}/repositories/{owner}/{repo}/contents.
func (h *GitHubHandler) HandleGetRepositoryContent(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	res, err := h.svc.GetRepositoryFileContent(
		r.Context(),
		u.ID,
		chi.URLParam(r, "connectionId"),
		chi.URLParam(r, "owner"),
		chi.URLParam(r, "repo"),
		r.URL.Query().Get("path"),
		r.URL.Query().Get("ref"),
	)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// HandleListProjectRepositories handles GET /api/v1/projects/{projectId}/github/repositories.
func (h *GitHubHandler) HandleListProjectRepositories(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	items, err := h.svc.ListProjectRepositories(r.Context(), u.ID, chi.URLParam(r, "projectId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// HandleAssociateRepository handles POST /api/v1/projects/{projectId}/github/repositories/associate.
func (h *GitHubHandler) HandleAssociateRepository(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	var req struct {
		ConnectionID         string `json:"connection_id"`
		Owner                string `json:"owner"`
		Repo                 string `json:"repo"`
		Name                 string `json:"name"`
		DefaultBranch        string `json:"default_branch"`
		AuthorizationStatus  string `json:"authorization_status"`
		AuthorizationNote    string `json:"authorization_note"`
		ConfirmPrivateAccess bool   `json:"confirm_private_access"`
	}
	if err := decodeStrictJSON(r, &req, maxGitHubRequestBodyBytes); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid repository association payload", nil)
		return
	}
	res, err := h.svc.AssociateRepository(r.Context(), githubconn.ActorContext{
		UserID:  u.ID,
		ActorIP: clientIPPtr(r),
	}, chi.URLParam(r, "projectId"), githubconn.AssociateRepoInput{
		ConnectionID:         req.ConnectionID,
		Owner:                req.Owner,
		Repo:                 req.Repo,
		Name:                 req.Name,
		DefaultBranch:        req.DefaultBranch,
		AuthorizationStatus:  req.AuthorizationStatus,
		AuthorizationNote:    req.AuthorizationNote,
		ConfirmPrivateAccess: req.ConfirmPrivateAccess,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, res)
}

// HandleGetTargetMetadata handles GET /api/v1/projects/{projectId}/targets/{targetId}/github/metadata.
func (h *GitHubHandler) HandleGetTargetMetadata(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	meta, rl, err := h.svc.GetTargetMetadata(r.Context(), u.ID, chi.URLParam(r, "projectId"), chi.URLParam(r, "targetId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"repository": meta,
		"rate_limit": rl,
	})
}

// HandleGetTargetTree handles GET /api/v1/projects/{projectId}/targets/{targetId}/github/tree.
func (h *GitHubHandler) HandleGetTargetTree(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	ref := r.URL.Query().Get("ref")
	recursive := strings.EqualFold(r.URL.Query().Get("recursive"), "true") || r.URL.Query().Get("recursive") == "1"
	maxEntries, _ := strconv.Atoi(r.URL.Query().Get("max_entries"))
	res, err := h.svc.GetTargetTree(r.Context(), u.ID, chi.URLParam(r, "projectId"), chi.URLParam(r, "targetId"), ref, recursive, maxEntries)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

// HandleGetTargetContent handles GET /api/v1/projects/{projectId}/targets/{targetId}/github/contents.
func (h *GitHubHandler) HandleGetTargetContent(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	res, err := h.svc.GetTargetFileContent(
		r.Context(),
		u.ID,
		chi.URLParam(r, "projectId"),
		chi.URLParam(r, "targetId"),
		r.URL.Query().Get("path"),
		r.URL.Query().Get("ref"),
	)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *GitHubHandler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var ae *githubconn.APIError
	if errors.As(err, &ae) {
		switch ae.Code {
		case githubconn.ErrCodeInvalidCredential, githubconn.ErrCodeRevokedCredential:
			httpx.WriteError(w, r, http.StatusUnprocessableEntity, ae.Code, ae.Message, nil)
		case githubconn.ErrCodePermissionDenied, githubconn.ErrCodePrivateAuthRequired, githubconn.ErrCodeReadOnlyViolation:
			httpx.WriteError(w, r, http.StatusForbidden, ae.Code, ae.Message, nil)
		case githubconn.ErrCodeRateLimited:
			if ae.RetryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(ae.RetryAfter.Seconds())+1))
			}
			httpx.WriteError(w, r, http.StatusTooManyRequests, ae.Code, ae.Message, nil)
		case githubconn.ErrCodeNotFound:
			httpx.WriteError(w, r, http.StatusNotFound, ae.Code, ae.Message, nil)
		case githubconn.ErrCodeTimeout:
			httpx.WriteError(w, r, http.StatusGatewayTimeout, ae.Code, ae.Message, nil)
		case githubconn.ErrCodeSSRFBlocked, githubconn.ErrCodeInvalidPath:
			httpx.WriteError(w, r, http.StatusUnprocessableEntity, ae.Code, ae.Message, nil)
		case githubconn.ErrCodeContentTooLarge, githubconn.ErrCodeBinaryContent:
			httpx.WriteError(w, r, http.StatusUnprocessableEntity, ae.Code, ae.Message, nil)
		default:
			httpx.WriteError(w, r, http.StatusBadGateway, ae.Code, ae.Message, nil)
		}
		return
	}
	switch {
	case errors.Is(err, githubconn.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
	case errors.Is(err, githubconn.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "GitHub resource or project not found", nil)
	case errors.Is(err, githubconn.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Caller does not own the requested resource", nil)
	case errors.Is(err, githubconn.ErrPrivateAccessUnconfirmed):
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, githubconn.ErrCodePrivateAuthRequired, "Explicit authorization confirmation (confirm_private_access=true) is required for private repositories", nil)
	case errors.Is(err, githubconn.ErrConnectionInactive):
		httpx.WriteError(w, r, http.StatusConflict, githubconn.ErrCodeConnectionInactive, "GitHub connection is inactive, disconnected, or revoked", nil)
	case errors.Is(err, githubconn.ErrConflict):
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", err.Error(), nil)
	case errors.Is(err, githubconn.ErrReadOnlyViolation):
		httpx.WriteError(w, r, http.StatusForbidden, githubconn.ErrCodeReadOnlyViolation, "Mutating GitHub operations are forbidden", nil)
	default:
		h.logger.Error("github_handler_internal_error",
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.String("path", r.URL.Path),
			slog.String("error", err.Error()),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected internal error occurred", nil)
	}
}

func decodeStrictJSON(r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return errors.New("empty body")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func clientIPPtr(r *http.Request) *string {
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return nil
	}
	return &raw
}
