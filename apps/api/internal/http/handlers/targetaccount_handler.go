package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	"github.com/sentriq/sentriq/apps/api/internal/targetaccount"
)

// TargetAccountHandler serves E3-T04 Target Accounts and Test Email Provider endpoints.
type TargetAccountHandler struct {
	svc    *targetaccount.Service
	logger *slog.Logger
}

// NewTargetAccountHandler constructs a TargetAccountHandler.
func NewTargetAccountHandler(svc *targetaccount.Service, logger *slog.Logger) *TargetAccountHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &TargetAccountHandler{
		svc:    svc,
		logger: logger,
	}
}

// UpsertTestEmailProviderRequestDTO matches OpenAPI UpsertTestEmailProviderRequest.
type UpsertTestEmailProviderRequestDTO struct {
	Name                *string                 `json:"name"`
	ProviderKind        *string                 `json:"provider_kind"`
	EndpointURL         *string                 `json:"endpoint_url"`
	Credential          *string                 `json:"credential"` // #nosec G117 -- encrypted into Vault immediately
	ClearCredentials    *bool                   `json:"clear_credentials"`
	IsPrivateLab        *bool                   `json:"is_private_lab"`
	PrivateLabEndpoints []PrivateLabEndpointDTO `json:"private_lab_endpoints"`
	IsEnabled           *bool                   `json:"is_enabled"`
}

// TestEmailProviderDTO matches OpenAPI TestEmailProvider (secrets strictly omitted/masked).
type TestEmailProviderDTO struct {
	ID                  string                  `json:"id"`
	ProjectID           string                  `json:"project_id"`
	Name                string                  `json:"name"`
	ProviderKind        string                  `json:"provider_kind"`
	EndpointURL         string                  `json:"endpoint_url"`
	HasCredentials      bool                    `json:"has_credentials"`
	CredentialsMasked   *string                 `json:"credentials_masked"`
	IsPrivateLab        bool                    `json:"is_private_lab"`
	PrivateLabEndpoints []PrivateLabEndpointDTO `json:"private_lab_endpoints"`
	IsEnabled           bool                    `json:"is_enabled"`
	ConnectionStatus    string                  `json:"connection_status"`
	LastLatencyMs       *int                    `json:"last_latency_ms"`
	LastError           *string                 `json:"last_error"`
	LastTestedAt        *string                 `json:"last_tested_at"`
	CreatedAt           string                  `json:"created_at"`
	UpdatedAt           string                  `json:"updated_at"`
}

// TestEmailProviderTestResponseDTO matches OpenAPI TestEmailProviderTestResponse.
type TestEmailProviderTestResponseDTO struct {
	ProviderID       string `json:"provider_id"`
	ProviderKind     string `json:"provider_kind"`
	ConnectionStatus string `json:"connection_status"`
	Reachable        bool   `json:"reachable"`
	LatencyMs        int    `json:"latency_ms"`
	Detail           string `json:"detail"`
	CheckedAt        string `json:"checked_at"`
}

// CreateTargetAccountRequestDTO matches OpenAPI CreateTargetAccountRequest.
type CreateTargetAccountRequestDTO struct {
	AccountLabel    *string        `json:"account_label"`
	Username        *string        `json:"username"`
	Email           *string        `json:"email"`
	Password        *string        `json:"password"` // #nosec G117 -- encrypted into Vault immediately
	ProfileData     map[string]any `json:"profile_data"`
	EmailProviderID *string        `json:"email_provider_id"`
}

// UpdateTargetAccountRequestDTO matches OpenAPI UpdateTargetAccountRequest.
type UpdateTargetAccountRequestDTO struct {
	AccountLabel     *string         `json:"account_label"`
	Username         *string         `json:"username"`
	Email            *string         `json:"email"`
	Password         *string         `json:"password"` // #nosec G117 -- nil/empty retains existing encrypted password
	ProfileData      *map[string]any `json:"profile_data"`
	ClearProfileData *bool           `json:"clear_profile_data"`
	EmailProviderID  *string         `json:"email_provider_id"`
	ClearProviderID  *bool           `json:"clear_email_provider_id"`
}

// TargetAccountDTO matches OpenAPI TargetAccount (password masked, profile data omitted).
type TargetAccountDTO struct {
	ID                   string  `json:"id"`
	ProjectID            string  `json:"project_id"`
	TargetID             string  `json:"target_id"`
	EmailProviderID      *string `json:"email_provider_id"`
	CreatedByExecutionID *string `json:"created_by_execution_id"`
	AccountLabel         string  `json:"account_label"`
	Username             *string `json:"username"`
	Email                string  `json:"email"`
	PasswordMasked       string  `json:"password_masked"`
	HasProfileData       bool    `json:"has_profile_data"`
	AccountOrigin        string  `json:"account_origin"`
	RegistrationStatus   string  `json:"registration_status"`
	BlockedReason        *string `json:"blocked_reason"`
	RevokedAt            *string `json:"revoked_at"`
	CreatedAt            string  `json:"created_at"`
	UpdatedAt            string  `json:"updated_at"`
}

// TargetAccountsListDTO matches OpenAPI list response for GET /projects/{projectId}/target-accounts.
type TargetAccountsListDTO struct {
	Items []TargetAccountDTO `json:"items"`
}

// TargetAccountTestResponseDTO matches OpenAPI TargetAccountTestResponse.
type TargetAccountTestResponseDTO struct {
	AccountID       string `json:"account_id"`
	TargetID        string `json:"target_id"`
	VaultIntegrity  bool   `json:"vault_integrity"`
	TargetReachable bool   `json:"target_reachable"`
	LatencyMs       int    `json:"latency_ms"`
	Detail          string `json:"detail"`
	CheckedAt       string `json:"checked_at"`
}

// RequireValidAccountID validates that {accountId} is a canonical UUID.
func (h *TargetAccountHandler) RequireValidAccountID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "accountId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'accountId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupAccountOwner implements middleware.ResourceOwnerLookup for /{accountId} routes.
func (h *TargetAccountHandler) LookupAccountOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.svc == nil {
		return "", errors.New("target account service unavailable")
	}
	rawID := chi.URLParam(r, "accountId")
	ownerID, err := h.svc.LookupAccountOwnerID(ctx, rawID)
	if err != nil {
		if errors.Is(err, targetaccount.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleGetEmailProvider handles GET /api/v1/projects/{projectId}/test-email-provider.
func (h *TargetAccountHandler) HandleGetEmailProvider(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	prov, err := h.svc.GetEmailProvider(r.Context(), u.ID, projectID)
	if err != nil {
		h.writeError(w, r, "email_provider_get_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toTestEmailProviderDTO(prov))
}

// HandleUpsertEmailProvider handles PUT /api/v1/projects/{projectId}/test-email-provider.
func (h *TargetAccountHandler) HandleUpsertEmailProvider(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	var req UpsertTestEmailProviderRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Name == nil || req.ProviderKind == nil || req.EndpointURL == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'name', 'provider_kind', and 'endpoint_url' are required", nil)
		return
	}

	isPrivateLab := false
	if req.IsPrivateLab != nil {
		isPrivateLab = *req.IsPrivateLab
	}
	isEnabled := true
	if req.IsEnabled != nil {
		isEnabled = *req.IsEnabled
	}
	clearCreds := false
	if req.ClearCredentials != nil {
		clearCreds = *req.ClearCredentials
	}

	projectID := chi.URLParam(r, "projectId")
	saved, err := h.svc.UpsertEmailProvider(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID, targetaccount.UpsertEmailProviderInput{
		Name:                *req.Name,
		ProviderKind:        *req.ProviderKind,
		EndpointURL:         *req.EndpointURL,
		Credential:          req.Credential,
		ClearCredentials:    clearCreds,
		IsPrivateLab:        isPrivateLab,
		PrivateLabEndpoints: convertEndpointsDTO(req.PrivateLabEndpoints),
		IsEnabled:           isEnabled,
	})
	if err != nil {
		h.writeError(w, r, "email_provider_upsert_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toTestEmailProviderDTO(saved))
}

// HandleTestEmailProvider handles POST /api/v1/projects/{projectId}/test-email-provider/test.
func (h *TargetAccountHandler) HandleTestEmailProvider(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	res, err := h.svc.TestEmailProviderConnection(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID)
	if err != nil {
		h.writeError(w, r, "email_provider_test_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, TestEmailProviderTestResponseDTO{
		ProviderID:       res.ProviderID,
		ProviderKind:     res.ProviderKind,
		ConnectionStatus: res.ConnectionStatus,
		Reachable:        res.Reachable,
		LatencyMs:        res.LatencyMs,
		Detail:           res.Detail,
		CheckedAt:        res.CheckedAt.UTC().Format(time.RFC3339),
	})
}

// HandleDeleteEmailProvider handles DELETE /api/v1/projects/{projectId}/test-email-provider.
func (h *TargetAccountHandler) HandleDeleteEmailProvider(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	if err := h.svc.DeleteEmailProvider(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, projectID); err != nil {
		h.writeError(w, r, "email_provider_delete_failed_internal", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleListAccounts handles GET /api/v1/projects/{projectId}/target-accounts.
func (h *TargetAccountHandler) HandleListAccounts(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	projectID := chi.URLParam(r, "projectId")
	var targetFilter *string
	if rawTID := strings.TrimSpace(r.URL.Query().Get("target_id")); rawTID != "" {
		targetFilter = &rawTID
	}

	items, err := h.svc.ListAccounts(r.Context(), u.ID, projectID, targetFilter)
	if err != nil {
		h.writeError(w, r, "target_account_list_failed_internal", err)
		return
	}

	out := make([]TargetAccountDTO, 0, len(items))
	for _, item := range items {
		out = append(out, toTargetAccountDTO(item))
	}
	httpx.WriteJSON(w, http.StatusOK, TargetAccountsListDTO{Items: out})
}

// HandleCreateAccount handles POST /api/v1/targets/{targetId}/accounts.
func (h *TargetAccountHandler) HandleCreateAccount(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	var req CreateTargetAccountRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.AccountLabel == nil || req.Email == nil || req.Password == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'account_label', 'email', and 'password' are required", nil)
		return
	}

	targetID := chi.URLParam(r, "targetId")
	created, err := h.svc.CreateManualAccount(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, targetID, targetaccount.CreateAccountInput{
		AccountLabel:    *req.AccountLabel,
		Username:        req.Username,
		Email:           *req.Email,
		Password:        *req.Password,
		ProfileData:     req.ProfileData,
		EmailProviderID: req.EmailProviderID,
	})
	if err != nil {
		h.writeError(w, r, "target_account_create_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, toTargetAccountDTO(created))
}

// HandleRequestAutoRegister handles POST /api/v1/targets/{targetId}/accounts/register-auto.
func (h *TargetAccountHandler) HandleRequestAutoRegister(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	targetID := chi.URLParam(r, "targetId")
	err := h.svc.RequestAutoRegister(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, targetID)
	if err != nil {
		h.writeError(w, r, "target_account_register_auto_failed", err)
		return
	}
}

// HandleUpdateAccount handles PATCH /api/v1/target-accounts/{accountId}.
func (h *TargetAccountHandler) HandleUpdateAccount(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	var req UpdateTargetAccountRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	clearProfile := req.ClearProfileData != nil && *req.ClearProfileData
	clearProv := req.ClearProviderID != nil && *req.ClearProviderID
	hasProfile := req.ProfileData != nil
	var profMap map[string]any
	if req.ProfileData != nil {
		profMap = *req.ProfileData
	}

	accountID := chi.URLParam(r, "accountId")
	updated, err := h.svc.UpdateAccount(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, accountID, targetaccount.UpdateAccountInput{
		AccountLabel:     req.AccountLabel,
		Username:         req.Username,
		Email:            req.Email,
		Password:         req.Password,
		ProfileData:      profMap,
		HasProfileUpdate: hasProfile,
		ClearProfileData: clearProfile,
		EmailProviderID:  req.EmailProviderID,
		ClearProviderID:  clearProv,
	})
	if err != nil {
		h.writeError(w, r, "target_account_update_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toTargetAccountDTO(updated))
}

// HandleTestAccount handles POST /api/v1/target-accounts/{accountId}/test.
func (h *TargetAccountHandler) HandleTestAccount(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	accountID := chi.URLParam(r, "accountId")
	res, err := h.svc.TestAccount(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, accountID)
	if err != nil {
		h.writeError(w, r, "target_account_test_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, TargetAccountTestResponseDTO{
		AccountID:       res.AccountID,
		TargetID:        res.TargetID,
		VaultIntegrity:  res.VaultIntegrity,
		TargetReachable: res.TargetReachable,
		LatencyMs:       res.LatencyMs,
		Detail:          res.Detail,
		CheckedAt:       res.CheckedAt.UTC().Format(time.RFC3339),
	})
}

// HandleRevokeAccount handles POST /api/v1/target-accounts/{accountId}/revoke.
func (h *TargetAccountHandler) HandleRevokeAccount(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	accountID := chi.URLParam(r, "accountId")
	revoked, err := h.svc.RevokeAccount(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, accountID)
	if err != nil {
		h.writeError(w, r, "target_account_revoke_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toTargetAccountDTO(revoked))
}

// HandleDeleteAccount handles DELETE /api/v1/target-accounts/{accountId}.
func (h *TargetAccountHandler) HandleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Service unavailable", nil)
		return
	}

	accountID := chi.URLParam(r, "accountId")
	if err := h.svc.DeleteAccount(r.Context(), targetaccount.ActorContext{
		UserID:  u.ID,
		ActorIP: httpx.ExtractClientIP(r),
	}, accountID); err != nil {
		h.writeError(w, r, "target_account_delete_failed_internal", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *TargetAccountHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	var polErr *targetaccount.PolicyRejection
	if errors.As(err, &polErr) {
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "POLICY_VIOLATION", polErr.Message, map[string]any{
			"reason_code": polErr.ReasonCode,
		})
		return
	}

	var confErr *targetaccount.ConflictError
	if errors.As(err, &confErr) {
		httpx.WriteError(w, r, http.StatusConflict, "CONFLICT", confErr.Message, map[string]any{
			"reason_code": confErr.ReasonCode,
		})
		return
	}

	switch {
	case errors.Is(err, targetaccount.ErrValidation):
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request payload or parameters", nil)
	case errors.Is(err, targetaccount.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Requested resource not found", nil)
	case errors.Is(err, targetaccount.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this resource", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal operation error", nil)
	}
}

func toTestEmailProviderDTO(p targetaccount.TestEmailProvider) TestEmailProviderDTO {
	var lastTested *string
	if p.LastTestedAt != nil {
		s := p.LastTestedAt.UTC().Format(time.RFC3339)
		lastTested = &s
	}
	eps := make([]PrivateLabEndpointDTO, 0, len(p.PrivateLabEndpoints))
	for _, ep := range p.PrivateLabEndpoints {
		eps = append(eps, PrivateLabEndpointDTO{
			Host: ep.Host,
			IP:   ep.IP,
			Port: ep.Port,
		})
	}
	return TestEmailProviderDTO{
		ID:                  p.ID,
		ProjectID:           p.ProjectID,
		Name:                p.Name,
		ProviderKind:        p.ProviderKind,
		EndpointURL:         p.EndpointURL,
		HasCredentials:      p.HasCredentials,
		CredentialsMasked:   p.CredentialsMasked,
		IsPrivateLab:        p.IsPrivateLab,
		PrivateLabEndpoints: eps,
		IsEnabled:           p.IsEnabled,
		ConnectionStatus:    p.ConnectionStatus,
		LastLatencyMs:       p.LastLatencyMs,
		LastError:           p.LastError,
		LastTestedAt:        lastTested,
		CreatedAt:           p.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:           p.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func toTargetAccountDTO(a targetaccount.TargetAccount) TargetAccountDTO {
	var revokedAt *string
	if a.RevokedAt != nil {
		s := a.RevokedAt.UTC().Format(time.RFC3339)
		revokedAt = &s
	}
	return TargetAccountDTO{
		ID:                   a.ID,
		ProjectID:            a.ProjectID,
		TargetID:             a.TargetID,
		EmailProviderID:      a.EmailProviderID,
		CreatedByExecutionID: a.CreatedByExecutionID,
		AccountLabel:         a.AccountLabel,
		Username:             a.Username,
		Email:                a.Email,
		PasswordMasked:       a.PasswordMasked,
		HasProfileData:       a.HasProfileData,
		AccountOrigin:        a.AccountOrigin,
		RegistrationStatus:   a.RegistrationStatus,
		BlockedReason:        a.BlockedReason,
		RevokedAt:            revokedAt,
		CreatedAt:            a.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:            a.UpdatedAt.UTC().Format(time.RFC3339),
	}
}
