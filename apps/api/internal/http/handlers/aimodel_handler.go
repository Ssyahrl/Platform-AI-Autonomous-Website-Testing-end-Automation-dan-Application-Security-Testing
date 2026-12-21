package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/aimodel"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
	orch "github.com/sentriq/sentriq/services/ai-orchestrator"
)

// AIModelHandler serves per-user BYOAI configuration and connection-test endpoints under /api/v1/settings/ai-models.
type AIModelHandler struct {
	svc    *aimodel.Service
	logger *slog.Logger
}

// NewAIModelHandler constructs an AIModelHandler.
func NewAIModelHandler(svc *aimodel.Service, logger *slog.Logger) *AIModelHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AIModelHandler{
		svc:    svc,
		logger: logger,
	}
}

// AIModelConfigDTO matches OpenAPI AIModelConfig (API keys masked, owner_user_id omitted).
type AIModelConfigDTO struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	ProviderType     string   `json:"provider_type"`
	AdapterKind      string   `json:"adapter_kind"`
	BaseURL          string   `json:"base_url"`
	ModelID          string   `json:"model_id"`
	HasAPIKey        bool     `json:"has_api_key"`
	APIKeyMasked     *string  `json:"api_key_masked"`
	MaxContextTokens int      `json:"max_context_tokens"`
	Temperature      *float64 `json:"temperature"`
	RoutingTasks     []string `json:"routing_tasks"`
	ConnectionStatus string   `json:"connection_status"`
	LastLatencyMs    *int     `json:"last_latency_ms"`
	LastError        *string  `json:"last_error"`
	LastTestedAt     *string  `json:"last_tested_at"`
	IsDefault        bool     `json:"is_default"`
	IsEnabled        bool     `json:"is_enabled"`
	CreatedAt        string   `json:"created_at"`
	UpdatedAt        string   `json:"updated_at"`
}

// AIModelConfigsListDTO matches OpenAPI GET /settings/ai-models response.
type AIModelConfigsListDTO struct {
	Items []AIModelConfigDTO `json:"items"`
}

// CreateAIModelConfigRequestDTO matches OpenAPI CreateAIModelConfigRequest.
type CreateAIModelConfigRequestDTO struct {
	Name             *string  `json:"name"`
	ProviderType     *string  `json:"provider_type"`
	AdapterKind      *string  `json:"adapter_kind"`
	BaseURL          *string  `json:"base_url"`
	ModelID          *string  `json:"model_id"`
	APIKey           *string  `json:"api_key"` // #nosec G117 -- encrypted into Vault immediately
	MaxContextTokens *int     `json:"max_context_tokens"`
	Temperature      *float64 `json:"temperature"`
	RoutingTasks     []string `json:"routing_tasks"`
	IsDefault        *bool    `json:"is_default"`
	IsEnabled        *bool    `json:"is_enabled"`
}

// UpdateAIModelConfigRequestDTO matches OpenAPI UpdateAIModelConfigRequest.
type UpdateAIModelConfigRequestDTO struct {
	Name             *string   `json:"name"`
	BaseURL          *string   `json:"base_url"`
	ModelID          *string   `json:"model_id"`
	APIKey           *string   `json:"api_key"` // #nosec G117 -- nil/empty retains existing encrypted key
	ClearAPIKey      *bool     `json:"clear_api_key"`
	MaxContextTokens *int      `json:"max_context_tokens"`
	Temperature      *float64  `json:"temperature"`
	ClearTemperature *bool     `json:"clear_temperature"`
	RoutingTasks     *[]string `json:"routing_tasks"`
	IsDefault        *bool     `json:"is_default"`
	IsEnabled        *bool     `json:"is_enabled"`
}

// TestAIModelResponseDTO matches OpenAPI TestAIModelResponse.
type TestAIModelResponseDTO struct {
	ConfigID         string           `json:"config_id"`
	Reachable        bool             `json:"reachable"`
	ConnectionStatus string           `json:"connection_status"`
	ProviderType     string           `json:"provider_type"`
	AdapterKind      string           `json:"adapter_kind"`
	ModelID          string           `json:"model_id"`
	LatencyMs        int              `json:"latency_ms"`
	Detail           string           `json:"detail"`
	AvailableModels  []string         `json:"available_models"`
	TestedAt         string           `json:"tested_at"`
	Config           AIModelConfigDTO `json:"config"`
}

// RequireValidConfigID validates that {configId} is a canonical UUID.
func (h *AIModelHandler) RequireValidConfigID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawID := chi.URLParam(r, "configId")
		if _, ok := project.NormalizeUUID(rawID); !ok {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Path parameter 'configId' must be a valid UUID", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LookupConfigOwner resolves owner_user_id for middleware.RequireResourceOwner.
func (h *AIModelHandler) LookupConfigOwner(ctx context.Context, r *http.Request) (string, error) {
	if h.svc == nil {
		return "", errors.New("AI model service unavailable")
	}
	rawID := chi.URLParam(r, "configId")
	normID, ok := project.NormalizeUUID(rawID)
	if !ok {
		return "", middleware.ErrResourceNotFound
	}
	ownerID, err := h.svc.LookupOwner(ctx, normID)
	if err != nil {
		if errors.Is(err, aimodel.ErrNotFound) {
			return "", middleware.ErrResourceNotFound
		}
		return "", err
	}
	return ownerID, nil
}

// HandleList handles GET /api/v1/settings/ai-models.
func (h *AIModelHandler) HandleList(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "AI model service unavailable", nil)
		return
	}

	items, err := h.svc.List(r.Context(), aimodel.Principal{
		UserID:  u.ID,
		IsOwner: u.IsOwner,
		ActorIP: httpx.ExtractClientIP(r),
	})
	if err != nil {
		h.writeError(w, r, "ai_models_list_failed_internal", err)
		return
	}

	dtos := make([]AIModelConfigDTO, 0, len(items))
	for _, item := range items {
		dtos = append(dtos, toAIModelConfigDTO(item))
	}
	httpx.WriteJSON(w, http.StatusOK, AIModelConfigsListDTO{Items: dtos})
}

// HandleCreate handles POST /api/v1/settings/ai-models.
func (h *AIModelHandler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "AI model service unavailable", nil)
		return
	}

	var req CreateAIModelConfigRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}
	if req.Name == nil || req.AdapterKind == nil || req.ModelID == nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Fields 'name', 'adapter_kind', and 'model_id' are required", nil)
		return
	}

	var provType, baseURL, apiKey string
	if req.ProviderType != nil {
		provType = *req.ProviderType
	}
	if req.BaseURL != nil {
		baseURL = *req.BaseURL
	}
	if req.APIKey != nil {
		apiKey = *req.APIKey
	}

	created, err := h.svc.Create(r.Context(), aimodel.Principal{
		UserID:  u.ID,
		IsOwner: u.IsOwner,
		ActorIP: httpx.ExtractClientIP(r),
	}, aimodel.CreateInput{
		Name:             *req.Name,
		ProviderType:     provType,
		AdapterKind:      *req.AdapterKind,
		BaseURL:          baseURL,
		ModelID:          *req.ModelID,
		APIKey:           apiKey,
		MaxContextTokens: req.MaxContextTokens,
		Temperature:      req.Temperature,
		RoutingTasks:     req.RoutingTasks,
		IsDefault:        req.IsDefault,
		IsEnabled:        req.IsEnabled,
	})
	if err != nil {
		h.writeError(w, r, "ai_model_create_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, toAIModelConfigDTO(created))
}

// HandleUpdate handles PATCH /api/v1/settings/ai-models/{configId}.
func (h *AIModelHandler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "AI model service unavailable", nil)
		return
	}

	var req UpdateAIModelConfigRequestDTO
	status, code, msg, ok := httpx.DecodeStrictJSON(w, r, &req)
	if !ok {
		httpx.WriteError(w, r, status, code, msg, nil)
		return
	}

	clearKey := req.ClearAPIKey != nil && *req.ClearAPIKey
	clearTemp := req.ClearTemperature != nil && *req.ClearTemperature
	configID, _ := project.NormalizeUUID(chi.URLParam(r, "configId"))

	updated, err := h.svc.Update(r.Context(), aimodel.Principal{
		UserID:  u.ID,
		IsOwner: u.IsOwner,
		ActorIP: httpx.ExtractClientIP(r),
	}, configID, aimodel.UpdateInput{
		Name:             req.Name,
		BaseURL:          req.BaseURL,
		ModelID:          req.ModelID,
		APIKey:           req.APIKey,
		ClearAPIKey:      clearKey,
		MaxContextTokens: req.MaxContextTokens,
		Temperature:      req.Temperature,
		ClearTemperature: clearTemp,
		RoutingTasks:     req.RoutingTasks,
		IsDefault:        req.IsDefault,
		IsEnabled:        req.IsEnabled,
	})
	if err != nil {
		h.writeError(w, r, "ai_model_update_failed_internal", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toAIModelConfigDTO(updated))
}

// HandleDelete handles DELETE /api/v1/settings/ai-models/{configId}.
func (h *AIModelHandler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "AI model service unavailable", nil)
		return
	}

	configID, _ := project.NormalizeUUID(chi.URLParam(r, "configId"))
	if err := h.svc.Delete(r.Context(), aimodel.Principal{
		UserID:  u.ID,
		IsOwner: u.IsOwner,
		ActorIP: httpx.ExtractClientIP(r),
	}, configID); err != nil {
		h.writeError(w, r, "ai_model_delete_failed_internal", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleTest handles POST /api/v1/settings/ai-models/{configId}/test.
func (h *AIModelHandler) HandleTest(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.svc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "AI model service unavailable", nil)
		return
	}

	configID, _ := project.NormalizeUUID(chi.URLParam(r, "configId"))
	res, err := h.svc.TestConnection(r.Context(), aimodel.Principal{
		UserID:  u.ID,
		IsOwner: u.IsOwner,
		ActorIP: httpx.ExtractClientIP(r),
	}, configID)
	if err != nil {
		h.writeError(w, r, "ai_model_test_failed_internal", err)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, TestAIModelResponseDTO{
		ConfigID:         res.Config.ID,
		Reachable:        res.Status == string(orch.StatusConnected),
		ConnectionStatus: res.Status,
		ProviderType:     res.Config.ProviderType,
		AdapterKind:      res.Config.AdapterKind,
		ModelID:          res.Config.ModelID,
		LatencyMs:        res.LatencyMs,
		Detail:           res.Detail,
		AvailableModels:  res.AvailableModels,
		TestedAt:         res.TestedAt.UTC().Format(time.RFC3339),
		Config:           toAIModelConfigDTO(res.Config),
	})
}

func (h *AIModelHandler) writeError(w http.ResponseWriter, r *http.Request, logEvent string, err error) {
	var valErr *aimodel.ValidationError
	if errors.As(err, &valErr) {
		var details map[string]any
		if valErr.Field != "" {
			details = map[string]any{
				"field":  valErr.Field,
				"reason": valErr.Code,
			}
		}
		httpx.WriteError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", valErr.Message, details)
		return
	}

	switch {
	case errors.Is(err, aimodel.ErrLocalAIForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "LOCAL_AI_OWNER_ONLY", "Local AI providers are restricted exclusively to the deployment Owner", nil)
	case errors.Is(err, aimodel.ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to access this AI model configuration", nil)
	case errors.Is(err, aimodel.ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "AI model configuration was not found", nil)
	case errors.Is(err, aimodel.ErrDuplicateName):
		httpx.WriteError(w, r, http.StatusConflict, "DUPLICATE_AI_MODEL_NAME", "An AI provider configuration with this profile name already exists in your account", nil)
	case errors.Is(err, context.DeadlineExceeded):
		httpx.WriteError(w, r, http.StatusGatewayTimeout, "REQUEST_TIMEOUT", "Request exceeded server processing timeout", nil)
	case errors.Is(err, context.Canceled):
		httpx.WriteError(w, r, http.StatusRequestTimeout, "REQUEST_CANCELED", "Request was canceled before completion", nil)
	default:
		h.logger.Error(logEvent,
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.String("path", r.URL.Path),
		)
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred while processing the AI configuration request", nil)
	}
}

func toAIModelConfigDTO(c aimodel.Config) AIModelConfigDTO {
	var lastTested *string
	if c.LastTestedAt != nil {
		s := c.LastTestedAt.UTC().Format(time.RFC3339)
		lastTested = &s
	}
	tasks := c.RoutingTasks
	if tasks == nil {
		tasks = []string{}
	}
	return AIModelConfigDTO{
		ID:               c.ID,
		Name:             c.Name,
		ProviderType:     c.ProviderType,
		AdapterKind:      c.AdapterKind,
		BaseURL:          c.BaseURL,
		ModelID:          c.ModelID,
		HasAPIKey:        c.HasAPIKey,
		APIKeyMasked:     c.APIKeyMasked,
		MaxContextTokens: c.MaxContextTokens,
		Temperature:      c.Temperature,
		RoutingTasks:     tasks,
		ConnectionStatus: c.ConnectionStatus,
		LastLatencyMs:    c.LastLatencyMs,
		LastError:        c.LastError,
		LastTestedAt:     lastTested,
		IsDefault:        c.IsDefault,
		IsEnabled:        c.IsEnabled,
		CreatedAt:        c.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:        c.UpdatedAt.UTC().Format(time.RFC3339),
	}
}
